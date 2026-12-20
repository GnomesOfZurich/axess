#![cfg(feature = "testing")]
//! Race-window and store-outage rails: suspend-during-auth, HOTP lock
//! after max attempts, and counter-store outage MUST NOT propagate as
//! `Err(Store)`.

mod hotp_code;
use axess_clock::testing::Shift;
use axess_core::testing::fixtures as common;
use hotp_code::generate_hotp_code;

use axess_core::Clock as _;
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::event::AuthFailureReason;
use axess_core::authn::{
    factor::{FactorConfig, FactorCredential, FactorKind, HotpConfig, ZeroizedString},
    service::{AuthnService, FactorOutcome, LoginOutcome},
    store::{AuthMethod, FactorStore as _, IdentityAdmin},
    types::{CounterUnavailable, LockoutPolicy, StatusDetail},
};
use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
use axess_core::testing::registry_double::{RegistryCall, RegistryDouble, Step};
use axess_core::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use common::{password_config, password_method, test_tenant, test_user, uid, user_scope};

/// Simulates the race: between the initial `account_status` check in
/// `verify_factor` and the `register` call in `complete_factor_step`, an
/// admin's `suspend_user` lands. The post-register re-check MUST catch the
/// now-suspended state, invalidate the just-registered session, and return
/// `Locked`.
#[tokio::test]
async fn auth_completing_concurrently_with_suspend_returns_locked() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());
    let registry = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
    let svc = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();

    // Pre-flight the "concurrent suspend": flip the account to Suspended just
    // before the final `verify_factor` call. Models the worst case where the
    // suspend lands between the initial status check and the post-register
    // re-check. Without the re-check this would still authenticate.
    identity
        .suspend_user(
            &uid("u1"),
            StatusDetail::administrative("concurrent admin suspend", common::start()),
        )
        .await
        .unwrap();

    let cred = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    let result = svc.verify_factor(&cred, &session).await.unwrap();

    assert!(
        matches!(result, FactorOutcome::Locked { .. }),
        "got {result:?}"
    );
    assert!(!session.is_authenticated().await);
}

/// A registry that lets a suspension land the moment a session is
/// registered: after the status check that precedes the factor step has
/// read `Active`, and before the status is read again.
fn suspending_registry(
    inner: MemorySessionRegistry,
    identity: MockIdentityStore,
    detail: StatusDetail,
) -> RegistryDouble {
    RegistryDouble::over(inner).before(move |call, _| {
        let (identity, detail) = (identity.clone(), detail.clone());
        async move {
            let RegistryCall::Register { user, .. } = call else {
                return Step::Forward;
            };
            match identity.suspend_user(&user, detail).await {
                Ok(_) => Step::Forward,
                Err(_) => Step::Fail("the suspension did not land"),
            }
        }
    })
}

/// The status read again after the session is registered shows the end of
/// a suspension by the rule of the check before the step: only for a
/// lockout a store keeps as a state. A hold an operator places while the
/// last factor is being verified answers `Locked` with no end, so the step
/// does not say that an operator holds the account or until when.
#[tokio::test]
async fn a_suspension_landing_at_the_register_shows_the_end_of_a_lockout_only() {
    let clock = common::test_clock();
    let until = clock.now().plus(axess_clock::SignedDuration::days(1));
    let causes = [
        (
            "lockout",
            StatusDetail::lockout("too many attempts", clock.now()),
            Some(until),
        ),
        (
            "administrative",
            StatusDetail::administrative("hold", clock.now()),
            None,
        ),
        (
            "verification",
            StatusDetail::verification("pending", clock.now()),
            None,
        ),
        (
            "closure",
            StatusDetail::closure("closing", clock.now()),
            None,
        ),
    ];
    for (name, detail, shown) in causes {
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(test_user("u1", "alice"))
            .with_clock(clock.clone());
        let factors = MockFactorStore::new()
            .with_factor(user_scope(), password_config("Sample2+"))
            .with_method(&uid("u1"), password_method());
        let registry = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
        let svc = AuthnService::builder(identity.clone(), factors)
            .with_clock(clock.clone())
            .with_registry(suspending_registry(
                registry.clone(),
                identity.clone(),
                detail.with_until(Some(axess_clock::Until::At(until))),
            ))
            .allow_plaintext_factor_secrets()
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));

        let session = test_session();
        svc.begin_login("alice", "default", &session).await.unwrap();
        let cred = FactorCredential::Password(ZeroizedString::new("Sample2+"));
        let result = svc.verify_factor(&cred, &session).await.unwrap();

        match result {
            FactorOutcome::Locked { until } => assert_eq!(
                until,
                shown.map(axess_clock::Until::At),
                "{name}: the end shown"
            ),
            other => panic!("{name}: expected Locked, got {other:?}"),
        }
        assert!(!session.is_authenticated().await, "{name}: not signed in");
        let Ok(held) = registry.active_sessions(&uid("u1")).await;
        assert!(held.is_empty(), "{name}: the session is revoked");
    }
}

/// After `max_attempts` wrong HOTP codes the factor is locked for a while
/// and the counter stays where the token is: the genuine code is refused
/// while the lock holds and verifies, at the original counter, once it has
/// run out. The earlier throttle advanced the counter past the lookahead
/// window instead, which desynchronised the token for good.
#[tokio::test]
async fn hotp_locks_after_max_attempts_and_keeps_the_token_in_sync() {
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "carol"))
        .with_clock(clock.clone());

    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_factor(
            user_scope(),
            FactorConfig::Hotp(HotpConfig {
                secret: ZeroizedString::new(secret).into(),
                counter: 0,
                lookahead_window: 10,
                max_attempts: 3,
                ..HotpConfig::default()
            }),
        )
        .with_method(
            &uid("u1"),
            AuthMethod::sequential(
                "password+hotp",
                vec![FactorKind::Password, FactorKind::Hotp],
                user_scope(),
            ),
        );
    let inspector = factors.clone();
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    /// A whole attempt: begin, password, then `code` at the HOTP step.
    async fn try_code(
        service: &axess_core::authn::RequestAuthnService<MockIdentityStore, MockFactorStore>,
        code: &str,
    ) -> FactorOutcome {
        let session = test_session();
        service
            .begin_login("carol", "default", &session)
            .await
            .unwrap();
        let r = service
            .verify_factor(
                &FactorCredential::Password(ZeroizedString::new("Sample2+")),
                &session,
            )
            .await
            .unwrap();
        assert!(
            matches!(r, FactorOutcome::FactorRequired(FactorKind::Hotp)),
            "{r:?}"
        );
        service
            .verify_factor(
                &FactorCredential::OtpCode(code.to_string().into()),
                &session,
            )
            .await
            .unwrap()
    }

    // Three wrong codes: the limit. Each waits out the delay the one before
    // it earned, so the throttle refuses none of them.
    for delay in [0, 1, 2] {
        clock.advance(axess_clock::SignedDuration::seconds(delay));
        assert!(matches!(
            try_code(&service, "000000").await,
            FactorOutcome::InvalidCredential
        ));
    }
    let stored = inspector
        .load_factor(&user_scope(), FactorKind::Hotp)
        .await
        .unwrap()
        .expect("hotp row");
    let FactorConfig::Hotp(hotp) = stored else {
        panic!("expected Hotp")
    };
    assert_eq!(hotp.counter, 0, "the counter must not move on failures");
    assert!(hotp.is_locked_at(clock.now()), "the factor is locked");

    // While the lock holds, the genuine code is refused and nothing moves.
    clock.advance(axess_clock::SignedDuration::seconds(4));
    let code_0 = generate_hotp_code(secret, 0);
    assert!(matches!(
        try_code(&service, &code_0).await,
        FactorOutcome::InvalidCredential
    ));

    // Once it has run out, the same code at the same counter gets in.
    clock.advance(axess_clock::SignedDuration::seconds(61));
    assert!(matches!(
        try_code(&service, &code_0).await,
        FactorOutcome::Authenticated
    ));
    let FactorConfig::Hotp(after) = inspector
        .load_factor(&user_scope(), FactorKind::Hotp)
        .await
        .unwrap()
        .expect("hotp row")
    else {
        panic!("expected Hotp")
    };
    assert_eq!(
        (after.counter, after.locked_until(), after.lockouts()),
        (1, None, 0)
    );
}

/// A wrong password while the counter store is down must never come back as
/// `Err(AuthnError::Store)`. An attacker who can induce store errors, or who
/// simply waits for an outage, would otherwise tell good usernames from bad
/// by the distinct `Err` shape against the normal credential rejection.
///
/// What it *does* come back as is the deployment's choice, because the
/// counter being dead means lockout cannot be enforced from the count.
/// Both arms are pinned below.
#[tokio::test]
async fn wrong_password_during_counter_outage_never_returns_err() {
    let clock = common::test_clock();
    // Default policy: CounterUnavailable::Lock. The attempt is treated as
    // locked, so the outage cannot be used for unlimited attempts.
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());
    let service = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();

    identity.arm_record_failed_attempt_failure();

    let result = service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("wrong")),
            &session,
        )
        .await;
    assert!(
        matches!(result, Ok(FactorOutcome::Locked { .. })),
        "default policy must fail closed under counter outage, got {result:?}"
    );

    // Repeating yields the same outcome: no Err timing difference to exploit.
    let result2 = service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("wrong-again")),
            &session,
        )
        .await;
    assert!(
        matches!(result2, Ok(FactorOutcome::Locked { .. })),
        "repeat attempts under outage must stay Locked, got {result2:?}"
    );
}

#[tokio::test]
async fn wrong_password_during_counter_outage_allows_when_configured() {
    let clock = common::test_clock();
    // CounterUnavailable::Allow keeps logins working and disables lockout
    // for the duration. Still never `Err`, for the enumeration reason above.
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"))
        .with_lockout_policy(LockoutPolicy {
            on_counter_unavailable: CounterUnavailable::Allow,
            ..LockoutPolicy::default()
        });
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());
    let service = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();

    identity.arm_record_failed_attempt_failure();

    let result = service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("wrong")),
            &session,
        )
        .await;
    assert!(
        matches!(result, Ok(FactorOutcome::InvalidCredential)),
        "Allow must surface the outage as InvalidCredential, got {result:?}"
    );
}

/// An audit-store outage must fail the login rather than let it proceed
/// unrecorded, and it must fail **identically** for a known and an unknown
/// identifier.
///
/// The second half is the part that is easy to get wrong. Before the
/// unknown-identifier path emitted an audit event, an outage produced
/// `Err(Store)` for a real user and `Ok(InvalidCredentials)` for a
/// nonexistent one, which is a user-enumeration oracle an attacker can open
/// at will by degrading the audit store. Both paths emit now, so both fail.
#[tokio::test]
async fn audit_outage_fails_closed_identically_for_known_and_unknown_users() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());
    let service = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    identity.arm_record_event_failure();

    let known = service
        .begin_login("alice", "default", &test_session())
        .await;
    let unknown = service
        .begin_login("nobody", "default", &test_session())
        .await;

    assert!(
        known.is_err(),
        "a login that cannot be recorded must not proceed, got {known:?}"
    );
    assert!(
        unknown.is_err(),
        "the unknown-identifier path must fail the same way, or an audit \
         outage becomes a user-enumeration oracle, got {unknown:?}"
    );
    assert_eq!(
        format!("{known:?}"),
        format!("{unknown:?}"),
        "known and unknown identifiers must be indistinguishable under an audit outage"
    );
}

/// With the audit store healthy, a login attempt against an identifier that
/// does not exist still lands in the trail. Without the row, a
/// credential-stuffing run over a list of addresses, none of which are
/// registered, would leave nothing behind but a metric counter.
#[tokio::test]
async fn unknown_identifier_attempts_reach_the_audit_trail() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let outcome = service
        .begin_login("nobody", "default", &test_session())
        .await
        .expect("healthy audit store: the attempt is recorded and rejected");
    assert!(matches!(outcome, LoginOutcome::InvalidCredentials));

    let events = identity.events();
    assert!(
        events
            .iter()
            .any(|e| e.error == Some(AuthFailureReason::UnknownIdentifier)),
        "an attempt against an unknown identifier must leave an audit row, got {events:?}"
    );
}
