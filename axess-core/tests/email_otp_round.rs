#![cfg(feature = "testing")]
//! Email one-time codes: a burned code keeps its cooldown, a new code starts
//! with a fresh allowance, a lost swap is retried, and an unfinished claim is
//! a short lease.

use axess_clock::testing::Shift;
use axess_core::testing::fixtures as common;

use axess_clock::{Clock, testing::MockClock};
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::{
    factor::{EmailOtpConfig, FactorConfig, FactorCredential, FactorKind},
    service::{AuthnService, PrepareOutcome, RequestAuthnService},
    store::{AuthMethod, FactorStore},
    types::{AuthnScope, LockoutPolicy},
};
use axess_core::blocking::KdfExecutor;
use axess_core::testing::{
    MockRng,
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use common::{test_tenant, test_user, tid, uid, user_scope};
use std::sync::Arc;

type Svc = RequestAuthnService<MockIdentityStore, MockFactorStore>;

fn world(cfg: EmailOtpConfig) -> (Svc, MockFactorStore, MockClock) {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"))
        // The code's own allowance is under test; several wrong codes land
        // within a second, which the throttle would refuse first.
        .with_lockout_policy(LockoutPolicy::default().without_throttle());
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), FactorConfig::EmailOtp(cfg))
        .with_method(
            &uid("u1"),
            AuthMethod::sequential("email_otp", vec![FactorKind::EmailOtp], user_scope()),
        );
    let svc = AuthnService::builder(identity, factors.clone())
        .with_rng(MockRng::new(7))
        .with_clock(clock.clone())
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    (svc, factors, clock)
}

fn base() -> EmailOtpConfig {
    EmailOtpConfig {
        email: "alice@example.com".into(),
        ttl: std::time::Duration::from_secs(300),
        ..EmailOtpConfig::default()
    }
}

async fn stored(factors: &MockFactorStore) -> EmailOtpConfig {
    let scope = AuthnScope::User {
        tenant_id: tid("t1"),
        user_id: uid("u1"),
    };
    match factors
        .load_factor(&scope, FactorKind::EmailOtp)
        .await
        .unwrap()
    {
        Some(FactorConfig::EmailOtp(cfg)) => cfg,
        other => panic!("email otp config missing: {other:?}"),
    }
}

#[tokio::test]
async fn a_burned_code_keeps_the_cooldown_until_its_original_expiry() {
    let (svc, factors, clock) = world(EmailOtpConfig {
        max_attempts: 2,
        ..base()
    });
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    let issued = svc.prepare_factor(&session).await.unwrap();
    assert!(matches!(issued, PrepareOutcome::SendOtp { .. }));

    // Three wrong codes: the allowance of two is spent and the third burns it.
    for _ in 0..3 {
        let _ = svc
            .verify_factor(&FactorCredential::OtpCode("000000".into()), &session)
            .await;
    }
    let after_burn = stored(&factors).await;
    assert!(after_burn.pending_hash.is_none(), "the code is burned");
    assert!(
        after_burn.pending_until.is_some(),
        "the cooldown outlives the burn"
    );

    clock.advance(axess_clock::SignedDuration::seconds(1));
    let again = svc.prepare_factor(&session).await.unwrap();
    assert!(
        matches!(again, PrepareOutcome::AlreadySent { .. }),
        "no fresh code (and so no fresh guesses) straight after a burn: {again:?}"
    );

    clock.advance(axess_clock::SignedDuration::seconds(301));
    let later = svc.prepare_factor(&session).await.unwrap();
    assert!(matches!(later, PrepareOutcome::SendOtp { .. }), "{later:?}");
}

#[tokio::test]
async fn a_new_code_starts_with_a_fresh_attempt_count() {
    let (svc, factors, _) = world(EmailOtpConfig {
        attempt_count: 4,
        ..base()
    });
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    let issued = svc.prepare_factor(&session).await.unwrap();
    assert!(matches!(issued, PrepareOutcome::SendOtp { .. }));
    assert_eq!(stored(&factors).await.attempt_count, 0);
}

#[tokio::test]
async fn a_lost_second_swap_is_retried_against_the_claim_that_is_still_ours() {
    let (svc, factors, _) = world(base());
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    // The claim swap goes through; the store swap is lost once.
    factors.arm_cas_failures_after(1, 1);
    let issued = svc.prepare_factor(&session).await.unwrap();
    assert!(
        matches!(issued, PrepareOutcome::SendOtp { .. }),
        "{issued:?}"
    );
    assert!(stored(&factors).await.pending_hash.is_some());
}

/// A write another request makes to the claimed row between this request's
/// claim and its store.
fn changed(
    write: impl Fn(&mut EmailOtpConfig) + Send + Sync + 'static,
) -> impl Fn(&FactorConfig) -> FactorConfig + Send + Sync + 'static {
    move |config| match config {
        FactorConfig::EmailOtp(cfg) => {
            let mut cfg = cfg.clone();
            write(&mut cfg);
            FactorConfig::EmailOtp(cfg)
        }
        other => other.clone(),
    }
}

#[tokio::test]
async fn a_retry_after_a_lost_swap_keeps_a_concurrent_attempt_count() {
    let (svc, factors, _) = world(base());
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    factors.arm_cas_failures_after(1, 1);
    factors.arm_concurrent_write_on_lost_swap(changed(|cfg| cfg.attempt_count = 3));

    let issued = svc.prepare_factor(&session).await.unwrap();

    assert!(
        matches!(issued, PrepareOutcome::SendOtp { .. }),
        "{issued:?}"
    );
    let row = stored(&factors).await;
    assert!(row.pending_hash.is_some());
    assert_eq!(
        row.attempt_count, 3,
        "the retry wrote a stale snapshot over a concurrent change"
    );
}

#[tokio::test]
async fn a_retry_after_a_concurrent_address_change_delivers_nothing() {
    let (svc, factors, _) = world(base());
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    factors.arm_cas_failures_after(1, 1);
    factors.arm_concurrent_write_on_lost_swap(changed(|cfg| cfg.email = "new@example.com".into()));

    let result = svc.prepare_factor(&session).await;

    assert!(
        result.is_err(),
        "a code for the old address must not be delivered: {result:?}"
    );
    let row = stored(&factors).await;
    assert_eq!(&*row.email, "new@example.com", "the change stands");
    assert!(
        row.pending_hash.is_none(),
        "no code is held for the new address"
    );
    assert_eq!(
        row.pending_until, None,
        "the slot is free: a code for the new address need not wait"
    );
}

/// Another request that took the claim over keeps it: the code of this one is
/// not sent, and the other's row is not written over. A code stored by the
/// other request and a claim it took afresh are both told by the row.
#[tokio::test]
async fn a_claim_another_request_took_over_is_left_to_it() {
    let edits: [fn(&mut EmailOtpConfig); 2] = [
        |cfg| cfg.pending_hash = Some("other".into()),
        |cfg| cfg.pending_until = Some(axess_clock::Until::Forever),
    ];
    for edit in edits {
        let write = changed(edit);
        let (svc, factors, _) = world(base());
        let session = test_session();
        svc.begin_login("alice", "default", &session).await.unwrap();
        let theirs = Arc::new(std::sync::Mutex::new(None));
        let seen = theirs.clone();
        factors.arm_cas_failures_after(1, 1);
        factors.arm_concurrent_write_on_lost_swap(move |config| {
            let written = write(config);
            *seen.lock().unwrap() = Some(written.clone());
            written
        });

        let result = svc.prepare_factor(&session).await;

        assert!(result.is_err(), "a second code was sent: {result:?}");
        let Some(FactorConfig::EmailOtp(theirs)) = theirs.lock().unwrap().take() else {
            panic!("the other request wrote nothing");
        };
        let row = stored(&factors).await;
        assert_eq!(row.pending_hash.as_deref(), theirs.pending_hash.as_deref());
        assert_eq!(row.pending_until, theirs.pending_until);
    }
}

#[tokio::test]
async fn an_unfinished_claim_is_a_short_lease_not_the_full_ttl() {
    let (svc, factors, clock) = world(base());
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    // The store swap never lands, as if the request died after claiming.
    factors.arm_cas_failures_after(1, 100);
    let res = svc.prepare_factor(&session).await;
    assert!(res.is_err(), "nothing was delivered");
    let claim = stored(&factors).await;
    let until = claim.pending_until.expect("the claim holds the slot");
    assert!(
        until <= axess_clock::Until::At(clock.now().plus(axess_clock::SignedDuration::seconds(31))),
        "a claim blocks for a lease, not the 300 s TTL: {until:?}"
    );
}

#[tokio::test]
async fn the_address_in_an_already_sent_answer_is_masked() {
    let (svc, _, _) = world(base());
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    let issued = svc.prepare_factor(&session).await.unwrap();
    assert_eq!(
        issued.masked_destination().as_deref(),
        Some("a***@example.com")
    );
    let again = svc.prepare_factor(&session).await.unwrap();
    match again {
        PrepareOutcome::AlreadySent { destination } => {
            assert_eq!(&*destination, "a***@example.com");
        }
        other => panic!("{other:?}"),
    }
}

fn any_of_world() -> Svc {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), common::password_config("Sample2+"))
        .with_factor(user_scope(), FactorConfig::EmailOtp(base()))
        .with_method(
            &uid("u1"),
            AuthMethod {
                name: "password-or-email".into(),
                steps: vec![axess_core::authn::factor::FactorStep::AnyOf(vec![
                    FactorKind::Password,
                    FactorKind::EmailOtp,
                ])],
                scope: user_scope(),
            },
        );
    AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_rng(MockRng::new(7))
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

#[tokio::test]
async fn an_email_code_can_be_issued_when_it_is_not_the_first_choice() {
    let svc = any_of_world();
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();

    let issued = svc
        .prepare_factor_choice(&session, FactorKind::EmailOtp)
        .await
        .unwrap();

    assert!(matches!(issued, PrepareOutcome::SendOtp { .. }));
}

/// Picking the mail code does not bind the person to it: a password given
/// after all is checked as the password the step also takes.
#[tokio::test]
async fn a_password_is_still_taken_after_the_mail_code_was_picked() {
    let svc = any_of_world();
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    svc.prepare_factor_choice(&session, FactorKind::EmailOtp)
        .await
        .unwrap();

    let password = FactorCredential::Password("Sample2+".into());
    let outcome = svc.verify_factor(&password, &session).await.unwrap();

    assert!(
        matches!(
            outcome,
            axess_core::authn::service::FactorOutcome::Authenticated
        ),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_choice_the_step_does_not_offer_is_refused() {
    let svc = any_of_world();
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();

    let refused = svc.prepare_factor_choice(&session, FactorKind::Totp).await;

    assert!(matches!(
        refused,
        Err(axess_core::authn::AuthnError::NoFlow)
    ));
}

fn totp_or_email_world() -> Svc {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(
            user_scope(),
            common::totp_config("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
        )
        .with_factor(user_scope(), FactorConfig::EmailOtp(base()))
        .with_method(
            &uid("u1"),
            AuthMethod {
                name: "totp-or-email".into(),
                steps: vec![axess_core::authn::factor::FactorStep::AnyOf(vec![
                    FactorKind::Totp,
                    FactorKind::EmailOtp,
                ])],
                scope: user_scope(),
            },
        );
    AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_rng(MockRng::new(7))
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

#[tokio::test]
async fn the_email_code_is_checked_as_the_email_code_when_that_is_the_choice() {
    let svc = totp_or_email_world();
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();

    let issued = svc
        .prepare_factor_choice(&session, FactorKind::EmailOtp)
        .await
        .unwrap();
    let PrepareOutcome::SendOtp { code, .. } = issued else {
        panic!("{issued:?}");
    };

    let outcome = svc
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();
    assert!(
        matches!(
            outcome,
            axess_core::authn::service::FactorOutcome::Authenticated
        ),
        "{outcome:?}"
    );
}

/// A code's life is bounded both ways: a `ttl` under a minute or over half
/// an hour is refused when the code is about to be issued, as is one with a
/// fraction of a second, which the stored count of seconds cannot keep; the
/// bounds themselves issue.
#[tokio::test]
async fn a_code_life_outside_the_bounds_is_refused_when_the_code_is_issued() {
    use axess_core::authn::error::AuthnError;
    use axess_factors::{MAX_EMAIL_OTP_TTL, MIN_EMAIL_OTP_TTL};
    use std::time::Duration;
    for (ttl, issues) in [
        (MIN_EMAIL_OTP_TTL - Duration::from_secs(1), false),
        (MIN_EMAIL_OTP_TTL, true),
        (MAX_EMAIL_OTP_TTL, true),
        (MAX_EMAIL_OTP_TTL + Duration::from_secs(1), false),
        (MIN_EMAIL_OTP_TTL + Duration::from_millis(500), false),
        (MAX_EMAIL_OTP_TTL - Duration::from_nanos(1), false),
    ] {
        let (svc, _, _) = world(EmailOtpConfig { ttl, ..base() });
        let session = test_session();
        svc.begin_login("alice", "default", &session).await.unwrap();
        let outcome = svc.prepare_factor(&session).await;
        match (issues, outcome) {
            (true, Ok(PrepareOutcome::SendOtp { .. })) => {}
            (false, Err(AuthnError::NoFlow)) => {}
            (_, other) => panic!("ttl {ttl:?}: {other:?}"),
        }
    }
}
