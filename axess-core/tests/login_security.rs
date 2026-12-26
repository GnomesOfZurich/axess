#![cfg(feature = "testing")]
//! Login-path security: the lockout is derived from the failure counter and
//! enforced before any verifier, half-finished flows expire and die with a
//! credential change, a password reset revokes refresh tokens, and the
//! combined password entry point spends one hash on every path.

mod hotp_code;
mod totp_code;
use axess_clock::testing::Shift;
use axess_core::testing::fixtures as common;
use totp_code::generate_totp_code;

use axess_clock::{Clock, testing::MockClock};
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::event::{AuthEventStatus, AuthEventType};
use axess_core::authn::service::{AuthnService, FactorOutcome, LoginOutcome, RequestAuthnService};
use axess_core::authn::{
    error::AuthnError,
    factor::{FactorCredential, FactorKind, ZeroizedString, default_catalog},
    types::{AuthnScope, EntityState, LockoutPolicy, StatusDetail},
};
use axess_core::blocking::KdfExecutor;
use axess_core::session::extractor::AuthSession;
use axess_core::testing::AuthSessionTestExt;
use axess_core::testing::{
    mock_authn::{CallLog, MockFactorStore, MockIdentityStore},
    test_session,
};
use common::{
    password_config, password_method, password_totp_method, test_tenant, test_user, totp_config,
    uid, user_scope,
};
use std::sync::Arc;
use std::time::Duration;

const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

struct Rig {
    svc: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    identity: MockIdentityStore,
    clock: MockClock,
    kdf: Arc<KdfExecutor>,
}

fn policy() -> LockoutPolicy {
    LockoutPolicy {
        max_attempts: 3,
        duration: Some(Duration::from_secs(15 * 60)),
        ..LockoutPolicy::default()
    }
}

fn rig_with(clock: &MockClock, user_status: EntityState, totp: bool) -> Rig {
    let mut user = test_user("u1", "alice");
    user.status = user_status;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user)
        .with_lockout_policy(policy());
    let mut factors = MockFactorStore::new().with_factor(user_scope(), password_config("Sample2+"));
    if totp {
        factors = factors
            .with_factor(user_scope(), totp_config(SECRET))
            .with_method(&uid("u1"), password_totp_method());
    } else {
        factors = factors.with_method(&uid("u1"), password_method());
    }
    let kdf = Arc::new(KdfExecutor::inline());
    let svc = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock.clone())
        .with_kdf_executor(kdf.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    Rig {
        svc,
        identity,
        clock: clock.clone(),
        kdf,
    }
}

fn rig(clock: &MockClock) -> Rig {
    rig_with(clock, EntityState::Active, false)
}

fn pw(p: &str) -> FactorCredential {
    FactorCredential::Password(ZeroizedString::new(p))
}

/// One whole attempt in a fresh session: begin, then verify.
async fn attempt(r: &Rig, password: &str) -> String {
    let session = test_session();
    match r.svc.begin_login("alice", "default", &session).await {
        Ok(LoginOutcome::FactorRequired(_)) => {}
        Ok(LoginOutcome::Locked { until }) => return format!("begin-locked:{}", until.is_some()),
        Ok(other) => return format!("begin:{other:?}"),
        Err(e) => return format!("begin-err:{e}"),
    }
    match r.svc.verify_factor(&pw(password), &session).await {
        Ok(FactorOutcome::Locked { until }) => format!("locked:{}", until.is_some()),
        Ok(other) => format!("{other:?}"),
        Err(e) => format!("err:{e}"),
    }
}

// ── lockout derived from the counter ────────────────────────────────────────

#[tokio::test]
async fn lockout_is_enforced_before_the_verifier_and_expires() {
    let clock = common::test_clock();
    let r = rig(&clock);
    // A flow begun before the lock, to prove the verify gate (not only
    // begin_login) refuses.
    let early = test_session();
    r.svc.begin_login("alice", "default", &early).await.unwrap();

    // Each guess waits out the delay the one before it earned, so the lock
    // and not the throttle answers the third.
    assert_eq!(attempt(&r, "wrong1").await, "InvalidCredential");
    r.clock.advance(axess_clock::SignedDuration::seconds(1));
    assert_eq!(attempt(&r, "wrong2").await, "InvalidCredential");
    r.clock.advance(axess_clock::SignedDuration::seconds(2));
    assert_eq!(attempt(&r, "wrong3").await, "locked:true");
    assert_eq!(r.identity.failed_attempts_for("u1"), 3);

    // The store never changed account_status, yet the correct password no
    // longer gets in, at either gate, and the verifier does not run. The
    // begin gate conceals the lock behind the unknown-identifier answer by
    // default; the verify gate, reached only by a flow begun before the
    // lock, names it.
    let jobs = r.kdf.jobs_started();
    assert_eq!(attempt(&r, "Sample2+").await, "begin:InvalidCredentials");
    let outcome = r.svc.verify_factor(&pw("Sample2+"), &early).await.unwrap();
    assert!(
        matches!(outcome, FactorOutcome::Locked { until: Some(_) }),
        "{outcome:?}"
    );
    assert_eq!(r.kdf.jobs_started(), jobs, "no password hash ran");
    assert_eq!(r.identity.failed_attempts_for("u1"), 3, "counter untouched");
    assert!(!early.is_authenticated().await);

    // Past `until` the correct password works and clears the counter.
    r.clock.advance(axess_clock::SignedDuration::minutes(16));
    assert_eq!(attempt(&r, "Sample2+").await, "Authenticated");
    assert_eq!(r.identity.failed_attempts_for("u1"), 0);
}

#[tokio::test]
async fn a_zero_max_attempts_policy_does_not_lock_everyone() {
    let clock = common::test_clock();
    let r = rig(&clock);
    let identity = r.identity.clone().with_lockout_policy(LockoutPolicy {
        max_attempts: 0,
        ..policy()
    });
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());
    let svc = AuthnService::builder(identity, factors)
        .with_clock(r.clock.clone())
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    let begun = svc.begin_login("alice", "default", &session).await.unwrap();
    assert!(
        matches!(begun, LoginOutcome::FactorRequired(_)),
        "{begun:?}"
    );
    // The first wrong guess is not a lockout either (zero reads as five).
    let first = svc.verify_factor(&pw("nope"), &session).await.unwrap();
    assert!(
        matches!(first, FactorOutcome::InvalidCredential),
        "{first:?}"
    );
}

#[test]
fn derived_lockout_rules() {
    let now = common::start();
    let p = policy();
    assert!(p.derived_lockout(2, Some(now), now).is_none());
    assert!(p.derived_lockout(3, Some(now), now).is_some());
    assert!(
        p.derived_lockout(
            3,
            Some(now.minus(axess_clock::SignedDuration::minutes(16))),
            now
        )
        .is_none()
    );
    // No timestamp from the store: stay locked rather than guess.
    assert_eq!(p.derived_lockout(9, None, now).unwrap().until, None);
    let forever = LockoutPolicy {
        duration: None,
        ..policy()
    };
    assert_eq!(
        forever
            .derived_lockout(
                3,
                Some(now.minus(axess_clock::SignedDuration::days(30))),
                now
            )
            .unwrap()
            .until,
        None
    );
}

// ── a non-active account answers like an unknown identifier ─────────────────

#[tokio::test]
async fn a_pending_account_is_not_distinguishable_at_begin_login() {
    let clock = common::test_clock();
    let r = rig_with(
        &clock,
        EntityState::Pending(StatusDetail::verification("review", common::start())),
        false,
    );
    let outcome = r
        .svc
        .begin_login("alice", "default", &test_session())
        .await
        .expect("no distinct error");
    assert!(
        matches!(outcome, LoginOutcome::InvalidCredentials),
        "{outcome:?}"
    );
}

// ── a barred known user makes the unknown identifier's store calls ──────────

#[tokio::test]
async fn a_locked_known_user_makes_the_same_store_calls_as_an_unknown_one() {
    let clock = common::test_clock();
    async fn calls_for(clock: &MockClock, identifier: &str, locked: bool) -> Vec<&'static str> {
        let log = CallLog::new();
        let mut user = test_user("u1", "alice");
        if locked {
            user.status =
                EntityState::Suspended(StatusDetail::administrative("hold", common::start()));
        }
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_call_log(&log)
            .with_tenant(test_tenant())
            .with_user(user);
        let svc = AuthnService::builder(identity, MockFactorStore::new().with_call_log(&log))
            .with_clock(clock.clone())
            .with_kdf_executor(Arc::new(KdfExecutor::inline()))
            .allow_plaintext_factor_secrets()
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let _ = svc
            .begin_login(identifier, "default", &test_session())
            .await;
        log.calls()
    }
    assert_eq!(
        calls_for(&clock, "alice", true).await,
        calls_for(&clock, "nobody", false).await
    );
}

// ── the flow dies with a credential change, and with time ───────────────────

#[tokio::test]
async fn a_flow_at_the_second_factor_does_not_survive_a_password_reset() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);
    let session = test_session();
    r.svc
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    let next = r
        .svc
        .verify_factor(&pw("Sample2+"), &session)
        .await
        .unwrap();
    assert!(
        matches!(next, FactorOutcome::FactorRequired(FactorKind::Totp)),
        "{next:?}"
    );

    let token = r
        .svc
        .begin_password_reset("alice", "default", Duration::from_secs(300))
        .await
        .unwrap()
        .unwrap();
    assert!(
        r.svc
            .complete_password_reset(&uid("u1"), &token, "A-long-new-passphrase-9!")
            .await
            .unwrap()
    );

    let code = generate_totp_code(SECRET, r.clock.now().try_into().unwrap());
    let res = r
        .svc
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await;
    assert!(matches!(res, Err(AuthnError::NoFlow)), "{res:?}");
    assert!(!session.is_authenticated().await);
}

/// A login begun on another instance, whose clock is a little ahead, goes on;
/// one that began more than a minute ahead has no age to judge.
#[tokio::test]
async fn a_flow_begun_by_a_clock_that_is_a_little_ahead_goes_on() {
    for (ahead, admitted) in [(60, true), (61, false)] {
        let clock = common::test_clock();
        let r = rig(&clock);
        let session = test_session();
        r.svc
            .begin_login("alice", "default", &session)
            .await
            .unwrap();
        r.clock
            .advance(axess_clock::SignedDuration::seconds(-ahead));
        let res = r.svc.verify_factor(&pw("Sample2+"), &session).await;
        assert_eq!(res.is_ok(), admitted, "{ahead} s: {res:?}");
        assert_eq!(session.is_authenticated().await, admitted);
    }
}

/// The ten minutes a login may take by default include the last second.
#[tokio::test]
async fn an_idle_flow_expires_after_the_flow_ttl() {
    for (seconds, admitted) in [(600, true), (601, false)] {
        let clock = common::test_clock();
        let r = rig(&clock);
        let session = test_session();
        r.svc
            .begin_login("alice", "default", &session)
            .await
            .unwrap();
        r.clock
            .advance(axess_clock::SignedDuration::seconds(seconds));
        let res = r.svc.verify_factor(&pw("Sample2+"), &session).await;
        if admitted {
            assert!(res.is_ok(), "{seconds} s: {res:?}");
        } else {
            assert!(
                matches!(res, Err(AuthnError::NoFlow)),
                "{seconds} s: {res:?}"
            );
            assert!(session.auth_state().await.is_guest());
        }
        assert_eq!(session.is_authenticated().await, admitted);
    }
}

#[tokio::test]
async fn a_flow_started_by_an_earlier_release_has_no_stamp_and_is_refused() {
    let clock = common::test_clock();
    let r = rig(&clock);
    let session = test_session();
    r.svc
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    session.remove_custom("axess.login.flow").await;
    let res = r.svc.verify_factor(&pw("Sample2+"), &session).await;
    assert!(matches!(res, Err(AuthnError::NoFlow)), "{res:?}");
}

// ── a password reset revokes refresh tokens ─────────────────────────────────

#[tokio::test]
async fn a_password_reset_revokes_the_users_refresh_tokens() {
    use axess_core::session::refresh::*;
    use axess_core::testing::{MemoryRefreshTokenStore, MockRng};

    let clock = common::test_clock();
    let store = MemoryRefreshTokenStore::new().with_clock(std::sync::Arc::new(clock.clone()));
    let config = RefreshTokenConfig::default();
    let rng = MockRng::new(5);
    let user = uid("u1");
    let tenant = common::tid("t1");
    let (plaintext, _) = issue_refresh_token(
        IssueRequest {
            user_id: &user,
            tenant_id: &tenant,
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        clock.now(),
    )
    .await
    .unwrap();

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .with_refresh_store(store.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let token = svc
        .begin_password_reset("alice", "default", Duration::from_secs(300))
        .await
        .unwrap()
        .unwrap();
    assert!(
        svc.complete_password_reset(&user, &token, "A-long-new-passphrase-9!")
            .await
            .unwrap()
    );

    let refreshed = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, clock.now())
        .await;
    assert!(
        refreshed.is_err(),
        "the old refresh token must not mint a session"
    );
}

// ── password reset refusals ─────────────────────────────────────────────────

#[tokio::test]
async fn a_refused_reset_leaves_a_failed_audit_row() {
    let clock = common::test_clock();
    let r = rig(&clock);
    let refused = r
        .svc
        .complete_password_reset(&uid("u1"), "not-the-token", "A-long-new-passphrase-9!")
        .await
        .unwrap();
    assert!(!refused);
    let events = r.identity.events();
    let row = events
        .iter()
        .find(|e| e.event_type == AuthEventType::PasswordReset)
        .expect("a PasswordReset row");
    assert_eq!(row.event_status, AuthEventStatus::Failure);
    assert_eq!(
        row.error.as_ref().map(|e| e.as_str()),
        Some("token_mismatch")
    );
}

#[tokio::test]
async fn an_unknown_user_is_resolved_before_the_status_is_read() {
    let clock = common::test_clock();
    let log = CallLog::new();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_call_log(&log)
        .with_tenant(test_tenant());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let res = svc
        .complete_password_reset(&uid("ghost"), "t", "A-long-new-passphrase-9!")
        .await
        .unwrap();
    assert!(!res);
    assert!(
        !log.calls().contains(&"account_status"),
        "account_status must not run for an unknown id: {:?}",
        log.calls()
    );
}

#[tokio::test]
async fn a_reset_in_another_tenant_answers_like_an_unknown_user() {
    let clock = common::test_clock();
    let r = rig(&clock);
    let token = r
        .svc
        .begin_password_reset("alice", "default", Duration::from_secs(300))
        .await
        .unwrap()
        .unwrap();
    let res = r
        .svc
        .complete_password_reset_in_tenant(
            &uid("u1"),
            &common::tid("t2"),
            &token,
            "A-long-new-passphrase-9!",
        )
        .await;
    assert!(matches!(res, Ok(false)), "{res:?}");
    // The token was not spent.
    assert!(
        r.svc
            .complete_password_reset(&uid("u1"), &token, "A-long-new-passphrase-9!")
            .await
            .unwrap()
    );
}

// ── one hash on every path of the combined entry point ──────────────────────

#[tokio::test]
async fn login_with_password_spends_exactly_one_hash_on_every_path() {
    let clock = common::test_clock();
    let r = rig(&clock);
    let one = |outcome: Result<FactorOutcome, AuthnError<_>>| format!("{outcome:?}");

    let before = r.kdf.jobs_started();
    let unknown = one(r
        .svc
        .login_with_password("nobody", "default", "x", &test_session())
        .await);
    assert_eq!(r.kdf.jobs_started() - before, 1);

    let before = r.kdf.jobs_started();
    let wrong = one(r
        .svc
        .login_with_password("alice", "default", "wrong", &test_session())
        .await);
    assert_eq!(r.kdf.jobs_started() - before, 1);

    // Lock the account, then try the right password. Each wrong guess waits
    // out the delay the one before it earned, so each is counted.
    for delay in [1, 2] {
        r.clock.advance(axess_clock::SignedDuration::seconds(delay));
        let _ = r
            .svc
            .login_with_password("alice", "default", "wrong", &test_session())
            .await;
    }
    let before = r.kdf.jobs_started();
    let locked = one(r
        .svc
        .login_with_password("alice", "default", "Sample2+", &test_session())
        .await);
    assert_eq!(r.kdf.jobs_started() - before, 1);

    assert_eq!(unknown, wrong);
    assert_eq!(wrong, locked);
    assert_eq!(wrong, "Ok(InvalidCredential)");

    // And the right password still works for an unlocked account.
    let r2 = rig(&clock);
    let ok = r2
        .svc
        .login_with_password("alice", "default", "Sample2+", &test_session())
        .await
        .unwrap();
    assert!(matches!(ok, FactorOutcome::Authenticated), "{ok:?}");
}

// ── step-up ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn step_up_asks_an_authenticated_session_for_another_factor() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);
    // A password-only session: log in with the password method, then add TOTP.
    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), r.clock.now())
        .await;
    assert!(!session.has_completed_factor(&FactorKind::Totp).await);

    let first = r
        .svc
        .begin_step_up(&session, vec![FactorKind::Totp])
        .await
        .unwrap();
    assert_eq!(first, FactorKind::Totp);
    assert!(!session.is_authenticated().await, "mid step-up");

    let wrong = r
        .svc
        .verify_factor(&FactorCredential::OtpCode("000000".into()), &session)
        .await
        .unwrap();
    assert!(
        matches!(wrong, FactorOutcome::InvalidCredential),
        "{wrong:?}"
    );

    r.clock.advance(axess_clock::SignedDuration::seconds(60));
    let code = generate_totp_code(SECRET, r.clock.now().try_into().unwrap());
    let done = r
        .svc
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();
    assert!(matches!(done, FactorOutcome::Authenticated), "{done:?}");
    assert!(session.has_completed_factor(&FactorKind::Totp).await);
    assert!(
        session
            .authenticated_within(Duration::from_secs(5), r.clock.now())
            .await
    );
}

/// A step-up is the same person's session throughout, so what the
/// application stored in it stays. The record of the step-up's flow goes.
#[tokio::test]
async fn a_step_up_keeps_the_sessions_custom_data() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);
    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), r.clock.now())
        .await;
    let cart = serde_json::json!(["a-17"]);
    assert!(session.set_custom("cart", cart.clone()).await);

    step_up_by_totp(&r, &session).await;

    assert_eq!(session.get_custom("cart").await, Some(cart));
    assert_eq!(session.get_custom("axess.login.flow").await, None);
}

/// Step `session` up with an authenticator code.
async fn step_up_by_totp(r: &Rig, session: &AuthSession) {
    r.svc
        .begin_step_up(session, vec![FactorKind::Totp])
        .await
        .unwrap();
    let code = generate_totp_code(SECRET, r.clock.now().try_into().unwrap());
    let done = r
        .svc
        .verify_factor(&FactorCredential::OtpCode(code.into()), session)
        .await
        .unwrap();
    assert!(matches!(done, FactorOutcome::Authenticated), "{done:?}");
}

/// The tenant whose own provider the session logged in through is still that
/// login's after a step-up.
#[cfg(feature = "oauth")]
#[tokio::test]
async fn a_step_up_keeps_the_tenant_whose_provider_the_login_came_through() {
    use axess_core::authn::FederatedProvider;
    use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);
    let session = test_session();
    let claims = axess_factors::oauth::OAuthClaims {
        provider: Arc::from("sso"),
        subject: "idp-alice".to_owned(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: None,
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    };
    let login = FinishedLogin {
        claims: &claims,
        at: clock.now(),
        issuer: Some("https://idp.example.org"),
        kind: FederatedProvider::Custom("sso".to_owned()),
        begun_for: BegunFor::TenantProvider(common::tid("t1")),
    };
    leave_finished_login(&session, login).await;
    let alice = test_user("u1", "alice");
    r.svc
        .complete_oauth_login(&alice, &claims, &session)
        .await
        .unwrap();
    let record = session.get_custom("axess.oauth.login_tenant").await;
    assert!(record.is_some(), "the login leaves its record");

    step_up_by_totp(&r, &session).await;

    assert_eq!(session.get_custom("axess.oauth.login_tenant").await, record);
}

/// Custom data that leaves no room for the record of a flow.
async fn fill(session: &axess_core::session::extractor::AuthSession) {
    let room = 64 * 1024 - r#"{"cart":""}"#.len();
    assert!(session.set_custom("cart", "x".repeat(room).into()).await);
}

/// A login whose record does not fit in the session is refused at the begin.
/// Before, the begin asked for the password and the next step found no record
/// and cleared the session. The refusal is about the session, so an
/// identifier nobody has gets it too: a visitor who fills their session
/// learns nothing about who has an account. The session is cleared, since it
/// would refuse every later login as well.
#[tokio::test]
async fn a_login_whose_record_does_not_fit_is_refused_whoever_it_names() {
    let clock = common::test_clock();
    let r = rig(&clock);
    for identifier in ["alice", "nobody"] {
        let session = test_session();
        fill(&session).await;

        let begun = r.svc.begin_login(identifier, "default", &session).await;

        assert!(matches!(begun, Err(AuthnError::NoFlow)), "{begun:?}");
        assert!(session.auth_state().await.is_guest());
        assert_eq!(session.get_custom("cart").await, None, "{identifier}");

        fill(&session).await;
        let entered = r
            .svc
            .login_with_password(identifier, "default", "Sample2+", &session)
            .await;
        assert!(
            matches!(entered, Ok(FactorOutcome::InvalidCredential)),
            "{entered:?}"
        );
        assert_eq!(session.get_custom("cart").await, None, "{identifier}");
    }
}

/// The same for a step-up: the session stays signed in, with its data.
#[tokio::test]
async fn a_step_up_whose_record_does_not_fit_leaves_the_session_signed_in() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);
    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), r.clock.now())
        .await;
    fill(&session).await;
    let before = session.get_custom("cart").await;

    let begun = r.svc.begin_step_up(&session, vec![FactorKind::Totp]).await;

    assert!(matches!(begun, Err(AuthnError::NoFlow)), "{begun:?}");
    assert!(session.is_authenticated().await);
    assert_eq!(session.get_custom("cart").await, before);
}

/// A session is fresh while its last authentication is no older than the
/// window: at the window's edge it still is and a second past it is not. A
/// session nobody is signed in on, and one whose authentication is dated
/// after `now`, are never fresh.
#[tokio::test]
async fn authenticated_within_measures_the_age_of_the_last_authentication() {
    let clock = common::test_clock();
    let r = rig(&clock);
    let session = test_session();
    let window = Duration::from_secs(300);
    assert!(
        !session.authenticated_within(window, r.clock.now()).await,
        "nobody is signed in"
    );

    let signed_in_at = r.clock.now();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), signed_in_at)
        .await;
    assert!(session.authenticated_within(window, signed_in_at).await);
    assert!(
        session
            .authenticated_within(Duration::ZERO, signed_in_at)
            .await,
        "an authentication at this instant is inside any window"
    );
    r.clock.advance(axess_clock::SignedDuration::seconds(300));
    assert!(
        session.authenticated_within(window, r.clock.now()).await,
        "at the window's edge"
    );
    r.clock.advance(axess_clock::SignedDuration::seconds(1));
    assert!(
        !session.authenticated_within(window, r.clock.now()).await,
        "a second past the window"
    );
    assert!(
        !session
            .authenticated_within(
                window,
                signed_in_at.minus(axess_clock::SignedDuration::seconds(61))
            )
            .await,
        "an authentication dated far after now proves nothing fresh"
    );
}

/// A factor is as fresh as its own verification: fresh inside the window,
/// stale outside it, and never fresh for a factor that was not completed.
#[tokio::test]
async fn completed_factor_within_measures_the_factors_own_age() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);
    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), r.clock.now())
        .await;
    r.svc
        .begin_step_up(&session, vec![FactorKind::Totp])
        .await
        .unwrap();
    r.clock.advance(axess_clock::SignedDuration::seconds(60));
    let code = generate_totp_code(SECRET, r.clock.now().try_into().unwrap());
    let done = r
        .svc
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();
    assert!(matches!(done, FactorOutcome::Authenticated), "{done:?}");

    let within = |max: u64| {
        let session = session.clone();
        let now = r.clock.now();
        async move {
            session
                .completed_factor_within(&FactorKind::Totp, Duration::from_secs(max), now)
                .await
        }
    };
    assert!(within(5).await, "a fresh factor is inside the window");
    r.clock.advance(axess_clock::SignedDuration::seconds(600));
    assert!(!within(5).await, "a stale factor is outside it");
    assert!(within(3600).await);
    assert!(
        !session
            .completed_factor_within(&FactorKind::Fido2, Duration::from_secs(3600), r.clock.now())
            .await,
        "a factor never completed is never fresh"
    );
}

/// The clocks of two instances differ by a little: a sign-in, and a factor, up
/// to a minute ahead of the clock that judges it is recent, and one further
/// ahead is not.
#[tokio::test]
async fn a_sign_in_a_moment_ahead_of_the_clock_is_recent() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);
    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), r.clock.now())
        .await;
    r.svc
        .begin_step_up(&session, vec![FactorKind::Totp])
        .await
        .unwrap();
    let code = generate_totp_code(SECRET, r.clock.now().try_into().unwrap());
    let done = r
        .svc
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();
    assert!(matches!(done, FactorOutcome::Authenticated), "{done:?}");

    let max = Duration::from_secs(300);
    for (ahead, recent) in [(1, true), (60, true), (61, false), (3600, false)] {
        let now = r
            .clock
            .now()
            .plus(axess_clock::SignedDuration::seconds(-ahead));
        let signed_in = session.authenticated_within(max, now).await;
        let factor = session
            .completed_factor_within(&FactorKind::Totp, max, now)
            .await;
        assert_eq!(
            (signed_in, factor),
            (recent, recent),
            "{ahead} seconds ahead"
        );
    }
}

/// A step-up for a factor the user has not enrolled is refused. Moving the
/// session into `Authenticating` with a step nothing could ever satisfy
/// would cost the session its access and leave it no way to finish.
#[tokio::test]
async fn step_up_refuses_a_factor_the_user_has_not_enrolled() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, false);
    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), r.clock.now())
        .await;

    let res = r.svc.begin_step_up(&session, vec![FactorKind::Totp]).await;

    assert!(matches!(res, Err(AuthnError::NoFlow)), "{res:?}");
    assert!(
        session.is_authenticated().await,
        "a refused step-up leaves the session as it was"
    );
    let stamp = session.get_custom("axess.login.flow").await;
    assert!(stamp.is_none(), "no flow stamp is left behind: {stamp:?}");
}

/// A tenant's template holds no credential of the person, so a tenant made
/// with the whole default catalogue does not make its users enrolled: each
/// kind is refused, and the session keeps its access.
#[tokio::test]
async fn step_up_refuses_a_factor_only_the_tenants_template_names() {
    let clock = common::test_clock();
    let tenant = AuthnScope::Tenant(common::tid("t1"));
    let templates = default_catalog();
    let mut factors = MockFactorStore::new().with_method(&uid("u1"), password_method());
    for template in &templates {
        factors = factors.with_factor(tenant.clone(), template.default_config.clone());
    }
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    for template in templates {
        let session = test_session();
        session
            .set_authenticated(uid("u1"), common::tid("t1"), clock.now())
            .await;
        let kind = template.kind;
        let res = svc.begin_step_up(&session, vec![kind.clone()]).await;
        assert!(matches!(res, Err(AuthnError::NoFlow)), "{kind}: {res:?}");
        assert!(session.is_authenticated().await, "{kind}");
    }
}

/// Among several alternatives only the enrolled ones are asked for; the
/// first enrolled one is the answer.
#[tokio::test]
async fn step_up_keeps_only_the_enrolled_alternatives() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);
    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), r.clock.now())
        .await;

    let first = r
        .svc
        .begin_step_up(&session, vec![FactorKind::Hotp, FactorKind::Totp])
        .await
        .unwrap();
    assert_eq!(first, FactorKind::Totp, "HOTP is not enrolled");

    let code = generate_totp_code(SECRET, r.clock.now().try_into().unwrap());
    let done = r
        .svc
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();
    assert!(matches!(done, FactorOutcome::Authenticated), "{done:?}");
}

/// With several enrolled alternatives any one of them finishes the step-up,
/// not only the one the answer names first.
#[tokio::test]
async fn step_up_is_finished_by_any_enrolled_alternative() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);
    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), r.clock.now())
        .await;

    let first = r
        .svc
        .begin_step_up(&session, vec![FactorKind::Totp, FactorKind::Password])
        .await
        .unwrap();
    assert_eq!(first, FactorKind::Totp);

    let done = r
        .svc
        .verify_factor(&pw("Sample2+"), &session)
        .await
        .unwrap();
    assert!(matches!(done, FactorOutcome::Authenticated), "{done:?}");
    assert!(session.has_completed_factor(&FactorKind::Password).await);
}

/// A step-up is stamped like a login: a password replaced while the step
/// is open drops it, as it drops a half-finished login.
#[tokio::test]
async fn step_up_is_dropped_by_a_password_change() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);
    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), r.clock.now())
        .await;
    r.svc
        .begin_step_up(&session, vec![FactorKind::Totp])
        .await
        .unwrap();
    let token = r
        .svc
        .begin_password_reset("alice", "default", Duration::from_secs(300))
        .await
        .unwrap()
        .unwrap();
    assert!(
        r.svc
            .complete_password_reset(&uid("u1"), &token, "A-long-new-passphrase-9!")
            .await
            .unwrap()
    );

    let code = generate_totp_code(SECRET, r.clock.now().try_into().unwrap());
    let res = r
        .svc
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await;
    assert!(matches!(res, Err(AuthnError::NoFlow)), "{res:?}");
}

#[tokio::test]
async fn step_up_requires_an_authenticated_session() {
    let clock = common::test_clock();
    let r = rig(&clock);
    let res = r
        .svc
        .begin_step_up(&test_session(), vec![FactorKind::Totp])
        .await;
    assert!(matches!(res, Err(AuthnError::NoFlow)), "{res:?}");
}

// ── impersonation ───────────────────────────────────────────────────────────

#[tokio::test]
async fn impersonation_requires_the_session_to_be_the_admin_and_marks_the_result() {
    let clock = common::test_clock();
    let admin = common::test_user("admin", "ops");
    let target = common::test_user("u2", "bob");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(admin.clone())
        .with_user(target.clone());
    let svc = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    // An unauthenticated session is refused and audited with the actor.
    let anon = test_session();
    let res = svc
        .begin_impersonation_across_tenants(&admin.id, &target, &anon)
        .await;
    assert!(matches!(res, Err(AuthnError::NoFlow)), "{res:?}");
    assert!(!anon.is_authenticated().await);
    assert!(identity.events().iter().any(|e| {
        e.event_type == AuthEventType::Impersonation
            && e.event_status == AuthEventStatus::Failure
            && e.actor_id.as_ref() == Some(&admin.id)
    }));

    // A session authenticated as somebody else is refused too.
    let other = test_session();
    other
        .set_authenticated(uid("u2"), common::tid("t1"), clock.now())
        .await;
    let res = svc
        .begin_impersonation_across_tenants(&admin.id, &target, &other)
        .await;
    assert!(matches!(res, Err(AuthnError::NoFlow)), "{res:?}");

    // The admin's own session impersonates, keeps the admin's auth time and
    // carries the marker.
    clock.advance(axess_clock::SignedDuration::hours(2));
    let session = test_session();
    let admin_login = clock.now().minus(axess_clock::SignedDuration::hours(2));
    session
        .set_authenticated(admin.id, admin.tenant_id, admin_login)
        .await;
    svc.begin_impersonation_across_tenants(&admin.id, &target, &session)
        .await
        .unwrap();
    assert_eq!(session.user_id().await, Some(target.id));
    assert_eq!(session.impersonator().await, Some(admin.id));
    assert_eq!(session.snapshot().await.unwrap().authn_time, admin_login);

    svc.end_impersonation(&session).await.unwrap();
    assert!(!session.is_authenticated().await);
    assert_eq!(session.impersonator().await, None);
}

// ── signup does not hand over somebody else's half-made account ────────────

#[tokio::test]
async fn a_candidate_is_not_resumed_by_a_different_session() {
    let clock = common::test_clock();
    let mut candidate = test_user("u9", "carol");
    candidate.status = EntityState::Candidate;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(candidate.clone());
    let svc = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_signup_conflicts_revealed()
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let stranger = test_session();
    let outcome = svc
        .begin_signup(candidate.clone(), None, "default", &stranger)
        .await
        .unwrap();
    assert!(
        matches!(
            outcome,
            axess_core::authn::service::SignupOutcome::AlreadyExists
        ),
        "{outcome:?}"
    );
    assert!(
        stranger.user_id().await.is_none(),
        "nothing attached to the stranger"
    );
    assert!(
        identity
            .events()
            .iter()
            .any(|e| e.event_type == AuthEventType::SignupStarted
                && e.event_status == AuthEventStatus::Failure)
    );
}

// ── a token store outage answers like an unknown identifier ─────────────────

#[tokio::test]
async fn a_token_store_outage_answers_none_for_a_known_identifier_too() {
    let clock = common::test_clock();
    let r = rig(&clock);
    r.identity.arm_store_reset_token_failure();
    let known = r
        .svc
        .begin_password_reset("alice", "default", Duration::from_secs(300))
        .await;
    let unknown = r
        .svc
        .begin_password_reset("nobody", "default", Duration::from_secs(300))
        .await;
    assert!(matches!(known, Ok(None)), "{known:?}");
    assert!(matches!(unknown, Ok(None)), "{unknown:?}");
}

// ── oversized identifiers are refused like unknown ones ─────────────────────

#[tokio::test]
async fn an_oversized_reset_identifier_is_answered_as_unknown() {
    let clock = common::test_clock();
    let r = rig(&clock);
    let huge = "x".repeat(10_000);
    let res = r
        .svc
        .begin_password_reset(&huge, "default", Duration::from_secs(300))
        .await;
    assert!(matches!(res, Ok(None)), "{res:?}");
}

// ── logout under a hanging audit store ──────────────────────────────────────

/// A logout the caller gives up on during the audit write has already ended
/// the session: the cookie is a guest and the registry entry is gone.
#[tokio::test]
async fn a_logout_cancelled_during_the_audit_write_leaves_a_guest() {
    use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
    let clock = common::test_clock();

    let registry = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let svc = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), common::start())
        .await;
    let sid = session.session_key().await;
    registry
        .register(&uid("u1"), &sid, axess_core::Admission::immediate())
        .await
        .unwrap();
    assert!(session.is_authenticated().await);

    identity.arm_record_event_hang();
    let gave_up = tokio::time::timeout(Duration::from_millis(50), svc.logout(&session)).await;
    assert!(gave_up.is_err(), "the audit write never completes");

    assert!(
        !session.is_authenticated().await,
        "the session must be cleared before the audit write is awaited"
    );
    assert_ne!(session.session_key().await, sid, "and its id rotated");
    assert!(!registry.is_valid(&uid("u1"), &sid).await.unwrap());
}

/// An open step-up and a login in progress are both a session waiting for a
/// factor; `step_up_pending` tells them apart, so a route that finishes a
/// step-up never verifies a factor for a login.
#[tokio::test]
async fn step_up_pending_is_true_for_an_open_step_up_and_for_nothing_else() {
    let clock = common::test_clock();
    let r = rig_with(&clock, EntityState::Active, true);

    let guest = test_session();
    assert!(!guest.step_up_pending().await, "a guest");

    let login = test_session();
    r.svc.begin_login("alice", "default", &login).await.unwrap();
    assert!(login.authenticating_state().await.is_some());
    assert!(!login.step_up_pending().await, "a login in progress");

    let session = test_session();
    session
        .set_authenticated(uid("u1"), common::tid("t1"), r.clock.now())
        .await;
    assert!(!session.step_up_pending().await, "a signed-in session");
    r.svc
        .begin_step_up(&session, vec![FactorKind::Totp])
        .await
        .unwrap();
    assert!(session.step_up_pending().await, "an open step-up");

    r.clock.advance(axess_clock::SignedDuration::seconds(60));
    let code = generate_totp_code(SECRET, r.clock.now().try_into().unwrap());
    let done = r
        .svc
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();
    assert!(matches!(done, FactorOutcome::Authenticated), "{done:?}");
    assert!(!session.step_up_pending().await, "a finished step-up");
}

/// No method name is reserved. A stored method called what a step-up is
/// labelled is an ordinary login method: it begins a login, the login is not
/// read as a step-up, and the right password finishes it.
#[tokio::test]
async fn a_stored_method_named_as_a_step_up_is_labelled_is_an_ordinary_login_method() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(
            &uid("u1"),
            axess_core::authn::store::AuthMethod::sequential(
                "step-up",
                vec![FactorKind::Password],
                user_scope(),
            ),
        );
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    let begun = svc.begin_login("alice", "default", &session).await.unwrap();
    assert!(
        matches!(begun, LoginOutcome::FactorRequired(FactorKind::Password)),
        "{begun:?}"
    );
    assert!(session.authenticating_state().await.is_some());
    assert!(
        !session.step_up_pending().await,
        "a login is a login whatever its method is called"
    );

    let done = svc.verify_factor(&pw("Sample2+"), &session).await.unwrap();
    assert!(matches!(done, FactorOutcome::Authenticated), "{done:?}");
    assert!(session.is_authenticated().await);
}
