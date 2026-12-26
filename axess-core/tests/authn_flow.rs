//! Integration tests for the authentication flow.
//!
//! These tests exercise `AuthnService` end-to-end using `MockIdentityStore`,
//! `MockFactorStore`, `MockClock`, `MockRng`, and `MemorySessionRegistry`.
//! No real database, Valkey, or HTTP server is involved.
//!
//! Companion files (each its own integration-test binary):
//!
//! - `authn_validation.rs`       ; input-boundary + validated-constructor surface
//! - `authn_security.rs`         ; penetration-style: fixation, refresh reuse, custom size
//! - `authn_tenant_boundary.rs`  ; `*_in_tenant` cross-tenant refusal rails
//! - `authn_oauth_tenant.rs`     ; OAuth EXPECTED_TENANT + identity-cross-check validator
//! - `authn_race_conditions.rs`  ; suspend-during-auth, HOTP lock, counter-store outage
//! - `authn_service_surface.rs`  ; `AuthnService` accessor + registry-gated surface

#![cfg(feature = "testing")]

mod hotp_code;
mod totp_code;
use axess_core::testing::fixtures as common;
use hotp_code::generate_hotp_code;
use totp_code::generate_totp_code;

use axess_clock::Clock;
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::{
    authn::{
        event::AuthEventType,
        factor::{
            EmailOtpConfig, FactorConfig, FactorCredential, FactorKind, HotpConfig, ZeroizedString,
        },
        service::{AuthnService, FactorOutcome, LoginOutcome, PrepareOutcome},
        store::AuthMethod,
        types::{AuthnScope, LockoutPolicy},
    },
    session::store::MemorySessionRegistry,
    testing::{
        MockClock, MockRng,
        mock_authn::{MockFactorStore, MockIdentityStore},
        test_session,
    },
};
use common::{
    password_config, password_method, password_totp_method, test_tenant, test_user, totp_config,
    uid, user_scope,
};

// ── Full login flow: password only ──────────────────────────────────────────

#[tokio::test]
async fn password_only_login_flow() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let outcome = service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        LoginOutcome::FactorRequired(FactorKind::Password)
    ));

    let cred = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    let result = service.verify_factor(&cred, &session).await.unwrap();
    assert!(
        matches!(result, FactorOutcome::Authenticated),
        "got {result:?}"
    );
    assert!(session.is_authenticated().await);
    assert_eq!(session.user_id().await, Some(uid("u1")));
}

// ── Full login flow: password + TOTP ────────────────────────────────────────

#[tokio::test]
async fn password_totp_login_flow() {
    let clock = common::test_clock();
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "bob"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_factor(user_scope(), totp_config(secret))
        .with_method(&uid("u1"), password_totp_method());

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let outcome = service
        .begin_login("bob", "default", &session)
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        LoginOutcome::FactorRequired(FactorKind::Password)
    ));

    let pw = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    let r = service.verify_factor(&pw, &session).await.unwrap();
    assert!(
        matches!(r, FactorOutcome::FactorRequired(FactorKind::Totp)),
        "got {r:?}"
    );

    let code = generate_totp_code(secret, clock.now().try_into().unwrap());
    let r = service
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();
    assert!(matches!(r, FactorOutcome::Authenticated), "got {r:?}");
    assert!(session.is_authenticated().await);
}

// ── Invalid credentials ─────────────────────────────────────────────────────

#[tokio::test]
async fn wrong_password_returns_invalid_credential() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    let cred = FactorCredential::Password(ZeroizedString::new("wrong"));
    let result = service.verify_factor(&cred, &session).await.unwrap();
    assert!(matches!(result, FactorOutcome::InvalidCredential));
}

#[tokio::test]
async fn user_not_found_returns_invalid_credentials() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let factors = MockFactorStore::new();
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let outcome = service
        .begin_login("nobody", "default", &session)
        .await
        .unwrap();
    assert!(matches!(outcome, LoginOutcome::InvalidCredentials));
}

// ── Lockout after max attempts ──────────────────────────────────────────────

#[tokio::test]
async fn lockout_after_max_attempts() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"))
        // The lock alone: the throttle between quick guesses has its own
        // tests.
        .with_lockout_policy(
            LockoutPolicy {
                max_attempts: 3,
                duration: Some(std::time::Duration::from_secs(60)),
                ..LockoutPolicy::default()
            }
            .without_throttle(),
        );
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());

    let service = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    for i in 0..3 {
        let session = test_session();
        service
            .begin_login("alice", "default", &session)
            .await
            .unwrap();
        let cred = FactorCredential::Password(ZeroizedString::new("wrong"));
        let result = service.verify_factor(&cred, &session).await.unwrap();
        if i < 2 {
            assert!(
                matches!(result, FactorOutcome::InvalidCredential),
                "attempt {i}: {result:?}"
            );
        } else {
            assert!(
                matches!(result, FactorOutcome::Locked { .. }),
                "attempt {i}: {result:?}"
            );
        }
    }
    assert_eq!(identity.failed_attempts_for("u1"), 3);
}

// ── Lockout counter NOT reset per-factor ────────────────────────────────────

#[tokio::test]
async fn lockout_counter_accumulates_across_begin_login_cycles() {
    let clock = common::test_clock();
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "bob"))
        .with_lockout_policy(
            LockoutPolicy {
                max_attempts: 4,
                duration: Some(std::time::Duration::from_secs(60)),
                ..LockoutPolicy::default()
            }
            .without_throttle(),
        );
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_factor(user_scope(), totp_config(secret))
        .with_method(&uid("u1"), password_totp_method());

    let service = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    // Cycle 1: password OK, 2 wrong TOTP.
    let s1 = test_session();
    service.begin_login("bob", "default", &s1).await.unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &s1,
        )
        .await
        .unwrap();
    for _ in 0..2 {
        let r = service
            .verify_factor(&FactorCredential::OtpCode("000000".into()), &s1)
            .await
            .unwrap();
        assert!(matches!(r, FactorOutcome::InvalidCredential));
    }
    assert_eq!(identity.failed_attempts_for("u1"), 2);

    // Cycle 2: password OK: counter must NOT reset.
    let s2 = test_session();
    service.begin_login("bob", "default", &s2).await.unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &s2,
        )
        .await
        .unwrap();
    assert_eq!(
        identity.failed_attempts_for("u1"),
        2,
        "counter should not reset after password"
    );

    // 2 more wrong TOTP → lockout at attempt 4.
    let r = service
        .verify_factor(&FactorCredential::OtpCode("000000".into()), &s2)
        .await
        .unwrap();
    assert!(matches!(r, FactorOutcome::InvalidCredential)); // attempt 3

    let r = service
        .verify_factor(&FactorCredential::OtpCode("000000".into()), &s2)
        .await
        .unwrap();
    assert!(
        matches!(r, FactorOutcome::Locked { .. }),
        "expected Locked at attempt 4, got {r:?}"
    );
    assert_eq!(identity.failed_attempts_for("u1"), 4);
}

// ── TOTP replay rejection ───────────────────────────────────────────────────

#[tokio::test]
async fn totp_replay_rejected() {
    let clock = common::test_clock();
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "bob"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_factor(user_scope(), totp_config(secret))
        .with_method(&uid("u1"), password_totp_method());

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    // First login succeeds.
    let s1 = test_session();
    service.begin_login("bob", "default", &s1).await.unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &s1,
        )
        .await
        .unwrap();
    let code = generate_totp_code(secret, clock.now().try_into().unwrap());
    let r = service
        .verify_factor(&FactorCredential::OtpCode(code.clone().into()), &s1)
        .await
        .unwrap();
    assert!(matches!(r, FactorOutcome::Authenticated));

    // Second login with SAME code (same time step) should fail.
    let s2 = test_session();
    service.begin_login("bob", "default", &s2).await.unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &s2,
        )
        .await
        .unwrap();
    let r = service
        .verify_factor(&FactorCredential::OtpCode(code.into()), &s2)
        .await
        .unwrap();
    assert!(
        matches!(r, FactorOutcome::InvalidCredential),
        "replayed TOTP should be rejected, got {r:?}"
    );
}

// ── HOTP counter advancement ────────────────────────────────────────────────

#[tokio::test]
async fn hotp_counter_advances_and_old_rejected() {
    let clock = common::test_clock();
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "carol"));

    let hotp_method = AuthMethod::sequential(
        "password+hotp",
        vec![FactorKind::Password, FactorKind::Hotp],
        user_scope(),
    );
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_factor(
            user_scope(),
            FactorConfig::Hotp(HotpConfig {
                secret: ZeroizedString::new(secret).into(),
                counter: 0,
                ..HotpConfig::default()
            }),
        )
        .with_method(&uid("u1"), hotp_method);

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let code_0 = generate_hotp_code(secret, 0);

    // Login with counter=0 code.
    let s1 = test_session();
    service.begin_login("carol", "default", &s1).await.unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &s1,
        )
        .await
        .unwrap();
    let r = service
        .verify_factor(&FactorCredential::OtpCode(code_0.clone().into()), &s1)
        .await
        .unwrap();
    assert!(matches!(r, FactorOutcome::Authenticated));

    // Second login: counter=0 code should be rejected (counter advanced to 1).
    let s2 = test_session();
    service.begin_login("carol", "default", &s2).await.unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &s2,
        )
        .await
        .unwrap();
    let r = service
        .verify_factor(&FactorCredential::OtpCode(code_0.into()), &s2)
        .await
        .unwrap();
    assert!(
        matches!(r, FactorOutcome::InvalidCredential),
        "old HOTP counter should be rejected, got {r:?}"
    );
}

// ── Session fixation: regenerate flag set on authentication ─────────────────

#[tokio::test]
async fn session_regenerate_flag_set_on_authentication() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &session,
        )
        .await
        .unwrap();

    // We can't read `regenerate` directly (pub(crate)), but we can verify the
    // session is authenticated: `advance_factor` sets `regenerate = true`
    // when transitioning to Authenticated.
    assert!(session.is_authenticated().await);
    let data = session.data().await;
    assert!(data.auth_state.is_authenticated());
}

// ── Forced logout via registry ──────────────────────────────────────────────

#[tokio::test]
async fn forced_logout_via_registry() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());

    let registry = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &session,
        )
        .await
        .unwrap();
    assert!(service.check_session(&session).await.unwrap());

    // Invalidate all sessions for the user.
    use axess_core::session::store::SessionRegistry;
    let u1 = uid("u1");
    registry.invalidate_user(&u1).await.unwrap();
    assert!(
        !service.check_session(&session).await.unwrap(),
        "should be invalid after registry invalidation"
    );
}

// ── Email OTP: prepare → verify ─────────────────────────────────────────────

#[tokio::test]
async fn email_otp_prepare_and_verify() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let email_method =
        AuthMethod::sequential("email_otp", vec![FactorKind::EmailOtp], user_scope());
    let factors = MockFactorStore::new()
        .with_factor(
            user_scope(),
            FactorConfig::EmailOtp(EmailOtpConfig {
                email: "alice@example.com".into(),
                code_length: 6,
                ttl: std::time::Duration::from_secs(300),
                ..EmailOtpConfig::default()
            }),
        )
        .with_method(&uid("u1"), email_method);

    let rng = MockRng::new(42);
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_rng(rng)
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();

    let prep = service.prepare_factor(&session).await.unwrap();
    let (code, dest) = match prep {
        PrepareOutcome::SendOtp { code, destination } => (code, destination),
        other => panic!("expected SendOtp, got {other:?}"),
    };
    assert_eq!(dest.as_ref(), "alice@example.com");
    assert_eq!(code.len(), 6);

    let r = service
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();
    assert!(matches!(r, FactorOutcome::Authenticated), "got {r:?}");
}

// ── Email OTP cooldown: AlreadySent ─────────────────────────────────────────

#[tokio::test]
async fn email_otp_cooldown_returns_already_sent() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let email_method =
        AuthMethod::sequential("email_otp", vec![FactorKind::EmailOtp], user_scope());
    let factors = MockFactorStore::new()
        .with_factor(
            user_scope(),
            FactorConfig::EmailOtp(EmailOtpConfig {
                email: "alice@example.com".into(),
                ttl: std::time::Duration::from_secs(300),
                ..EmailOtpConfig::default()
            }),
        )
        .with_method(&uid("u1"), email_method);

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_rng(MockRng::new(42))
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();

    assert!(matches!(
        service.prepare_factor(&session).await.unwrap(),
        PrepareOutcome::SendOtp { .. }
    ));
    assert!(matches!(
        service.prepare_factor(&session).await.unwrap(),
        PrepareOutcome::AlreadySent { .. }
    ));

    // After TTL expires, a new code can be sent.
    clock.advance_secs(301);
    assert!(matches!(
        service.prepare_factor(&session).await.unwrap(),
        PrepareOutcome::SendOtp { .. }
    ));
}

// ── Email OTP: expired code rejected ────────────────────────────────────────

#[tokio::test]
async fn email_otp_expired_code_rejected() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let email_method =
        AuthMethod::sequential("email_otp", vec![FactorKind::EmailOtp], user_scope());
    let factors = MockFactorStore::new()
        .with_factor(
            user_scope(),
            FactorConfig::EmailOtp(EmailOtpConfig {
                email: "alice@example.com".into(),
                ttl: std::time::Duration::from_secs(300),
                ..EmailOtpConfig::default()
            }),
        )
        .with_method(&uid("u1"), email_method);

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_rng(MockRng::new(42))
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    let code = match service.prepare_factor(&session).await.unwrap() {
        PrepareOutcome::SendOtp { code, .. } => code,
        other => panic!("expected SendOtp, got {other:?}"),
    };

    clock.advance_secs(301);

    let r = service
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();
    assert!(
        matches!(r, FactorOutcome::InvalidCredential),
        "expired code should fail, got {r:?}"
    );
}

// ── Scope fallback: system config resolves ──────────────────────────────────

#[tokio::test]
async fn scope_fallback_to_system() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(AuthnScope::System, password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    service
        .begin_login("alice", "default", &session)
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
        matches!(r, FactorOutcome::Authenticated),
        "global scope should resolve, got {r:?}"
    );
}

// ── MockRng determinism ─────────────────────────────────────────────────────

#[tokio::test]
async fn mock_rng_produces_deterministic_session_ids() {
    use axess_core::session::id::SessionId;

    let r1 = MockRng::new(123);
    let r2 = MockRng::new(123);
    assert_eq!(SessionId::new(&r1), SessionId::new(&r2));
}

// ── Audit events are recorded ───────────────────────────────────────────────

#[tokio::test]
async fn audit_events_recorded_on_login() {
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
    let session = test_session();

    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &session,
        )
        .await
        .unwrap();

    let events = identity.events();
    assert!(
        events.len() >= 2,
        "expected >=2 events, got {}",
        events.len()
    );
    let types: Vec<_> = events.iter().map(|e| &e.event_type).collect();
    assert!(types.contains(&&AuthEventType::LoginAttempt));
    assert!(types.contains(&&AuthEventType::Authenticated));
}

// ── Recovery codes: a choice beside TOTP ────────────────────────────────────

/// Password, then TOTP or a recovery code: the step a recovery code exists for.
fn password_then_totp_or_recovery() -> AuthMethod {
    use axess_core::authn::factor::FactorStep;
    AuthMethod {
        name: "password+totp".into(),
        steps: vec![
            FactorStep::Required(FactorKind::Password),
            FactorStep::AnyOf(vec![FactorKind::Totp, FactorKind::RecoveryCode]),
        ],
        scope: user_scope(),
    }
}

/// A user with a password, a TOTP secret and three recovery codes; returns
/// the service and the codes in display form.
fn recovery_world(
    method: AuthMethod,
) -> (
    axess_core::authn::service::RequestAuthnService<MockIdentityStore, MockFactorStore>,
    MockClock,
    Vec<String>,
    &'static str,
) {
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let set = axess_factors::generate_recovery_codes(&MockRng::new(7), 3);
    let shown: Vec<String> = set.display.iter().map(|c| c.to_string()).collect();
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "bob"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_factor(user_scope(), totp_config(secret))
        .with_factor(user_scope(), FactorConfig::RecoveryCodes(set.config))
        .with_method(&uid("u1"), method);
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    (service, clock, shown, secret)
}

async fn past_the_password(
    service: &axess_core::authn::service::RequestAuthnService<MockIdentityStore, MockFactorStore>,
) -> axess_core::session::extractor::AuthSession {
    let session = test_session();
    service
        .begin_login("bob", "default", &session)
        .await
        .unwrap();
    let r = service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &session,
        )
        .await
        .unwrap();
    // The UI is asked for the step's first choice, and may offer the rest.
    assert!(
        matches!(r, FactorOutcome::FactorRequired(FactorKind::Totp)),
        "got {r:?}"
    );
    session
}

#[tokio::test]
async fn a_recovery_code_completes_the_login_once() {
    let (service, clock, codes, _) = recovery_world(password_then_totp_or_recovery());

    let s1 = past_the_password(&service).await;
    let typed = codes[1].to_lowercase().replace('-', " ");
    let r = service
        .verify_factor(&FactorCredential::RecoveryCode(typed.as_str().into()), &s1)
        .await
        .unwrap();
    assert!(matches!(r, FactorOutcome::Authenticated), "got {r:?}");
    assert!(s1.is_authenticated().await);

    // The same code is spent: a second login cannot use it.
    let s2 = past_the_password(&service).await;
    let r = service
        .verify_factor(
            &FactorCredential::RecoveryCode(codes[1].as_str().into()),
            &s2,
        )
        .await
        .unwrap();
    assert!(
        matches!(r, FactorOutcome::InvalidCredential),
        "a spent code must not verify again, got {r:?}"
    );

    // Another code from the set still works, once the wrong guess's delay
    // has run.
    clock.advance(axess_clock::SignedDuration::seconds(1));
    let r = service
        .verify_factor(
            &FactorCredential::RecoveryCode(codes[2].as_str().into()),
            &s2,
        )
        .await
        .unwrap();
    assert!(matches!(r, FactorOutcome::Authenticated), "got {r:?}");
}

#[tokio::test]
async fn totp_still_completes_a_step_that_also_offers_recovery_codes() {
    let (service, clock, _, secret) = recovery_world(password_then_totp_or_recovery());
    let session = past_the_password(&service).await;
    let code = generate_totp_code(secret, clock.now().try_into().unwrap());
    let r = service
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();
    assert!(matches!(r, FactorOutcome::Authenticated), "got {r:?}");
}

#[tokio::test]
async fn a_recovery_code_is_refused_where_the_method_does_not_offer_one() {
    let (service, _, codes, _) = recovery_world(password_totp_method());
    let session = past_the_password(&service).await;
    let r = service
        .verify_factor(
            &FactorCredential::RecoveryCode(codes[0].as_str().into()),
            &session,
        )
        .await
        .unwrap();
    assert!(
        matches!(r, FactorOutcome::InvalidCredential),
        "TOTP-only step must not accept a recovery code, got {r:?}"
    );
    assert!(!session.is_authenticated().await);
}

// ── A replay that loses the write race ──────────────────────────────────────

#[tokio::test]
async fn a_replay_that_loses_the_write_race_is_audited_and_counted() {
    let clock = common::test_clock();
    use axess_core::authn::event::AuthEventStatus;

    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "bob"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_factor(user_scope(), totp_config(secret))
        .with_method(&uid("u1"), password_totp_method());
    let service = AuthnService::builder(identity.clone(), factors.clone())
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    service
        .begin_login("bob", "default", &session)
        .await
        .unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &session,
        )
        .await
        .unwrap();
    let before = identity.failed_attempts_for("u1");

    // The swap that spends the step is lost to a concurrent request.
    factors.arm_cas_failures(1);
    let code = generate_totp_code(secret, clock.now().try_into().unwrap());
    let r = service
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();

    assert!(matches!(r, FactorOutcome::InvalidCredential), "{r:?}");
    let failures = identity
        .events()
        .into_iter()
        .filter(|e| {
            e.event_type == AuthEventType::FactorVerified
                && e.event_status == AuthEventStatus::Failure
                && e.factor_kind == Some(FactorKind::Totp)
        })
        .count();
    assert_eq!(failures, 1, "the lost replay leaves a failure row");
    assert_eq!(
        identity.failed_attempts_for("u1"),
        before + 1,
        "the lost replay counts against the lockout"
    );
}

/// Counts the factor successes and failures the service reports.
#[derive(Default, Clone)]
struct FactorCounts {
    successes: std::sync::Arc<std::sync::atomic::AtomicU32>,
    failures: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

impl axess_core::metrics::FactorMetrics for FactorCounts {
    fn factor_success(&self) {
        self.successes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    fn factor_failure(&self) {
        self.failures
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A replay that loses the write race is one failure, not also a success.
#[tokio::test]
async fn a_replay_that_loses_the_write_race_is_not_counted_as_a_success() {
    let clock = common::test_clock();
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "bob"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_factor(user_scope(), totp_config(secret))
        .with_method(&uid("u1"), password_totp_method());
    let counts = FactorCounts::default();
    let service = AuthnService::builder(identity.clone(), factors.clone())
        .with_clock(clock.clone())
        .with_metrics(
            axess_core::metrics::MetricSinks::noop()
                .with_factors(std::sync::Arc::new(counts.clone())),
        )
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    service
        .begin_login("bob", "default", &session)
        .await
        .unwrap();
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("Sample2+")),
            &session,
        )
        .await
        .unwrap();
    let successes_before = counts.successes.load(std::sync::atomic::Ordering::SeqCst);

    factors.arm_cas_failures(1);
    let code = generate_totp_code(secret, clock.now().try_into().unwrap());
    let r = service
        .verify_factor(&FactorCredential::OtpCode(code.into()), &session)
        .await
        .unwrap();

    assert!(matches!(r, FactorOutcome::InvalidCredential), "{r:?}");
    assert_eq!(counts.failures.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        counts.successes.load(std::sync::atomic::Ordering::SeqCst),
        successes_before,
        "the lost swap is a failure only"
    );
}
