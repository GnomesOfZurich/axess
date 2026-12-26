#![cfg(feature = "testing")]
//! Input-boundary validation, validated-constructor surface, session-config
//! builder rejections, and the `MemorySessionStore` auto-purge trigger.

mod hotp_code;
mod totp_code;
use axess_core::session::SessionKey;
use axess_core::testing::fixtures as common;
use totp_code::generate_totp_code;

use axess_clock::Clock;
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::{
    factor::{FactorCredential, FactorKind, ZeroizedString},
    ids::{TenantId, UserId},
    service::{AuthnService, LoginOutcome},
    store::AuthMethod,
    types::{EntityState, Tenant, User},
};
use axess_core::testing::mock_authn::make_password_service_on;
use axess_core::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use axess_core::validation::MAX_OTP_CODE_BYTES;
use common::{password_config, test_tenant, test_user, tid, totp_config, uid, user_scope};

// ── Input boundaries ────────────────────────────────────────────────────────

#[tokio::test]
async fn oversized_identifier_returns_invalid_credentials() {
    let service = make_password_service_on(
        std::sync::Arc::new(common::test_clock()),
        "u1",
        "alice",
        "secret",
    );
    let session = test_session();

    // 300-byte identifier should be rejected (limit is 256).
    let huge_identifier = "a".repeat(300);
    let outcome = service
        .begin_login(&huge_identifier, "default", &session)
        .await
        .unwrap();
    assert!(matches!(outcome, LoginOutcome::InvalidCredentials));
}

#[tokio::test]
async fn empty_identifier_returns_invalid_credentials() {
    let service = make_password_service_on(
        std::sync::Arc::new(common::test_clock()),
        "u1",
        "alice",
        "secret",
    );
    let session = test_session();

    let outcome = service.begin_login("", "t1", &session).await.unwrap();
    assert!(matches!(outcome, LoginOutcome::InvalidCredentials));
}

#[tokio::test]
async fn oversized_password_rejected_before_argon2() {
    let service = make_password_service_on(
        std::sync::Arc::new(common::test_clock()),
        "u1",
        "alice",
        "secret",
    );
    let session = test_session();

    service.begin_login("alice", "t1", &session).await.unwrap();

    // 2000-byte password should be rejected before reaching Argon2.
    let huge_password = "a".repeat(2000);
    let result = service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new(huge_password)),
            &session,
        )
        .await
        .unwrap();
    assert!(matches!(
        result,
        axess_core::authn::service::FactorOutcome::InvalidCredential
    ));
}

/// The current code with spaces after it is still the current code, so only
/// the length limit refuses it: one byte past the limit it is a wrong
/// credential, at the limit it completes the login.
#[tokio::test]
async fn oversized_otp_code_rejected() {
    let clock = common::test_clock();
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    // Start a password+TOTP flow to get into Authenticating state with TOTP pending.
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("secret"))
        .with_factor(user_scope(), totp_config(secret))
        .with_method(
            &uid("u1"),
            AuthMethod::sequential(
                "pw+totp",
                vec![FactorKind::Password, FactorKind::Totp],
                user_scope(),
            ),
        );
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
            &FactorCredential::Password(ZeroizedString::new("secret")),
            &session,
        )
        .await
        .unwrap();

    let padded = |len: usize| {
        let code = generate_totp_code(secret, clock.now().try_into().unwrap());
        FactorCredential::OtpCode(format!("{code:<len$}").into())
    };
    let result = service
        .verify_factor(&padded(MAX_OTP_CODE_BYTES + 1), &session)
        .await
        .unwrap();
    assert!(
        matches!(
            result,
            axess_core::authn::service::FactorOutcome::InvalidCredential
        ),
        "{result:?}"
    );

    // The wrong attempt earned a delay of a second; let it pass.
    clock.advance_secs(2);
    let result = service
        .verify_factor(&padded(MAX_OTP_CODE_BYTES), &session)
        .await
        .unwrap();
    assert!(
        matches!(
            result,
            axess_core::authn::service::FactorOutcome::Authenticated
        ),
        "{result:?}"
    );
}

// ── Newtype invariants ──────────────────────────────────────────────────────

/// UserId type-system rejects empty id at construction time.
#[test]
fn user_id_rejects_empty() {
    assert!(UserId::try_new("").is_err());
}

/// User::validate rejects control characters in identifier.
#[test]
fn user_validate_rejects_control_chars() {
    let now = common::start();
    let user = User {
        id: uid("u1"),
        tenant_id: tid("t1"),
        identifier: "alice\x00admin".into(),
        display_name: "Alice".into(),
        status: EntityState::Active,
        webauthn_id: None,
        created_by: UserId::system(),
        created_at: now,
        updated_by: UserId::system(),
        updated_at: now,
    };
    assert!(user.validate().is_err());
}

/// TenantId type-system rejects empty id at construction time.
#[test]
fn tenant_id_rejects_empty() {
    assert!(TenantId::try_new("").is_err());
}

/// Valid User passes validation.
#[test]
fn user_validate_accepts_valid() {
    let user = test_user("u1", "alice");
    assert!(user.validate().is_ok());
}

// ── Validated constructors ──────────────────────────────────────────────────

#[test]
fn user_new_validates_and_returns_ok() {
    // UUID-shaped ids are required since `UserId`/`TenantId` are Uuid newtypes;
    // use v5-derived stable test fixtures from `axess_core::authn::ids::testing`.
    let uid = axess_core::authn::ids::testing::user("u1").to_string();
    let tid = axess_core::authn::ids::testing::tenant("t1").to_string();
    let user = User::new(
        uid,
        tid,
        "alice",
        "Alice",
        EntityState::Active,
        UserId::system(),
        common::start(),
    );
    assert!(user.is_ok());
    assert_eq!(user.unwrap().identifier.as_ref(), "alice");
}

#[test]
fn user_new_rejects_empty_id() {
    let tid = axess_core::authn::ids::testing::tenant("t1").to_string();
    let result = User::new(
        "",
        tid,
        "alice",
        "Alice",
        EntityState::Active,
        UserId::system(),
        common::start(),
    );
    assert!(result.is_err());
}

#[test]
fn user_new_rejects_control_chars_in_identifier() {
    let uid = axess_core::authn::ids::testing::user("u1").to_string();
    let tid = axess_core::authn::ids::testing::tenant("t1").to_string();
    let result = User::new(
        uid,
        tid,
        "alice\x00admin",
        "Alice",
        EntityState::Active,
        UserId::system(),
        common::start(),
    );
    assert!(result.is_err());
}

#[test]
fn tenant_new_validates_and_returns_ok() {
    let tid = axess_core::authn::ids::testing::tenant("t1").to_string();
    let tenant = Tenant::new(
        tid,
        "default",
        "Test Tenant",
        EntityState::Active,
        UserId::system(),
        common::start(),
    );
    assert!(tenant.is_ok());
}

#[test]
fn tenant_new_rejects_empty_identifier() {
    let tid = axess_core::authn::ids::testing::tenant("t1").to_string();
    let result = Tenant::new(
        tid,
        "",
        "Test",
        EntityState::Active,
        UserId::system(),
        common::start(),
    );
    assert!(result.is_err());
}

// ── SessionConfig builder ──────────────────────────────────────────────────

/// SessionConfig builder rejects zero TTL.
#[test]
#[should_panic(expected = "ttl must be > 0")]
fn session_config_rejects_zero_ttl() {
    use axess_core::session::config::SessionConfig;
    SessionConfig::builder()
        .ttl(std::time::Duration::ZERO)
        .build();
}

/// SessionConfig builder rejects empty cookie name.
#[test]
#[should_panic(expected = "cookie_name must not be empty")]
fn session_config_rejects_empty_cookie_name() {
    use axess_core::session::config::SessionConfig;
    SessionConfig::builder().cookie_name("").build();
}

/// SessionConfig builder accepts valid configuration.
#[test]
fn session_config_accepts_valid() {
    use axess_core::session::config::SessionConfig;
    let config = SessionConfig::builder()
        .ttl(std::time::Duration::from_secs(3600))
        .build();
    assert_eq!(config.ttl(), std::time::Duration::from_secs(3600));
}

// ── MemorySessionStore auto-purge ──────────────────────────────────────────

/// MemorySessionStore auto-purges expired sessions after many writes.
#[tokio::test]
async fn memory_store_auto_purges_expired_sessions() {
    use axess_core::session::data::SessionData;
    use axess_core::session::id::SessionId;
    use axess_core::session::store::{MemorySessionStore, SessionStore};
    use axess_core::testing::MockRng;
    use std::sync::Arc;

    // DST shape: anchor the clock, save with a short finite TTL, then
    // advance past expiry before the auto-purge trigger fires.
    let clock = Arc::new(common::test_clock());
    let store = MemorySessionStore::new().with_clock(clock.clone());
    let rng = MockRng::new(1);

    let expired_id = SessionId::new(&rng);
    store
        .save(
            &SessionKey::of(&expired_id),
            &SessionData::default(),
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();

    // Advance past `expires_at` so the next 1024 saves see this row
    // as expired during auto-purge.
    clock.advance_secs(11);

    // Write 1024+ sessions to trigger auto-purge.
    for i in 0..1025 {
        let rng_i = MockRng::new(1000 + i);
        let id = SessionId::new(&rng_i);
        store
            .save(
                &SessionKey::of(&id),
                &SessionData::default(),
                std::time::Duration::from_secs(3600),
            )
            .await
            .unwrap();
    }

    let loaded = store.load(&SessionKey::of(&expired_id)).await.unwrap();
    assert!(loaded.is_none(), "expired session should have been purged");
}
