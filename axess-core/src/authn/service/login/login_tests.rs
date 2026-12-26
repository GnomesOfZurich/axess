//! `login_tests`: the unit tests of `login.rs`, kept beside it per the
//! 200-line inline-test rule in AGENTS.md.

//! Pin the cheap, observable surfaces of `login.rs`:
//! `check_session` (all branches), `logout` (registry invalidation),
//! `find_user_with_timing_equalization` (real-user lookup).
//!
//! `prepare_factor` and `verify_factor` need a factor-pipeline harness
//! with a `MockClock` and a fixture per factor; their tests are the
//! integration tests under `tests/` and `factor_pipeline/tests/`.
use super::super::AuthnService;
use super::*;
use crate::authn::RequestAudit;
use crate::authn::ids::{TenantId, UserId};
use crate::authn::types::{EntityState, LockoutPolicy, Tenant, User};
use crate::authn::{AuditContext, RequestAuthnService};
use crate::session::extractor::AuthSession;
use crate::session::layer::{SessionHandle, SessionInner};
use crate::session::store::MemorySessionRegistry;
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use std::sync::Arc;

fn fixture_user_id() -> UserId {
    axess_identity::testing::user("u-login")
}

fn fixture_tenant_id() -> TenantId {
    axess_identity::testing::tenant("t-login")
}

fn make_session() -> AuthSession {
    let inner = SessionInner::detached(Arc::new(axess_rng::SystemRng));
    AuthSession::from_handle(SessionHandle::new(inner))
}

async fn authenticated_session() -> AuthSession {
    let session = make_session();
    session
        .set_authenticated(
            fixture_user_id(),
            fixture_tenant_id(),
            axess_clock::testing::MockClock::reference_time(),
        )
        .await;
    session
}

fn build_user(user_id: &UserId, tenant_id: &TenantId, identifier: &str) -> User {
    let now = axess_clock::testing::MockClock::reference_time();
    User {
        id: *user_id,
        tenant_id: *tenant_id,
        identifier: identifier.into(),
        display_name: identifier.into(),
        status: EntityState::Active,
        webauthn_id: None,
        created_by: UserId::system(),
        created_at: now,
        updated_by: UserId::system(),
        updated_at: now,
    }
}

fn build_tenant(tenant_id: TenantId, identifier: &str) -> Tenant {
    let now = axess_clock::testing::MockClock::reference_time();
    Tenant {
        id: tenant_id,
        identifier: identifier.into(),
        display_name: identifier.into(),
        status: EntityState::Active,
        created_by: UserId::system(),
        created_at: now,
        updated_by: UserId::system(),
        updated_at: now,
    }
}

fn build_service_with_identity(
    identity: MockIdentityStore,
) -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    build_service_builder(identity)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

/// The builder form, for tests that configure before building.
fn build_service_builder(
    identity: MockIdentityStore,
) -> crate::authn::service::AuthnServiceBuilder<MockIdentityStore, MockFactorStore> {
    AuthnService::builder(identity, MockFactorStore::new())
}

// ── check_session ─────────────────────────────────────

/// Kills the body `-> true` / `delete !`: unauthenticated
/// session must return `false`.
#[tokio::test]
async fn check_session_unauthenticated_returns_false() {
    let service = build_service_with_identity(MockIdentityStore::new());
    let session = make_session();
    assert!(!service.check_session(&session).await.unwrap());
}

/// Kills the mutant `-> false`: authenticated session with no
/// registry must return `true`.
#[tokio::test]
async fn check_session_authenticated_no_registry_returns_true() {
    let service = build_service_with_identity(MockIdentityStore::new());
    let session = authenticated_session().await;
    assert!(service.check_session(&session).await.unwrap());
}

/// Authenticated session + registry rejection → false. Pins the
/// `reg.is_valid` propagation.
#[tokio::test]
async fn check_session_registry_rejection_returns_false() {
    let service = build_service_builder(MockIdentityStore::new())
        .with_registry(MemorySessionRegistry::new())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = authenticated_session().await;
    assert!(
        !service.check_session(&session).await.unwrap(),
        "registry rejection must invalidate the session"
    );
}

/// Authenticated session + registry acceptance → true.
#[tokio::test]
async fn check_session_registry_acceptance_returns_true() {
    let registry = MemorySessionRegistry::new();
    let session = authenticated_session().await;
    let sid = session.session_key().await;
    crate::session::store::SessionRegistry::register(
        &registry,
        &fixture_user_id(),
        &sid,
        crate::Admission::immediate(),
    )
    .await
    .unwrap();

    let service = build_service_builder(MockIdentityStore::new())
        .with_registry(registry)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    assert!(service.check_session(&session).await.unwrap());
}

/// A registry that does not answer, and a session the layer could not check,
/// are neither: a handler that asks does not tell the person that they are
/// signed out.
#[tokio::test]
async fn check_session_without_an_answer_is_unverified() {
    use crate::authn::SessionUnverified;
    use crate::testing::registry_double::{RegistryDouble, Step};

    let service = build_service_builder(MockIdentityStore::new())
        .with_registry(RegistryDouble::new().before(|_, _| async { Step::Fail("down") }))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = authenticated_session().await;
    assert_eq!(
        service.check_session(&session).await,
        Err(SessionUnverified)
    );

    let service = build_service_with_identity(MockIdentityStore::new());
    let session = AuthSession::from_handle(SessionHandle::new(SessionInner::detached_unverified()));

    assert_eq!(
        service.check_session(&session).await,
        Err(SessionUnverified)
    );
}

// ── logout ────────────────────────────────────────────

/// Kills the mutant `-> Ok(())`: `logout` must (a) succeed for an
/// authenticated session and (b) actually invalidate the user's
/// sessions in the registry. The mutation returns `Ok(())` without
/// touching the registry; observable via `registry.is_valid`
/// flipping from `true` (before) to `false` (after).
#[tokio::test]
async fn logout_invalidates_user_in_registry() {
    use crate::session::store::SessionRegistry;

    let identity = MockIdentityStore::new()
        .with_tenant(build_tenant(fixture_tenant_id(), "t-login"))
        .with_user(build_user(
            &fixture_user_id(),
            &fixture_tenant_id(),
            "u-login",
        ))
        .with_lockout_policy(LockoutPolicy::default());

    let registry = MemorySessionRegistry::new();
    let session = authenticated_session().await;
    let sid = session.session_key().await;
    registry
        .register(&fixture_user_id(), &sid, crate::Admission::immediate())
        .await
        .unwrap();
    assert!(registry.is_valid(&fixture_user_id(), &sid).await.unwrap());

    let service = build_service_builder(identity)
        .with_registry(registry.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    service.logout(&session).await.expect("logout must succeed");

    assert!(
        !registry.is_valid(&fixture_user_id(), &sid).await.unwrap(),
        "logout must invalidate the user in the registry; \
             the `Ok(())` mutation skips this side effect"
    );
}

// ── find_user_with_timing_equalization ────────────────

// ── begin_login input guard ─────────────────────────

/// Kills the `||` / `>` mutations: an oversized identifier
/// or oversized tenant_identifier must reject as
/// `InvalidCredentials` *before* hitting the database. Every
/// mutation in the early-reject chain (`|| → &&`, `> → ==`,
/// `> → >=`) flips the outcome on either an empty input (admitted
/// when it should reject) or a one-byte-over input (rejected
/// when it should still admit / vice versa).
#[tokio::test]
async fn begin_login_rejects_oversized_identifier() {
    use crate::validation::MAX_IDENTIFIER_BYTES;
    let service = build_service_with_identity(MockIdentityStore::new());
    let session = make_session();
    let huge_identifier = "x".repeat(MAX_IDENTIFIER_BYTES + 1);

    let outcome = service
        .begin_login(&huge_identifier, "t-login", &session)
        .await
        .expect("oversized identifier must reject cleanly");
    assert!(
        matches!(outcome, LoginOutcome::InvalidCredentials),
        "identifier longer than MAX_IDENTIFIER_BYTES must reject; \
             `> → ==/>=` mutants would admit at the boundary. got: {outcome:?}"
    );
}

/// Empty identifier must reject. Discriminates `|| → &&`: with
/// `&&` the guard requires *all* conditions, so an empty
/// identifier alone wouldn't trip the guard.
#[tokio::test]
async fn begin_login_rejects_empty_identifier() {
    let service = build_service_with_identity(MockIdentityStore::new());
    let session = make_session();
    let outcome = service
        .begin_login("", "t-login", &session)
        .await
        .expect("empty identifier must reject cleanly");
    assert!(
        matches!(outcome, LoginOutcome::InvalidCredentials),
        "empty identifier must reject; `|| → &&` mutant would admit"
    );
}

/// Oversized tenant_identifier must reject. Discriminates the
/// second `>` mutation.
#[tokio::test]
async fn begin_login_rejects_oversized_tenant_identifier() {
    use crate::validation::MAX_IDENTIFIER_BYTES;
    let service = build_service_with_identity(MockIdentityStore::new());
    let session = make_session();
    let huge_tenant = "y".repeat(MAX_IDENTIFIER_BYTES + 1);
    let outcome = service
        .begin_login("alice", &huge_tenant, &session)
        .await
        .expect("oversized tenant must reject cleanly");
    assert!(
        matches!(outcome, LoginOutcome::InvalidCredentials),
        "tenant_identifier longer than MAX_IDENTIFIER_BYTES must reject"
    );
}

/// Empty tenant_identifier must reject. Companion to the empty
/// identifier test.
#[tokio::test]
async fn begin_login_rejects_empty_tenant_identifier() {
    let service = build_service_with_identity(MockIdentityStore::new());
    let session = make_session();
    let outcome = service
        .begin_login("alice", "", &session)
        .await
        .expect("empty tenant must reject cleanly");
    assert!(
        matches!(outcome, LoginOutcome::InvalidCredentials),
        "empty tenant_identifier must reject"
    );
}

/// Kills the mutant `-> Ok(None)`: when the user EXISTS, the
/// helper must surface `Some(user)`. The mutation always returns
/// `None`, which collapses `begin_login` to the user-not-found arm.
/// With the original body and a configured user (but no factor
/// methods registered), `begin_login` continues past the lookup and
/// stops at the no-methods gate, which writes a different audit row.
#[tokio::test]
async fn begin_login_finds_existing_user_via_timing_equalized_path() {
    let user_id = fixture_user_id();
    let tenant_id = fixture_tenant_id();
    let tenant_identifier = "t-login";
    let user_identifier = "alice@example.test";
    let identity = MockIdentityStore::new()
        .with_tenant(build_tenant(tenant_id, tenant_identifier))
        .with_user(build_user(&user_id, &tenant_id, user_identifier))
        .with_lockout_policy(LockoutPolicy::default());

    let observer = identity.clone();
    let service = build_service_with_identity(identity);
    let session = make_session();

    let result = service
        .begin_login(user_identifier, tenant_identifier, &session)
        .await;

    // A user with no methods answers like an unknown one on the wire
    // (`InvalidCredentials`), so the two are told apart by the audit row:
    // the real user reaches the no-methods gate, the mutation does not.
    assert!(
        matches!(result, Ok(LoginOutcome::InvalidCredentials)),
        "no methods must not be distinguishable by outcome. got: {result:?}"
    );
    let events = observer.events();
    let last = events.last().expect("an audit row for the refusal");
    assert_eq!(
        last.error,
        Some(crate::authn::event::AuthFailureReason::NoFactorsConfigured),
        "the real user must reach the no-methods gate past the user-lookup"
    );
}
