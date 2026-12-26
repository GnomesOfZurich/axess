//! What `begin_login`, `logout` and the account-state checks reveal and
//! permit: one answer for every way a login can fail before credentials,
//! per-session logout, and suspensions that end.

use super::super::AuthnService;
use super::*;
use crate::authn::RequestAudit;
use crate::authn::event::{AuthEventStatus, AuthEventType, AuthFailureReason};
use crate::authn::ids::{TenantId, UserId};
use crate::authn::store::IdentityAuthnLog as _;
use crate::authn::types::{EntityState, LockoutPolicy, StatusDetail, Tenant, User};
use crate::authn::{AuditContext, RequestAuthnService};
use crate::session::extractor::AuthSession;
use crate::session::layer::{SessionHandle, SessionInner};
use crate::session::store::{MemorySessionRegistry, SessionRegistry};
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_clock::testing::Shift;
use std::sync::Arc;

fn uid() -> UserId {
    axess_identity::testing::user("u-sec")
}

fn tid() -> TenantId {
    axess_identity::testing::tenant("t-sec")
}

fn session() -> AuthSession {
    let inner = SessionInner::detached(Arc::new(axess_rng::SystemRng));
    AuthSession::from_handle(SessionHandle::new(inner))
}

fn user(status: EntityState) -> User {
    let now = axess_clock::testing::MockClock::reference_time();
    User {
        id: uid(),
        tenant_id: tid(),
        identifier: "alice".into(),
        display_name: "alice".into(),
        status,
        webauthn_id: None,
        created_by: UserId::system(),
        created_at: now,
        updated_by: UserId::system(),
        updated_at: now,
    }
}

fn tenant(status: EntityState) -> Tenant {
    let now = axess_clock::testing::MockClock::reference_time();
    Tenant {
        id: tid(),
        identifier: "acme".into(),
        display_name: "acme".into(),
        status,
        created_by: UserId::system(),
        created_at: now,
        updated_by: UserId::system(),
        updated_at: now,
    }
}

fn suspended(until: Option<axess_clock::Timestamp>) -> EntityState {
    EntityState::Suspended(
        StatusDetail::administrative(
            "hold",
            axess_clock::testing::MockClock::reference_time()
                .minus(axess_clock::SignedDuration::days(2)),
        )
        .with_until(until.map(axess_clock::Until::At)),
    )
}

/// A suspension a store materialised from a failed-attempt lockout.
fn lockout_suspension(until: Option<axess_clock::Timestamp>) -> EntityState {
    EntityState::Suspended(
        StatusDetail::lockout(
            "too many failures",
            axess_clock::testing::MockClock::reference_time()
                .minus(axess_clock::SignedDuration::days(2)),
        )
        .with_until(until.map(axess_clock::Until::At)),
    )
}

fn identity(t: EntityState, u: EntityState) -> MockIdentityStore {
    MockIdentityStore::new()
        .with_clock(axess_clock::testing::MockClock::at_reference())
        .with_tenant(tenant(t))
        .with_user(user(u))
        .with_lockout_policy(LockoutPolicy::default())
}

fn service(identity: MockIdentityStore) -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(axess_clock::testing::MockClock::at_reference())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

#[tokio::test]
async fn known_user_without_methods_answers_like_an_unknown_user() {
    let known = service(identity(EntityState::Active, EntityState::Active))
        .begin_login("alice", "acme", &session())
        .await;
    let unknown = service(identity(EntityState::Active, EntityState::Active))
        .begin_login("nobody", "acme", &session())
        .await;
    assert!(
        matches!(known, Ok(LoginOutcome::InvalidCredentials)),
        "{known:?}"
    );
    assert!(
        matches!(unknown, Ok(LoginOutcome::InvalidCredentials)),
        "{unknown:?}"
    );
}

#[tokio::test]
async fn suspended_tenant_answers_like_an_unknown_tenant() {
    let id = identity(suspended(None), EntityState::Active);
    let observer = id.clone();
    let suspended_tenant = service(id).begin_login("alice", "acme", &session()).await;
    let unknown_tenant = service(identity(EntityState::Active, EntityState::Active))
        .begin_login("alice", "no-such-tenant", &session())
        .await;
    assert!(
        matches!(suspended_tenant, Ok(LoginOutcome::InvalidCredentials)),
        "{suspended_tenant:?}"
    );
    assert!(
        matches!(unknown_tenant, Ok(LoginOutcome::InvalidCredentials)),
        "{unknown_tenant:?}"
    );
    assert_eq!(
        observer.events().last().and_then(|e| e.error.clone()),
        Some(AuthFailureReason::NotActive),
        "the audit row keeps the real reason"
    );
}

#[tokio::test]
async fn an_ended_suspension_no_longer_blocks_login() {
    let past = axess_clock::testing::MockClock::reference_time()
        .minus(axess_clock::SignedDuration::minutes(1));
    let id = identity(EntityState::Active, suspended(Some(past)));
    let observer = id.clone();
    let outcome = service(id).begin_login("alice", "acme", &session()).await;
    // It gets past the status gate to the no-methods gate, which has no
    // methods configured in this fixture.
    assert!(
        matches!(outcome, Ok(LoginOutcome::InvalidCredentials)),
        "{outcome:?}"
    );
    assert_eq!(
        observer.events().last().and_then(|e| e.error.clone()),
        Some(AuthFailureReason::NoFactorsConfigured)
    );
}

/// The audit rows of a locked login attempt: status `Locked`, which the
/// store enforces and a SOC query can filter on.
fn locked_rows(store: &MockIdentityStore) -> usize {
    store
        .events()
        .iter()
        .filter(|e| {
            matches!(e.event_type, AuthEventType::LoginAttempt)
                && matches!(e.event_status, AuthEventStatus::Locked)
        })
        .count()
}

#[tokio::test]
async fn a_running_suspension_still_blocks_login_and_answers_like_an_unknown_identifier() {
    // Answering `Locked` to a caller who has proved nothing tells them the
    // account exists and that someone, perhaps they, has been guessing at
    // it. By default `begin_login` conceals the lockout behind the answer an
    // unknown identifier gets; the audit row still says `Locked`.
    let future = axess_clock::testing::MockClock::reference_time()
        .plus(axess_clock::SignedDuration::hours(1));
    let id = identity(EntityState::Active, suspended(Some(future)));
    let observer = id.clone();
    let outcome = service(id).begin_login("alice", "acme", &session()).await;
    let unknown = service(identity(EntityState::Active, EntityState::Active))
        .begin_login("nobody", "acme", &session())
        .await;
    assert!(
        matches!(outcome, Ok(LoginOutcome::InvalidCredentials)),
        "a locked account must answer as an unknown identifier does: {outcome:?}"
    );
    assert!(matches!(unknown, Ok(LoginOutcome::InvalidCredentials)));
    assert_eq!(locked_rows(&observer), 1, "the audit row keeps the lockout");
}

#[tokio::test]
async fn a_counter_lockout_is_concealed_on_begin_by_default() {
    let id =
        identity(EntityState::Active, EntityState::Active).with_lockout_policy(LockoutPolicy {
            max_attempts: 3,
            duration: None,
            ..LockoutPolicy::default()
        });
    let observer = id.clone();
    for _ in 0..3 {
        id.record_failed_attempt(&uid(), &crate::authn::types::LockoutPolicy::default())
            .await
            .unwrap();
    }
    assert_eq!(
        observer.failed_attempts_for("u-sec"),
        3,
        "the account is locked"
    );
    let outcome = service(id).begin_login("alice", "acme", &session()).await;
    assert!(
        matches!(outcome, Ok(LoginOutcome::InvalidCredentials)),
        "{outcome:?}"
    );
    assert_eq!(locked_rows(&observer), 1);
}

#[tokio::test]
async fn a_revealed_lockout_names_its_end() {
    let future = axess_clock::testing::MockClock::reference_time()
        .plus(axess_clock::SignedDuration::hours(1));
    let id = identity(EntityState::Active, lockout_suspension(Some(future)));
    let observer = id.clone();
    let outcome = AuthnService::builder(id, MockFactorStore::new())
        .with_clock(axess_clock::testing::MockClock::at_reference())
        .with_lockout_revealed_on_begin()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
        .begin_login("alice", "acme", &session())
        .await;
    assert!(
        matches!(outcome, Ok(LoginOutcome::Locked { until: Some(u) }) if u == axess_clock::Until::At(future)),
        "{outcome:?}"
    );
    assert_eq!(locked_rows(&observer), 1);
}

/// The lock the failure counter imposes names its end as a stored one does;
/// a lock that lasts until an administrator lifts it names none.
#[tokio::test]
async fn a_revealed_counter_lockout_names_its_end() {
    let start = axess_clock::testing::MockClock::reference_time();
    let end = start.plus(axess_clock::SignedDuration::minutes(15));
    for (duration, expected) in [
        (
            Some(std::time::Duration::from_secs(15 * 60)),
            Some(axess_clock::Until::At(end)),
        ),
        (None, None),
    ] {
        let policy = LockoutPolicy {
            max_attempts: 3,
            duration,
            ..LockoutPolicy::default()
        };
        let clock = axess_clock::testing::MockClock::at_reference();
        let id = identity(EntityState::Active, EntityState::Active)
            .with_clock(clock.clone())
            .with_lockout_policy(policy.clone());
        for _ in 0..3 {
            id.record_failed_attempt(&uid(), &policy).await.unwrap();
        }
        let outcome = AuthnService::builder(id, MockFactorStore::new())
            .with_clock(clock)
            .with_lockout_revealed_on_begin()
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()))
            .begin_login("alice", "acme", &session())
            .await;
        assert!(
            matches!(outcome, Ok(LoginOutcome::Locked { until }) if until == expected),
            "{outcome:?}"
        );
    }
}

#[tokio::test]
async fn a_revealed_lockout_does_not_reveal_an_administrative_suspension() {
    // The opt-in shows a lockout's end to the caller. An operator's hold is
    // not a lockout: it answers as an unknown identifier does, and its end
    // stays private.
    let future = axess_clock::testing::MockClock::reference_time()
        .plus(axess_clock::SignedDuration::hours(1));
    let id = identity(EntityState::Active, suspended(Some(future)));
    let outcome = AuthnService::builder(id, MockFactorStore::new())
        .with_clock(axess_clock::testing::MockClock::at_reference())
        .with_lockout_revealed_on_begin()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
        .begin_login("alice", "acme", &session())
        .await;
    assert!(
        matches!(outcome, Ok(LoginOutcome::InvalidCredentials)),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn logout_ends_this_session_and_leaves_the_users_others() {
    let registry = MemorySessionRegistry::new();
    let here = session();
    let elsewhere = session();
    for s in [&here, &elsewhere] {
        s.set_authenticated(
            uid(),
            tid(),
            axess_clock::testing::MockClock::reference_time(),
        )
        .await;
        registry
            .register(
                &uid(),
                &s.session_key().await,
                crate::Admission::immediate(),
            )
            .await
            .unwrap();
    }
    let svc = AuthnService::builder(
        identity(EntityState::Active, EntityState::Active),
        MockFactorStore::new(),
    )
    .with_clock(axess_clock::testing::MockClock::at_reference())
    .with_registry(registry.clone())
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let here_sid = here.session_key().await;
    let elsewhere_sid = elsewhere.session_key().await;
    svc.logout(&here).await.unwrap();

    assert!(!registry.is_valid(&uid(), &here_sid).await.unwrap());
    assert!(
        registry.is_valid(&uid(), &elsewhere_sid).await.unwrap(),
        "logging out here must not sign the user out of their other devices"
    );
}

/// A failing audit write must not leave the session authenticated: logout
/// reports the store error and the session is cleared and its id rotated.
#[tokio::test]
async fn logout_clears_the_session_even_when_the_audit_write_fails() {
    let registry = MemorySessionRegistry::new();
    let here = session();
    here.set_authenticated(
        uid(),
        tid(),
        axess_clock::testing::MockClock::reference_time(),
    )
    .await;
    registry
        .register(
            &uid(),
            &here.session_key().await,
            crate::Admission::immediate(),
        )
        .await
        .unwrap();
    let id = identity(EntityState::Active, EntityState::Active);
    id.arm_record_event_failure();
    let svc = AuthnService::builder(id, MockFactorStore::new())
        .with_clock(axess_clock::testing::MockClock::at_reference())
        .with_registry(registry.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let before = here.session_key().await;
    let result = svc.logout(&here).await;

    assert!(
        matches!(result, Err(crate::authn::error::AuthnError::Store(_))),
        "the audit failure is still reported: {result:?}"
    );
    assert!(
        !here.is_authenticated().await,
        "the session must be signed out whatever the audit store did"
    );
    assert_ne!(here.session_key().await, before, "the id is rotated");
    assert!(!registry.is_valid(&uid(), &before).await.unwrap());
}

/// An app-level rotation keeps the registry entry in step with the id.
#[tokio::test]
async fn rotate_session_moves_the_registry_entry_to_the_new_id() {
    let registry = MemorySessionRegistry::new();
    let here = session();
    here.set_authenticated(
        uid(),
        tid(),
        axess_clock::testing::MockClock::reference_time(),
    )
    .await;
    let old = here.session_key().await;
    registry
        .register(&uid(), &old, crate::Admission::immediate())
        .await
        .unwrap();
    let svc = AuthnService::builder(
        identity(EntityState::Active, EntityState::Active),
        MockFactorStore::new(),
    )
    .with_clock(axess_clock::testing::MockClock::at_reference())
    .with_registry(registry.clone())
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    svc.rotate_session(&here).await.unwrap();

    let new = here.session_key().await;
    assert_ne!(old, new);
    assert!(registry.is_valid(&uid(), &new).await.unwrap());
    assert!(!registry.is_valid(&uid(), &old).await.unwrap());
    assert!(here.is_authenticated().await);
}
