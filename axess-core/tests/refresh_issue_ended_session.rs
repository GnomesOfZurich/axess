#![cfg(all(feature = "testing", feature = "memory"))]
//! A session that was ended mints no refresh token: a request still in
//! flight when the user's sessions and tokens were revoked holds the session
//! in memory, and a token issued from it would outlive the revocation. Nor
//! does a token outlive it that was issued while the call was between the
//! tokens and the sessions.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use axess_clock::Clock;
use axess_clock::testing::MockClock;
use axess_core::authn::error::AuthnError;
use axess_core::authn::service::{Actor, AuthnService, RequestAuthnService};
use axess_core::authn::types::StatusDetail;
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::session::extractor::AuthSession;
use axess_core::session::refresh::{RefreshTokenConfig, RefreshTokenStore};
use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_core::testing::{AuthSessionTestExt, MemoryRefreshTokenStore, test_session};
use axess_core::{Admission, RegisterOutcome};
use common::{test_clock, test_tenant, test_user, uid};

struct World {
    service: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    registry: RegistryDouble,
    tokens: MemoryRefreshTokenStore,
    session: AuthSession,
}

/// Alice signed in, her session registered with `registry`.
async fn world(clock: &MockClock, registry: RegistryDouble) -> World {
    let tokens = MemoryRefreshTokenStore::new().with_clock(Arc::new(clock.clone()));
    let user = test_user("u1", "alice");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user.clone());
    let service = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_refresh_store(tokens.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    session
        .set_authenticated(user.id, user.tenant_id, clock.now())
        .await;
    let registered = registry
        .register(
            &user.id,
            &session.registered_key().await,
            Admission::immediate(),
        )
        .await
        .expect("the registry answers");
    assert_eq!(registered, RegisterOutcome::Registered);
    World {
        service,
        registry,
        tokens,
        session,
    }
}

fn memory(clock: &MockClock) -> RegistryDouble {
    RegistryDouble::over(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
}

async fn live_tokens(w: &World) -> usize {
    w.tokens
        .active_tokens(&uid("u1"))
        .await
        .expect("the tokens")
        .len()
}

#[tokio::test]
async fn a_session_the_registry_holds_gets_a_token() {
    let clock = test_clock();
    let w = world(&clock, memory(&clock)).await;

    w.service
        .issue_refresh_token(
            &w.session,
            &w.tokens,
            &RefreshTokenConfig::default(),
            None,
            None,
        )
        .await
        .expect("a token");

    assert_eq!(live_tokens(&w).await, 1);
}

#[tokio::test]
async fn a_session_ended_while_its_request_runs_gets_no_token() {
    let clock = test_clock();
    let w = world(&clock, memory(&clock)).await;
    w.registry.invalidate_user(&uid("u1")).await.expect("ended");

    let refused = w
        .service
        .issue_refresh_token(
            &w.session,
            &w.tokens,
            &RefreshTokenConfig::default(),
            None,
            None,
        )
        .await;

    assert!(matches!(refused, Err(AuthnError::NoFlow)), "{refused:?}");
    assert_eq!(live_tokens(&w).await, 0, "no live token is left behind");
}

/// A registry that cannot say whether the session still stands is no reason
/// to hand out a credential.
#[tokio::test]
async fn a_registry_that_cannot_answer_leaves_no_token() {
    let clock = test_clock();
    let registry = memory(&clock).before(|call, _| async move {
        match call.op() {
            RegistryOp::CurrentKey => Step::Fail("the registry is down"),
            _ => Step::Forward,
        }
    });
    let w = world(&clock, registry).await;

    let refused = w
        .service
        .issue_refresh_token(
            &w.session,
            &w.tokens,
            &RefreshTokenConfig::default(),
            None,
            None,
        )
        .await;

    assert!(
        matches!(refused, Err(AuthnError::ExternalService(_))),
        "{refused:?}"
    );
    assert_eq!(live_tokens(&w).await, 0, "no live token is left behind");
}

/// A world whose registry, first asked to end the user's sessions, lets
/// another request of the session issue a refresh token whole: its token is
/// written after the user's tokens were revoked, and its session still
/// stands when it asks.
async fn world_that_issues_in_between(clock: &MockClock) -> Arc<World> {
    let cell: Arc<OnceLock<Arc<World>>> = Arc::default();
    let request = Arc::clone(&cell);
    let issued = Arc::new(AtomicBool::new(false));
    let registry = memory(clock).before(move |call, _| {
        let world = request.get().cloned();
        let issued = issued.clone();
        async move {
            if let (Some(w), RegistryOp::InvalidateUser | RegistryOp::InvalidateOtherSessions) =
                (world, call.op())
                && !issued.swap(true, Ordering::SeqCst)
            {
                let config = RefreshTokenConfig::default();
                w.service
                    .issue_refresh_token(&w.session, &w.tokens, &config, None, None)
                    .await
                    .expect("the session stands");
                assert_eq!(live_tokens(&w).await, 1);
            }
            Step::Forward
        }
    });
    let w = Arc::new(world(clock, registry).await);
    assert!(cell.set(Arc::clone(&w)).is_ok());
    w
}

#[tokio::test]
async fn a_token_issued_while_an_account_is_suspended_is_revoked() {
    let clock = test_clock();
    let w = world_that_issues_in_between(&clock).await;
    w.service
        .suspend_user_across_tenants(
            Actor::System,
            &uid("u1"),
            StatusDetail::administrative("hold", clock.now()),
        )
        .await
        .expect("suspended");
    assert_eq!(live_tokens(&w).await, 0, "no token outlives the suspension");
}

#[tokio::test]
async fn a_token_issued_while_a_password_is_reset_is_revoked() {
    let clock = test_clock();
    let w = world_that_issues_in_between(&clock).await;
    let reset = w
        .service
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .expect("a reset begins")
        .expect("alice has an account");
    assert!(
        w.service
            .complete_password_reset(&uid("u1"), &reset, "A-long-new-passphrase-9!")
            .await
            .expect("the reset runs")
    );
    assert_eq!(live_tokens(&w).await, 0, "no token outlives the reset");
}

#[tokio::test]
async fn a_token_issued_while_an_account_is_deleted_is_revoked() {
    let clock = test_clock();
    let w = world_that_issues_in_between(&clock).await;
    w.service
        .delete_user_across_tenants(Actor::System, &uid("u1"))
        .await
        .expect("deleted");
    assert_eq!(live_tokens(&w).await, 0, "no token outlives the account");
}

#[tokio::test]
async fn a_token_issued_while_the_other_sessions_are_ended_is_revoked() {
    let clock = test_clock();
    let w = world_that_issues_in_between(&clock).await;
    let keep = test_session().registered_key().await;
    w.registry
        .register(&uid("u1"), &keep, Admission::immediate())
        .await
        .expect("the registry answers");
    w.service
        .invalidate_other_sessions(&uid("u1"), &keep, Actor::System)
        .await
        .expect("ended");
    assert_eq!(live_tokens(&w).await, 0, "no token outlives the cut-off");
}
