#![cfg(all(feature = "testing", feature = "memory"))]
//! A suspension, an erasure and a password reset revoke the user's refresh
//! tokens before they end the user's sessions: once the sessions are ended,
//! no token of the user is left to refresh into a new one.

use std::sync::{Arc, Mutex};

use axess_clock::testing::MockClock;
use axess_core::authn::RequestAudit;
use axess_core::authn::service::{AuthnService, RequestAuthnService};
use axess_core::authn::{Actor, AuditContext, StatusDetail};
use axess_core::session::refresh::{
    IssueRequest, RefreshTokenConfig, RefreshTokenStore, issue_refresh_token,
};
use axess_core::session::store::MemorySessionRegistry;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::registry_double::{RegistryCall, RegistryDouble, RegistryOp, Step};
use axess_core::testing::{MemoryRefreshTokenStore, MockRng};
use common::{test_tenant, test_user, uid};

/// A service over a refresh store that holds two tokens of `u1`, and a
/// registry that notes, each time it is asked to end the user's sessions,
/// how many live tokens of the user the refresh store holds at that call.
struct World {
    service: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    tokens: MemoryRefreshTokenStore,
    registry: RegistryDouble,
    live_at_ending: Arc<Mutex<Vec<usize>>>,
}

async fn world(clock: &MockClock) -> World {
    let (user, tenant) = (uid("u1"), test_tenant().id);
    let tokens = MemoryRefreshTokenStore::new().with_clock(Arc::new(clock.clone()));
    let config = RefreshTokenConfig::default();
    for seed in [1, 2] {
        issue_refresh_token(
            IssueRequest {
                user_id: &user,
                tenant_id: &tenant,
                device_info: None,
                device_id: None,
                tenant_provider: None,
            },
            &config,
            &tokens,
            &MockRng::new(seed),
            common::start(),
        )
        .await
        .expect("a token");
    }
    let live_at_ending: Arc<Mutex<Vec<usize>>> = Arc::default();
    let (seen, view) = (live_at_ending.clone(), tokens.clone());
    let registry =
        RegistryDouble::over(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
            .before(move |call: RegistryCall, _| {
                let (seen, view) = (seen.clone(), view.clone());
                let ending = matches!(call.op(), RegistryOp::InvalidateUser);
                async move {
                    if ending {
                        let live = view.active_tokens(&user).await.expect("the tokens").len();
                        seen.lock().expect("the log").push(live);
                    }
                    Step::Forward
                }
            });
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let service = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_refresh_store(tokens.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    World {
        service,
        tokens,
        registry,
        live_at_ending,
    }
}

/// The user's sessions were ended `times` times, with no live refresh token
/// of the user left at any of those calls, and none is left afterwards.
async fn assert_tokens_went_first(w: &World, times: usize) {
    assert_eq!(
        *w.live_at_ending.lock().expect("the log"),
        vec![0; times],
        "the sessions were ended with no live refresh token left"
    );
    assert!(
        w.tokens
            .active_tokens(&uid("u1"))
            .await
            .expect("the tokens")
            .is_empty()
    );
    assert_eq!(w.registry.count(RegistryOp::InvalidateUser), times);
}

/// A suspension asks the registry to end the user's sessions only after the
/// user's refresh tokens are revoked.
#[tokio::test]
async fn a_suspension_revokes_refresh_tokens_before_it_ends_the_sessions() {
    let clock = common::test_clock();
    let w = world(&clock).await;

    w.service
        .suspend_user_across_tenants(
            Actor::System,
            &uid("u1"),
            StatusDetail::administrative("hold", common::start()),
        )
        .await
        .expect("the suspension");

    assert_tokens_went_first(&w, 1).await;
}

/// An erasure does the same before it deletes the user, and once more after
/// it, for a login that finished in between.
#[tokio::test]
async fn an_erasure_revokes_refresh_tokens_before_it_ends_the_sessions() {
    let clock = common::test_clock();
    let w = world(&clock).await;

    w.service
        .delete_user_across_tenants(Actor::Admin(&uid("admin")), &uid("u1"))
        .await
        .expect("the erasure");

    assert_tokens_went_first(&w, 2).await;
}

/// A password reset does the same once the new password is installed.
#[tokio::test]
async fn a_password_reset_revokes_refresh_tokens_before_it_ends_the_sessions() {
    let clock = common::test_clock();
    let w = world(&clock).await;
    let token = w
        .service
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(3600))
        .await
        .expect("the request")
        .expect("a reset token");

    let reset = w
        .service
        .complete_password_reset(&uid("u1"), &token, "A-Fresh-Passw0rd!x")
        .await
        .expect("the reset");

    assert!(reset, "the reset was refused");
    assert_tokens_went_first(&w, 1).await;
}
