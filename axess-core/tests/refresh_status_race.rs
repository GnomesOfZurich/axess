#![cfg(all(feature = "testing", feature = "memory"))]
//! A refresh whose status check passed before the user's sessions were
//! ended cannot register the session it built after the ending: the
//! registry refuses it, and the session it would have carried is not valid.
//!
//! The ending lands between the refresh's status check and the
//! registration of the refreshed session, the window a suspension that
//! revokes no refresh token leaves open.

use std::sync::Arc;

use axess_clock::Clock;
use axess_core::Admission;
use axess_core::session::refresh::{
    IssueRequest, Refresh, RefreshTokenConfig, issue_refresh_token,
};
use axess_core::session::store::{MemorySessionRegistry, SessionRegistryHandle};
use axess_core::session::{SessionId, SessionKey};
use axess_core::testing::fixtures as common;
use axess_core::testing::{MemoryRefreshTokenStore, MockRng};

fn config() -> RefreshTokenConfig {
    RefreshTokenConfig {
        ttl: std::time::Duration::from_hours(24),
        rotation: true,
        allow_unkeyed_hashes: true,
        ..Default::default()
    }
}

/// The world of one refresh: its clock, the refresh store and the session
/// registry on that clock, and a token issued to `common::uid("u1")`.
struct World {
    clock: axess_clock::testing::MockClock,
    refresh: MemoryRefreshTokenStore,
    registry: Arc<dyn SessionRegistryHandle>,
    plaintext: String,
}

async fn world() -> World {
    let clock = common::test_clock();
    let refresh = MemoryRefreshTokenStore::new().with_clock(Arc::new(clock.clone()));
    let registry = MemorySessionRegistry::new()
        .with_clock(Arc::new(clock.clone()))
        .handle();
    let (plaintext, _) = issue_refresh_token(
        IssueRequest {
            user_id: &common::uid("u1"),
            tenant_id: &common::tid("t1"),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config(),
        &refresh,
        &MockRng::new(7),
        clock.now(),
    )
    .await
    .expect("a token");
    World {
        clock,
        refresh,
        registry,
        plaintext,
    }
}

/// Where the ending of the user's sessions falls, if anywhere.
#[derive(Clone, Copy)]
enum Ending {
    /// No ending.
    None,
    /// A second before the refresh runs its checks.
    BeforeTheChecks,
    /// Right after the status check read the status: the window between the
    /// check and the registration. The refresh then takes a second more.
    AfterTheStatusCheck,
}

/// Run the refresh with a status check that answers `true`, the user's
/// sessions ended where `ending` says, then register the refreshed session
/// as a caller does, with the time its checks ran: whether the registry took
/// it, and whether it holds it as valid afterwards.
async fn refresh_and_register(w: &World, ending: Ending) -> (bool, bool) {
    let user = common::uid("u1");
    if let Ending::BeforeTheChecks = ending {
        w.registry
            .invalidate_user(&user)
            .await
            .expect("the sessions were ended");
        w.clock.advance_secs(1);
    }
    let checked_at = w.clock.now();
    let (registry, clock) = (w.registry.clone(), w.clock.clone());
    let (session, _) = Refresh::any_tenant(&w.plaintext, move |user_id| {
        let user_id = *user_id;
        async move {
            if let Ending::AfterTheStatusCheck = ending {
                registry
                    .invalidate_user(&user_id)
                    .await
                    .expect("the sessions were ended");
                clock.advance_secs(1);
            }
            true
        }
    })
    .without_device_check()
    .run(&w.refresh, &config(), &MockRng::new(8), checked_at)
    .await
    .expect("the refresh passed its checks");
    assert_eq!(session.auth_state.authenticated_user_id(), Some(&user));

    let key = SessionKey::of(&SessionId::new(&MockRng::new(9)));
    let admission = Admission::since(checked_at, w.clock.now());
    let registered = w.registry.register(&user, &key, admission).await;
    let live = w.registry.liveness(&user, &key).await
        == axess_core::session::store::SessionLiveness::Valid;
    (registered, live)
}

/// A refresh with no ending around it registers its session.
#[tokio::test]
async fn a_refresh_with_no_ending_meanwhile_registers_its_session() {
    let w = world().await;
    assert_eq!(refresh_and_register(&w, Ending::None).await, (true, true));
}

/// A refresh whose checks ran after the user's sessions were ended
/// registers its session: the ending refuses only what came before it.
#[tokio::test]
async fn a_refresh_checked_after_its_users_sessions_were_ended_registers() {
    let w = world().await;
    assert_eq!(
        refresh_and_register(&w, Ending::BeforeTheChecks).await,
        (true, true)
    );
}

/// A refresh whose status check ran before the user's sessions were ended
/// cannot register its session after the ending, and the session is not
/// valid.
#[tokio::test]
async fn a_refresh_checked_before_its_users_sessions_were_ended_cannot_register_after() {
    let w = world().await;
    assert_eq!(
        refresh_and_register(&w, Ending::AfterTheStatusCheck).await,
        (false, false),
        "the session outlived the ending its checks preceded"
    );
}
