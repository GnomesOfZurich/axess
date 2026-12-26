//! A subscriber connection that has died and is replaced, against a live
//! Valkey. The watchers that wait open the replacement themselves, and one
//! that comes meanwhile polls the registry. An attempt is bounded, so on a
//! busy machine it can fail with nothing wrong on the server: these tests
//! give the replacement time for several.
//!
//! Run with `VALKEY_URL=redis://127.0.0.1:6399 cargo test --features valkey
//! -- --ignored valkey_watch`.

use super::SUBSCRIBER_TESTS;
use super::registry::ValkeySessionRegistry;
use super::subscriber::connection_name;
use super::watch_tests::{
    POLLED_WITHIN, connect, eventually, kill_subscribers, registered, subscribed,
    subscriber_connections, user, watch,
};
use crate::authn::ids::UserId;
use crate::session::id::SessionKey;
use crate::session::store::SessionRegistry;
use fred::prelude::*;
use std::time::Duration;
use tokio::task::JoinHandle;

/// A session of a user's and the task that watches it.
struct Watched {
    user: UserId,
    session: SessionKey,
    task: JoinHandle<()>,
}

impl Watched {
    async fn start(registry: &ValkeySessionRegistry) -> Self {
        let user = user();
        let session = registered(registry, &user).await;
        let task = watch(registry, user, session);
        Self {
            user,
            session,
            task,
        }
    }

    /// End the session, and wait until its watcher has learned of it.
    async fn ends(self, registry: &ValkeySessionRegistry, within: Duration, what: &str) {
        registry
            .invalidate_session(&self.user, &self.session)
            .await
            .unwrap();
        tokio::time::timeout(within, self.task)
            .await
            .expect(what)
            .unwrap();
    }
}

/// A registry with one watcher, whose connection is called `name`.
async fn a_watcher_with_a_connection(
    admin: &Client,
    prefix: &str,
    name: &str,
) -> (ValkeySessionRegistry, Watched) {
    let registry =
        ValkeySessionRegistry::with_options(connect().await, prefix, Duration::from_secs(60))
            .await
            .expect("a registry");
    let first = Watched::start(&registry).await;
    subscribed(&registry, admin, name, 1).await;
    (registry, first)
}

/// Have the server close the connection called `name`.
async fn close_connection(admin: &Client, name: &str) {
    kill_subscribers(admin, name).await;
    eventually("the subscriber connection is gone", || async {
        subscriber_connections(admin, name).await == 0
    })
    .await;
}

/// The subscriber connection dies while a watcher waits. It is replaced, and
/// a later watcher and the first are both woken by their revocations.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_replaces_a_dead_subscriber_connection() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_c");
    let name = connection_name(sweep.prefix());
    let (registry, first) = a_watcher_with_a_connection(&admin, sweep.prefix(), &name).await;
    close_connection(&admin, &name).await;

    let later = Watched::start(&registry).await;
    subscribed(&registry, &admin, &name, 1).await;

    let soon = Duration::from_secs(5);
    later
        .ends(&registry, soon, "the new watcher receives its revocation")
        .await;
    first
        .ends(
            &registry,
            soon,
            "the first watcher is served by the replacement connection",
        )
        .await;
    drop(serial);
}

/// While no attempt to replace the dead connection may be made, a new watcher
/// polls the registry, and still learns that its session has ended.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_polls_while_no_attempt_to_connect_is_due() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_i");
    let name = connection_name(sweep.prefix());
    let (registry, first) = a_watcher_with_a_connection(&admin, sweep.prefix(), &name).await;
    // Before the loss, so that no watcher comes first with an attempt.
    registry.subscriber.hold_off_attempts();
    close_connection(&admin, &name).await;

    Watched::start(&registry)
        .await
        .ends(
            &registry,
            POLLED_WITHIN,
            "the polling watcher learns of its end",
        )
        .await;
    assert!(
        !registry.subscriber.is_subscribed(),
        "a held-off watcher opened a connection"
    );
    first.task.abort();
    drop(serial);
}

/// A revocation published while the subscriber connection was dead is not
/// lost: the new connection flags the waiting watcher for a recheck. When the
/// first attempt connects, the wait is shorter than the degraded poll
/// interval, so the poll is not what wakes it.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_rechecks_waiting_watchers_after_a_closed_connection() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_d");
    let name = connection_name(sweep.prefix());
    let (registry, first) = a_watcher_with_a_connection(&admin, sweep.prefix(), &name).await;
    close_connection(&admin, &name).await;

    // Published while there is no connection: no watcher can hear it.
    registry
        .invalidate_session(&first.user, &first.session)
        .await
        .unwrap();

    // It holds the new connection open once the first watcher is gone.
    let later = Watched::start(&registry).await;
    subscribed(&registry, &admin, &name, 1).await;
    tokio::time::timeout(Duration::from_secs(3), first.task)
        .await
        .expect("the waiting watcher rechecks after the reconnect")
        .unwrap();
    later.task.abort();
    drop(serial);
}
