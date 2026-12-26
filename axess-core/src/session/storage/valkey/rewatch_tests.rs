//! A watcher that polls, against a live Valkey: without a subscriber
//! connection it opens one again itself, one for all watchers, and beside one
//! it waits again once the registry answers.
//!
//! Run with `VALKEY_URL=redis://127.0.0.1:6399 cargo test --features valkey
//! -- --ignored valkey_watch`.

use super::SUBSCRIBER_TESTS;
use super::registry::ValkeySessionRegistry;
use super::registry_tests::client_denied;
use super::subscriber::connection_name;
use super::watch_tests::{
    connect, eventually, kill_subscribers, registered, restricted_name, subscriber_connections,
    subscribers_named, user, watch,
};
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::SessionRegistry;
use axess_clock::testing::MockClock;
use axess_clock::{Clock, Timestamp};
use axess_rng::{SecureRng, SystemRng};
use axess_testing::mock_tracing::{CapturedEvent, TracingCapture};
use fred::prelude::*;
use fred::types::{ClusterHash, CustomCommand};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// A connection that could not be set up is not given up: the watchers that
/// poll meanwhile open one, and only one, once the server serves it, with no
/// new watcher to do it for them, and a revocation is pushed to them again.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_opens_the_connection_that_failed_once_the_server_serves_it() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let capture = TracingCapture::install();
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_retry");
    let name = connection_name(sweep.prefix());
    let user_name = restricted_name();
    let (denied, client) = client_denied(&admin, &user_name, "resetchannels").await;
    let registry =
        ValkeySessionRegistry::with_options(client, sweep.prefix(), Duration::from_secs(60))
            .await
            .expect("a registry");
    let user = user();
    let sessions = [
        registered(&registry, &user).await,
        registered(&registry, &user).await,
    ];
    let watchers = sessions.map(|session| watch(&registry, user, session));
    eventually("both watchers poll", || async {
        let polls = |e: &&CapturedEvent| e.message.contains("polling the registry");
        capture.events().iter().filter(polls).count() == 2
    })
    .await;

    let acl = CustomCommand::new_static("ACL", ClusterHash::FirstKey, false);
    let _: String = admin
        .custom(acl, vec!["SETUSER", user_name.as_str(), "allchannels"])
        .await
        .expect("ACL SETUSER");
    eventually("a watcher opened the connection", || async {
        subscriber_connections(&admin, &name).await == 1
    })
    .await;
    // Longer than the pause before the next attempt of a watcher that had
    // not seen the connection.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(subscriber_connections(&admin, &name).await, 1);

    registry.invalidate_user(&user).await.unwrap();
    for watcher in watchers {
        watcher.await.unwrap();
    }
    denied.remove(&admin).await;
    drop(serial);
}

/// The connection of the only watcher is lost, and the client does not
/// reconnect by itself: the watcher opens a new one.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_alone_replaces_the_connection_it_lost() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_reopen");
    let name = connection_name(sweep.prefix());
    let registry = ValkeySessionRegistry::with_options(
        connect().await,
        sweep.prefix(),
        Duration::from_secs(60),
    )
    .await
    .expect("a registry");
    let user = user();
    let session = registered(&registry, &user).await;
    let watcher = watch(&registry, user, session);
    let opened = async |others: &[String]| {
        eventually("a subscriber connection is open", || async {
            let now = subscribers_named(&admin, &name).await;
            now.len() == 1 && !others.contains(&now[0])
        })
        .await;
        subscribers_named(&admin, &name).await
    };
    let first = opened(&[]).await;
    kill_subscribers(&admin, &name).await;
    opened(&first).await;

    registry.invalidate_session(&user, &session).await.unwrap();
    watcher.await.unwrap();
    drop(serial);
}

/// A clock that counts its readings: a check of a watcher whose session the
/// registry answered for reads it once.
struct CountedClock {
    clock: MockClock,
    readings: AtomicUsize,
}

impl CountedClock {
    fn readings(&self) -> usize {
        self.readings.load(Ordering::SeqCst)
    }
}

impl Clock for CountedClock {
    fn now(&self) -> Timestamp {
        self.readings.fetch_add(1, Ordering::SeqCst);
        self.clock.now()
    }
}

/// Draws nothing but zeros: a watcher polls every 3.75 seconds.
struct Zeros;

impl SecureRng for Zeros {
    fn fill_bytes(&self, dest: &mut [u8]) {
        dest.fill(0);
    }
}

/// The registry fails a watcher's first check while the connection is sound.
/// The watcher polls until the registry answers, and then waits for what is
/// pushed to it, where it would ask every few seconds for as long as it lived.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_waits_again_once_a_poll_is_answered_beside_a_sound_connection() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let client = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_waits");
    let clock = Arc::new(CountedClock {
        clock: MockClock::at_reference(),
        readings: AtomicUsize::new(0),
    });
    let registry = ValkeySessionRegistry::with_options(
        client.clone(),
        sweep.prefix(),
        Duration::from_secs(60),
    )
    .await
    .expect("a registry")
    .with_clock(clock.clone())
    .with_rng(Arc::new(Zeros));
    let (user, session) = (user(), SessionKey::of(&SessionId::new(&SystemRng)));
    let key = super::internal::user_keys(sweep.prefix(), &user)
        .expect("one slot")
        .registry;
    client
        .set::<(), _, _>(&key, "text", None, None, false)
        .await
        .expect("a key of another type");
    let watcher = watch(&registry, user, session);
    eventually("the watcher has a connection", || async {
        registry.subscriber.is_subscribed()
    })
    .await;
    // The check that follows the connection, which the registry fails.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _: i64 = client.del(&key).await.expect("DEL");
    let registered = registry
        .register(&user, &session, crate::Admission::immediate())
        .await;
    assert_eq!(registered.unwrap(), crate::RegisterOutcome::Registered);
    let before = clock.readings();

    eventually("the watcher polled", || async {
        clock.readings() == before + 1
    })
    .await;
    // Longer than the wait before another poll.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(clock.readings(), before + 1, "it polls on");

    registry.invalidate_session(&user, &session).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), watcher)
        .await
        .expect("the revocation is pushed to it")
        .unwrap();
    drop(serial);
}
