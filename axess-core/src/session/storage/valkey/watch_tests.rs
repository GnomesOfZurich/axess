//! Revocation watchers against a live Valkey: they share one subscriber
//! connection and leave none behind. Each test counts, and kills, only the
//! connection that carries its own registry's name, so what else holds a
//! pub/sub connection on the server neither moves a count nor is killed.
//!
//! Run with `VALKEY_URL=redis://127.0.0.1:6399 cargo test --features valkey
//! -- --ignored valkey_watch`.

use super::registry::ValkeySessionRegistry;
use super::registry_tests::client_denied;
use super::subscriber::connection_name;
use crate::authn::ids::UserId;
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::SessionRegistry;
use axess_clock::Clock;
use axess_clock::testing::MockClock;
use axess_rng::SystemRng;
use fred::prelude::*;
use fred::types::{ClusterHash, CustomCommand};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

use super::SUBSCRIBER_TESTS;

pub(super) async fn connect() -> Client {
    let url = std::env::var("VALKEY_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
    let client = Client::new(Config::from_url(&url).unwrap(), None, None, None);
    client.init().await.expect("connect");
    client
}

/// The server's ids of the connections in pub/sub mode that are called
/// `name`: the lines of `CLIENT LIST TYPE pubsub` with that `name=` field.
pub(super) async fn subscribers_named(admin: &Client, name: &str) -> Vec<String> {
    let wanted = format!("name={name}");
    let command = CustomCommand::new_static("CLIENT", ClusterHash::FirstKey, false);
    let listing: String = admin
        .custom(command, vec!["LIST", "TYPE", "pubsub"])
        .await
        .expect("CLIENT LIST");
    listing
        .lines()
        .filter(|line| line.split(' ').any(|field| field == wanted))
        .filter_map(|line| line.split(' ').find_map(|field| field.strip_prefix("id=")))
        .map(str::to_owned)
        .collect()
}

/// Connections currently in pub/sub mode under `name`, the name a registry
/// gives its subscriber connection, as the server lists them. A watcher
/// counts in `watcher_count` from the moment it registers, before its join
/// has opened and subscribed the connection, so a count that a join raises is
/// waited for, never read straight after the watcher count.
pub(super) async fn subscriber_connections(admin: &Client, name: &str) -> usize {
    subscribers_named(admin, name).await.len()
}

/// Kill the pub/sub connections called `name`, and no other client's.
pub(super) async fn kill_subscribers(admin: &Client, name: &str) {
    for id in subscribers_named(admin, name).await {
        let kill = CustomCommand::new_static("CLIENT", ClusterHash::FirstKey, false);
        let _: i64 = admin
            .custom(kill, vec!["KILL", "ID", id.as_str()])
            .await
            .expect("CLIENT KILL");
    }
}

/// Wait until `check` holds, for thirty seconds at most: long enough for a few
/// attempts at a connection, with the pauses between them.
pub(super) async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..600 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// Wait until the registry holds its subscriber connection and the server
/// lists `count` of its `name`. The server lists a connection from its
/// subscription on, while the watcher that opens it is still waiting for its
/// probe: a watcher aborted in that moment takes the connection with it, and
/// the next one opens its own.
pub(super) async fn subscribed(
    registry: &ValkeySessionRegistry,
    admin: &Client,
    name: &str,
    count: usize,
) {
    eventually("the subscriber connection is in place", || async {
        registry.subscriber.is_subscribed() && subscriber_connections(admin, name).await == count
    })
    .await;
}

pub(super) fn user() -> UserId {
    UserId::new(&SystemRng)
}

pub(super) fn watch(
    registry: &ValkeySessionRegistry,
    user: UserId,
    session: SessionKey,
) -> JoinHandle<()> {
    let registry = registry.clone();
    tokio::spawn(async move { registry.watch_revocation(&user, &session).await })
}

pub(super) async fn registered(registry: &ValkeySessionRegistry, user: &UserId) -> SessionKey {
    let session = SessionKey::of(&SessionId::new(&SystemRng));
    registry
        .register(user, &session, crate::Admission::immediate())
        .await
        .unwrap();
    session
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_two_watchers_share_one_connection_and_both_wake() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_a");
    let prefix = sweep.prefix().to_owned();
    let name = connection_name(&prefix);
    let registry =
        ValkeySessionRegistry::with_options(connect().await, prefix, Duration::from_secs(60))
            .await
            .expect("a registry");
    let before = subscriber_connections(&admin, &name).await;

    let u = user();
    let (s1, s2) = (
        registered(&registry, &u).await,
        registered(&registry, &u).await,
    );
    let (w1, w2) = (watch(&registry, u, s1), watch(&registry, u, s2));
    eventually("both watchers joined", || async {
        registry.subscriber.watcher_count() == 2
    })
    .await;

    subscribed(&registry, &admin, &name, before + 1).await;

    registry.invalidate_user(&u).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        w1.await.unwrap();
        w2.await.unwrap();
    })
    .await
    .expect("both watchers receive the revocation");

    eventually("connection closed after the last watcher", || async {
        subscriber_connections(&admin, &name).await == before
    })
    .await;
    drop(serial);
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_aborting_one_leaves_the_other_and_aborting_both_closes() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_b");
    let prefix = sweep.prefix().to_owned();
    let name = connection_name(&prefix);
    let registry =
        ValkeySessionRegistry::with_options(connect().await, prefix, Duration::from_secs(60))
            .await
            .expect("a registry");
    let before = subscriber_connections(&admin, &name).await;

    let (u1, u2) = (user(), user());
    let (s1, s2) = (
        registered(&registry, &u1).await,
        registered(&registry, &u2).await,
    );
    let (w1, w2) = (watch(&registry, u1, s1), watch(&registry, u2, s2));
    eventually("both watchers joined", || async {
        registry.subscriber.watcher_count() == 2
    })
    .await;
    subscribed(&registry, &admin, &name, before + 1).await;

    // Aborted before it could quit anything itself.
    w1.abort();
    let _ = w1.await;
    eventually("one hold released", || async {
        registry.subscriber.watcher_count() == 1
    })
    .await;
    assert_eq!(
        subscriber_connections(&admin, &name).await,
        before + 1,
        "the other watcher keeps the connection"
    );

    registry.invalidate_session(&u2, &s2).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), w2)
        .await
        .expect("the remaining watcher still receives its revocation")
        .unwrap();
    eventually("connection closed after the last watcher", || async {
        subscriber_connections(&admin, &name).await == before
    })
    .await;

    // Both aborted: nothing is left behind.
    let (u3, u4) = (user(), user());
    let (s3, s4) = (
        registered(&registry, &u3).await,
        registered(&registry, &u4).await,
    );
    let (w3, w4) = (watch(&registry, u3, s3), watch(&registry, u4, s4));
    eventually("watchers joined", || async {
        registry.subscriber.watcher_count() == 2
    })
    .await;
    w3.abort();
    w4.abort();
    let _ = (w3.await, w4.await);
    eventually("aborted watchers leave no connection", || async {
        subscriber_connections(&admin, &name).await == before
    })
    .await;
    drop(serial);
}

/// A client that reconnects on its own after the server drops it.
async fn connect_reconnecting(delay_ms: u32) -> Client {
    let url = std::env::var("VALKEY_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
    let policy = ReconnectPolicy::new_constant(0, delay_ms);
    let client = Client::new(Config::from_url(&url).unwrap(), None, None, Some(policy));
    client.init().await.expect("connect");
    client
}

/// The subscriber connection drops and the client reconnects by itself while
/// a revocation is published: the broadcast never closes and never lags, yet
/// the waiting watcher still learns of the revocation, because the
/// reconnect resubscribes and flags a recheck.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_rechecks_after_the_client_reconnects_by_itself() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_e");
    let prefix = sweep.prefix().to_owned();
    let name = connection_name(&prefix);
    let registry = ValkeySessionRegistry::with_options(
        connect_reconnecting(1500).await,
        prefix,
        Duration::from_secs(60),
    )
    .await
    .expect("a registry");
    let before = subscriber_connections(&admin, &name).await;
    let (u1, u2) = (user(), user());
    let (s1, s2) = (
        registered(&registry, &u1).await,
        registered(&registry, &u2).await,
    );
    let (w1, w2) = (watch(&registry, u1, s1), watch(&registry, u2, s2));
    subscribed(&registry, &admin, &name, before + 1).await;

    kill_subscribers(&admin, &name).await;
    eventually("the subscriber connection is gone", || async {
        subscriber_connections(&admin, &name).await == before
    })
    .await;

    // Published while the client is between connections.
    registry.invalidate_session(&u1, &s1).await.unwrap();

    tokio::time::timeout(Duration::from_secs(6), w1)
        .await
        .expect("the watcher learns of the revocation after the reconnect")
        .unwrap();

    // The other watcher still holds the connection the client reopened,
    // and that connection is named as the first one was.
    eventually("the reopened connection carries the name", || async {
        subscriber_connections(&admin, &name).await == before + 1
    })
    .await;
    w2.abort();
    let _ = w2.await;
    drop(serial);
}

/// The counts are of the registry's own connection. Another client of the
/// same server holds a subscription while the count is first read and
/// closes it before the watcher's connection is counted: a count of every
/// pub/sub connection on the server would then never rise by one.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_counts_are_not_moved_by_another_clients_subscription() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_f");
    let prefix = sweep.prefix().to_owned();
    let name = connection_name(&prefix);
    let registry =
        ValkeySessionRegistry::with_options(connect().await, prefix, Duration::from_secs(60))
            .await
            .expect("a registry");

    let other = connect().await;
    let other_name = format!("axt-watch-other-{}", user());
    let set_name = CustomCommand::new_static("CLIENT", ClusterHash::FirstKey, false);
    let _: String = other
        .custom(set_name, vec!["SETNAME", other_name.as_str()])
        .await
        .expect("CLIENT SETNAME");
    other.subscribe("axt_watch_other").await.expect("subscribe");
    eventually("the other client's subscription is open", || async {
        subscriber_connections(&admin, &other_name).await == 1
    })
    .await;

    let before = subscriber_connections(&admin, &name).await;
    let u = user();
    let s = registered(&registry, &u).await;
    let w = watch(&registry, u, s);
    eventually("the watcher joined", || async {
        registry.subscriber.watcher_count() == 1
    })
    .await;
    other.quit().await.expect("quit");
    eventually("the other client's subscription is closed", || async {
        subscriber_connections(&admin, &other_name).await == 0
    })
    .await;
    subscribed(&registry, &admin, &name, before + 1).await;

    w.abort();
    let _ = w.await;
    eventually("connection closed after the last watcher", || async {
        subscriber_connections(&admin, &name).await == before
    })
    .await;
    drop(serial);
}

/// The user a refused-subscription test signs its registry in as.
pub(super) fn restricted_name() -> String {
    format!("watch{}", user().to_string().replace('-', ""))
}

/// Longer than a degraded watcher waits before its first poll.
pub(super) const POLLED_WITHIN: Duration = Duration::from_secs(9);

/// A Valkey user that may not use the revocation channels, which is what a
/// user made without a channel rule is: the server refuses the subscription
/// and no notice can ever arrive. The watcher asks the registry on a timer
/// instead, so it still learns that its session has ended.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_polls_when_the_server_refuses_the_subscription() {
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_g");
    let ttl = Duration::from_secs(60);
    let (denied, client) = client_denied(&admin, &restricted_name(), "resetchannels").await;
    let registry = ValkeySessionRegistry::with_options(client, sweep.prefix(), ttl)
        .await
        .expect("a registry");
    let u = user();
    let s = registered(&registry, &u).await;
    let w = watch(&registry, u, s);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!w.is_finished(), "the session is live");

    let elsewhere = ValkeySessionRegistry::with_options(admin.clone(), sweep.prefix(), ttl)
        .await
        .expect("a registry");
    elsewhere.invalidate_session(&u, &s).await.unwrap();
    let ended = tokio::time::timeout(POLLED_WITHIN, w).await;
    denied.remove(&admin).await;
    ended
        .expect("the watcher learns that its session has ended")
        .unwrap();
}

/// The channels are taken from the Valkey user while a watcher waits: the
/// server closes the subscribed connection and refuses the subscription of
/// the one the client opens in its place. The watcher asks the registry on a
/// timer from then on.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_polls_when_a_reconnected_client_may_not_subscribe() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_h");
    let ttl = Duration::from_secs(60);
    let user_name = restricted_name();
    let (allowed, client) = client_denied(&admin, &user_name, "allchannels").await;
    let policy = ReconnectPolicy::new_constant(0, 100);
    let reconnecting = Client::new(client.client_config(), None, None, Some(policy));
    reconnecting.init().await.expect("connect");
    let registry = ValkeySessionRegistry::with_options(reconnecting, sweep.prefix(), ttl)
        .await
        .expect("a registry");
    let u = user();
    let s = registered(&registry, &u).await;
    let w = watch(&registry, u, s);
    let name = connection_name(sweep.prefix());
    subscribed(&registry, &admin, &name, 1).await;

    let acl = CustomCommand::new_static("ACL", ClusterHash::FirstKey, false);
    let _: String = admin
        .custom(acl, vec!["SETUSER", user_name.as_str(), "resetchannels"])
        .await
        .expect("ACL SETUSER");
    eventually("the server closed the subscribed connection", || async {
        subscriber_connections(&admin, &name).await == 0
    })
    .await;
    // Let the client reconnect and ask for its channels again.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let elsewhere = ValkeySessionRegistry::with_options(admin.clone(), sweep.prefix(), ttl)
        .await
        .expect("a registry");
    elsewhere.invalidate_session(&u, &s).await.unwrap();
    let ended = tokio::time::timeout(POLLED_WITHIN, w).await;
    allowed.remove(&admin).await;
    ended
        .expect("the watcher learns that its session has ended")
        .unwrap();
    drop(serial);
}

/// The connection of the only watcher is dropped, the client is not one that
/// reconnects by itself, and no attempt at a new connection is due while the
/// test waits: the watcher has to find the revocation by asking.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_alone_learns_of_a_revocation_after_its_connection_is_lost() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_lone");
    let prefix = sweep.prefix().to_owned();
    let name = connection_name(&prefix);
    let registry =
        ValkeySessionRegistry::with_options(connect().await, prefix, Duration::from_secs(60))
            .await
            .expect("a registry");
    let user = user();
    let session = registered(&registry, &user).await;
    let watcher = watch(&registry, user, session);
    subscribed(&registry, &admin, &name, 1).await;
    // Before the loss, so that the watcher does not come first with an attempt.
    registry.subscriber.hold_off_attempts();

    kill_subscribers(&admin, &name).await;
    eventually("the subscriber connection is gone", || async {
        subscriber_connections(&admin, &name).await == 0
    })
    .await;
    registry.invalidate_session(&user, &session).await.unwrap();

    tokio::time::timeout(POLLED_WITHIN, watcher)
        .await
        .expect("the watcher asks the registry once its connection is lost")
        .unwrap();
    assert!(!registry.subscriber.is_subscribed());
    drop(serial);
}

/// Ending a user's sessions writes the time of the ending and then deletes
/// them. When the delete fails, no answer of the registry calls a session
/// from before that time live.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_session_from_before_the_ending_is_live_by_no_answer() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_ended");
    let client = connect().await;
    let clock = MockClock::at_reference();
    let registry = ValkeySessionRegistry::with_options(
        client.clone(),
        sweep.prefix().to_owned(),
        Duration::from_secs(60),
    )
    .await
    .expect("a registry")
    .with_clock(Arc::new(clock.clone()));
    let user = user();
    let old = registered(&registry, &user).await;
    let moved = SessionKey::of(&SessionId::new(&SystemRng));
    let rotated = registry.move_session(&user, &old, &moved).await.unwrap();
    assert!(matches!(rotated, crate::session::store::MoveOutcome::Moved));
    assert_eq!(
        registry.current_key(&user, &old).await.unwrap(),
        Some(moved)
    );

    // What `invalidate_user` leaves when its `DEL` is not answered.
    let ended_at = super::internal::user_keys(sweep.prefix(), &user)
        .unwrap()
        .ended_at;
    let ended = (clock.now().unix_millis() as f64, "ended");
    let _: () = client
        .zadd(&ended_at, None, None, false, false, ended)
        .await
        .unwrap();

    assert!(!registry.is_valid(&user, &moved).await.unwrap());
    let answers = (
        registry.current_key(&user, &moved).await.unwrap(),
        registry.current_key(&user, &old).await.unwrap(),
        registry.active_sessions(&user).await.unwrap(),
    );
    assert_eq!(answers, (None, None, Vec::new()));
    tokio::time::timeout(Duration::from_secs(3), watch(&registry, user, moved))
        .await
        .expect("a watch on it ends at once")
        .unwrap();
    // A session signed in to after the ending is one of the user's again.
    clock.advance_secs(1);
    let new = registered(&registry, &user).await;
    assert_eq!(registry.active_sessions(&user).await.unwrap(), [new]);
    assert_eq!(registry.current_key(&user, &new).await.unwrap(), Some(new));
    drop(serial);
}

/// A registry over a server that has refused `DEL` since it was built, on
/// which a session of `user` was registered. Ending the user's sessions writes
/// the time and fails.
async fn registry_without_del(
    admin: &Client,
    sweep: &crate::testing::valkey_sweep::KeySweep,
    user: &UserId,
) -> (
    crate::testing::valkey_server::AclUser,
    ValkeySessionRegistry,
    SessionKey,
) {
    let name = format!(
        "nodel{}",
        UserId::new(&SystemRng).to_string().replace('-', "")
    );
    let (nodel, restricted) = super::registry_tests::client_denied(admin, &name, "-del").await;
    let registry = ValkeySessionRegistry::assembled(
        restricted,
        sweep.prefix().into(),
        Duration::from_secs(60),
    );
    let session = registered(&registry, user).await;
    (nodel, registry, session)
}

/// What is left of an ending whose `DEL` failed is no session: a cut-off
/// keeps none and admits none again, and a move finds none.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_an_ended_session_is_neither_kept_nor_moved() {
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("ended_kept");
    let user = user();
    let (nodel, registry, session) = registry_without_del(&admin, &sweep, &user).await;
    registry
        .invalidate_user(&user)
        .await
        .expect_err("the DEL is refused");

    let new = SessionKey::of(&SessionId::new(&SystemRng));
    let moved = registry.move_session(&user, &session, &new).await;
    let cut = registry.invalidate_other_sessions(&user, &session).await;
    let valid = registry.is_valid(&user, &session).await;
    nodel.remove(&admin).await;
    assert_eq!(
        (moved.unwrap(), cut.unwrap(), valid.unwrap()),
        (
            crate::session::store::MoveOutcome::OldGone,
            crate::session::store::CutOff::NotHeld,
            false
        )
    );
}

/// The time of the ending is written before the `DEL`, so the sessions have
/// ended also when it fails, and a watcher that waits is told.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_is_told_of_an_ending_whose_del_failed() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_nodel");
    let user = user();
    let (nodel, registry, session) = registry_without_del(&admin, &sweep, &user).await;
    let watcher = watch(&registry, user, session);
    let name = connection_name(sweep.prefix());
    subscribed(&registry, &admin, &name, 1).await;

    let ended = registry.invalidate_user(&user).await;
    let told = tokio::time::timeout(Duration::from_secs(5), watcher).await;
    nodel.remove(&admin).await;
    drop(serial);
    ended.expect_err("the DEL is refused");
    told.expect("the watcher is told").unwrap();
}

/// Two registries under one prefix: one that may do everything, and one on
/// a connection to which the server has refused what `denied` takes away since
/// it was built.
async fn registry_and_one_denied(
    admin: &Client,
    prefix: &str,
    denied: &str,
) -> (
    crate::testing::valkey_server::AclUser,
    ValkeySessionRegistry,
    ValkeySessionRegistry,
) {
    let name = format!(
        "denied{}",
        UserId::new(&SystemRng).to_string().replace('-', "")
    );
    let (acl, restricted) = super::registry_tests::client_denied(admin, &name, denied).await;
    let ttl = Duration::from_secs(60);
    let whole = ValkeySessionRegistry::with_options(connect().await, prefix.to_owned(), ttl)
        .await
        .expect("a registry");
    let denied = ValkeySessionRegistry::assembled(restricted, prefix.into(), ttl);
    (acl, whole, denied)
}

/// The server refuses the write of the ending's time and would take the
/// `DEL`: what a server at its `maxmemory` under `noeviction`, the policy the
/// book asks for, does (`ZADD` is refused for want of memory, `DEL` is not).
/// The caller hears the failure, and the sessions are ended all the same.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_an_ending_whose_time_is_refused_still_deletes_the_sessions() {
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("ended_nozadd");
    let user = user();
    let (acl, whole, denied) = registry_and_one_denied(&admin, sweep.prefix(), "-zadd").await;
    let session = registered(&whole, &user).await;

    let ended = denied.invalidate_user(&user).await;
    let valid = whole.is_valid(&user, &session).await;
    acl.remove(&admin).await;
    ended.expect_err("the ZADD is refused");
    assert!(
        !valid.unwrap(),
        "the DEL was never sent, and the session is still valid"
    );
}

/// The time of the ending is written and its `EXPIRE` is refused: every read
/// says the session has ended, so a watcher that waits is told, as it is when
/// the `DEL` fails.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_watch_is_told_of_an_ending_whose_expiry_failed() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("watch_noexpire");
    let user = user();
    let (acl, whole, denied) = registry_and_one_denied(&admin, sweep.prefix(), "-expire").await;
    let session = registered(&whole, &user).await;
    let watcher = watch(&whole, user, session);
    let name = connection_name(sweep.prefix());
    subscribed(&whole, &admin, &name, 1).await;

    let ended = denied.invalidate_user(&user).await;
    let valid = whole.is_valid(&user, &session).await;
    let told = tokio::time::timeout(Duration::from_secs(5), watcher).await;
    acl.remove(&admin).await;
    drop(serial);
    ended.expect_err("the EXPIRE is refused");
    assert!(!valid.unwrap(), "the time of the ending was written");
    told.expect("the watcher is told").unwrap();
}
