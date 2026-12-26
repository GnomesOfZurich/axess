//! The spacing of the attempts, and that the watchers of one registry make
//! them together: without a server, on a paused clock. And what an attempt
//! does with a connection that is there, against a live server.

use super::super::super::registry_tests::connect;
use super::super::{Connection, Event, Hold, revocation_patterns, revocation_session_channel};
use super::*;
use crate::testing::valkey_server::AclUser;

/// Reconnection attempts are spaced on the monotonic clock, doubling to a
/// cap.
#[tokio::test(start_paused = true)]
async fn failed_attempts_back_off_doubling_to_a_cap() {
    let secs = |n: u64| std::time::Duration::from_secs(n);
    let mut backoff = Backoff::default();
    assert!(backoff.ready());
    backoff.failed();
    assert!(!backoff.ready());
    tokio::time::advance(secs(1)).await;
    assert!(backoff.ready(), "the first interval is a second");
    backoff.failed();
    tokio::time::advance(secs(1)).await;
    assert!(!backoff.ready());
    tokio::time::advance(secs(1)).await;
    assert!(backoff.ready(), "the second is two");
    for _ in 0..40 {
        backoff.failed();
    }
    tokio::time::advance(secs(BACKOFF_MAX_SECS - 1)).await;
    assert!(!backoff.ready());
    tokio::time::advance(secs(1)).await;
    assert!(backoff.ready(), "it never exceeds the cap");
}

/// The spacing of reconnection attempts is measured on the monotonic clock:
/// once the longest backoff has elapsed the next attempt is due, whatever
/// happened to the wall clock meanwhile (the registry's injected clock,
/// which the backoff no longer reads, can be stepped back or frozen).
#[tokio::test(start_paused = true)]
async fn a_wall_clock_step_back_does_not_hold_off_the_reconnect() {
    let mut backoff = Backoff::default();
    backoff.failed();
    tokio::time::advance(std::time::Duration::from_secs(BACKOFF_MAX_SECS + 1)).await;
    assert!(
        backoff.ready(),
        "the backoff has elapsed; the wall clock's step back must not hold the attempt off"
    );
}

/// Three watchers with no server to connect to make the attempts of one: each
/// is counted, and the pauses between them double.
#[tokio::test(start_paused = true)]
async fn watchers_that_wait_together_make_the_attempts_of_one() {
    let shared = SharedSubscriber::new();
    // Nothing listens on the port, so every attempt fails.
    let config = Config::from_url("redis://127.0.0.1:1").expect("a URL");
    let base = Client::new(config, None, None, None);
    let attempts = || shared.attempts.load(std::sync::atomic::Ordering::SeqCst);
    let holds = [1, 2, 3].map(|n: usize| {
        shared.register([
            format!("p:revoked-user:u{n}"),
            format!("p:revoked-session:s{n}"),
        ])
    });
    assert!(!shared.connect(&base, "p").await);
    assert_eq!(attempts(), 1);

    let waiting = async {
        tokio::join!(
            shared.keep_open(&base, "p"),
            shared.keep_open(&base, "p"),
            shared.keep_open(&base, "p")
        )
    };
    // Pauses of 1, 2, 4, 8 and 16 seconds, and up to two in each attempt: the
    // seventh is not due before second 61.
    let waited = tokio::time::timeout(std::time::Duration::from_secs(45), waiting).await;
    assert!(waited.is_err());
    assert_eq!(attempts(), 6);
    assert_eq!(shared.lock().backoff.failures, 6);
    drop(holds);
}

/// A subscriber with one connection under `prefix`, opened by the hold it
/// comes with.
async fn connected(base: &Client, prefix: &str) -> (Arc<SharedSubscriber>, Hold) {
    let shared = SharedSubscriber::new();
    let hold = shared.register(channels(prefix));
    assert!(shared.connect(base, prefix).await);
    (shared, hold)
}

fn channels(prefix: &str) -> [String; 2] {
    [
        format!("{prefix}:revoked-user:u"),
        revocation_session_channel(prefix, "s"),
    ]
}

/// Have the one watcher of `shared` wait as watchers do, until it is told to
/// ask the registry.
async fn until_recheck(shared: &Arc<SharedSubscriber>, base: &Client, prefix: &str, hold: &Hold) {
    let told = async { while hold.slot.next().await != Event::Recheck {} };
    let waited = async {
        tokio::select! {
            () = told => {}
            never = shared.keep_open(base, prefix) => match never {},
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(15), waited)
        .await
        .expect("the loss is over in the end");
}

/// A loss that no reconnect follows, as when a node has left a cluster: the
/// connection answers a `PING` all the while. Nobody is told that it serves
/// until it is heard to, and then it is kept and the loss is over.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_loss_no_reconnect_follows_is_over_once_the_connection_is_heard() {
    let base = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("heard_again");
    let prefix = sweep.prefix();
    let (shared, first) = connected(&base, prefix).await;
    let (client, generation) = shared.current_connection().expect("connected");

    shared.lose_if_current(generation).expect("recorded");
    assert!(answers_ping(&client).await);
    let later = shared.register(channels(prefix));
    assert!(
        !shared.connect(&base, prefix).await,
        "a connection recorded as lost was called connected"
    );

    until_recheck(&shared, &base, prefix, &first).await;
    assert_eq!(later.slot.next().await, Event::Recheck);
    let kept = shared.current_connection().map(|(_, number)| number);
    assert_eq!(kept, Some(generation), "a sound connection was replaced");
    assert!(shared.is_subscribed());
    assert!(shared.connect(&base, prefix).await);
}

/// A connection that answers a `PING` and is no longer subscribed: it
/// subscribes again, and a revocation is pushed as before.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_connection_that_lost_its_subscription_is_subscribed_again() {
    let base = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("subscribed_again");
    let prefix = sweep.prefix();
    let (shared, hold) = connected(&base, prefix).await;
    let (client, generation) = shared.current_connection().expect("connected");
    client
        .punsubscribe(revocation_patterns(prefix))
        .await
        .expect("PUNSUBSCRIBE");
    shared.lose_if_current(generation).expect("recorded");

    until_recheck(&shared, &base, prefix, &hold).await;
    base.publish::<(), _, _>(revocation_session_channel(prefix, "s"), "1")
        .await
        .expect("PUBLISH");
    let event = tokio::time::timeout(std::time::Duration::from_secs(5), hold.slot.next());
    assert_eq!(event.await.expect("a push"), Event::Revoked);
}

/// A connection that answers a `PING` and cannot be subscribed gives way to a
/// new one.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_connection_that_hears_nothing_is_replaced() {
    let base = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("hears_nothing");
    let prefix = sweep.prefix();
    let shared = SharedSubscriber::new();
    let hold = shared.register(channels(prefix));
    let (deaf, client) = AclUser::signed_in(&base, &["+ping".to_owned()]).await;
    assert!(answers_ping(&client).await);
    {
        let mut state = shared.lock();
        state.generation = 4;
        state.connection = Some(Connection {
            client,
            dispatcher: tokio::spawn(std::future::pending()),
            reconnector: tokio::spawn(std::future::pending()),
            generation: 4,
        });
    }
    shared.lose_if_current(4).expect("recorded");

    until_recheck(&shared, &base, prefix, &hold).await;
    let number = shared.current_connection().map(|(_, number)| number);
    assert_eq!(number, Some(5));
    assert!(shared.is_subscribed());
    deaf.remove(&base).await;
}
