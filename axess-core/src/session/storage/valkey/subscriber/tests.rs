//! Routing of revocation messages to watchers, without a server: the
//! dispatcher's handlers are plain methods, so the routing is checked by
//! calling them.

use super::*;
use std::sync::atomic::Ordering::SeqCst;

fn channels(n: usize) -> [String; 2] {
    [
        format!("p:revoked-user:u{n}"),
        format!("p:revoked-session:s{n}"),
    ]
}

fn wakeups(hold: &Hold) -> usize {
    hold.slot.wakeups.load(SeqCst)
}

/// A thousand revocations for other users and sessions wake none of a
/// thousand watchers.
#[test]
fn revocations_for_other_channels_wake_no_watcher() {
    let shared = SharedSubscriber::new();
    let holds: Vec<Hold> = (0..1000).map(|n| shared.register(channels(n))).collect();
    for n in 1000..2000 {
        let [user, session] = channels(n);
        shared.dispatch_message(&user);
        shared.dispatch_message(&session);
    }
    assert!(holds.iter().all(|h| wakeups(h) == 0));
    assert_eq!(shared.watcher_count(), 1000);
}

/// A message wakes exactly the watchers of its channel, and a user-level
/// message reaches every session of that user.
#[tokio::test]
async fn a_revocation_wakes_only_the_watchers_of_its_channel() {
    let shared = SharedSubscriber::new();
    let a = shared.register(["p:revoked-user:alice".into(), "p:revoked-session:a1".into()]);
    let b = shared.register(["p:revoked-user:alice".into(), "p:revoked-session:a2".into()]);
    let c = shared.register(["p:revoked-user:bob".into(), "p:revoked-session:b1".into()]);

    shared.dispatch_message("p:revoked-session:a1");
    assert_eq!((wakeups(&a), wakeups(&b), wakeups(&c)), (1, 0, 0));
    assert_eq!(a.slot.next().await, Event::Revoked);

    shared.dispatch_message("p:revoked-user:alice");
    assert_eq!((wakeups(&a), wakeups(&b), wakeups(&c)), (2, 1, 0));
    assert_eq!(b.slot.next().await, Event::Revoked);
}

/// Dropped messages flag every watcher once for a recheck, although each
/// sits under two channels.
#[tokio::test]
async fn a_lag_flags_every_watcher_once_for_a_recheck() {
    let shared = SharedSubscriber::new();
    let holds: Vec<Hold> = (0..50).map(|n| shared.register(channels(n))).collect();
    shared.dispatch_lag();
    assert!(holds.iter().all(|h| wakeups(h) == 1));
    for hold in &holds {
        assert_eq!(hold.slot.next().await, Event::Recheck);
    }
}

/// A notification sent before the watcher waits is not lost.
#[tokio::test]
async fn a_notification_before_the_wait_is_kept() {
    let shared = SharedSubscriber::new();
    let hold = shared.register(channels(1));
    shared.dispatch_message(&channels(1)[1]);
    let event = tokio::time::timeout(std::time::Duration::from_secs(1), hold.slot.next())
        .await
        .expect("the stored wake-up is delivered");
    assert_eq!(event, Event::Revoked);
}

/// Dropping a hold removes its slot from every route.
#[test]
fn dropping_a_hold_removes_its_routes() {
    let shared = SharedSubscriber::new();
    let keep = shared.register(channels(1));
    let gone = shared.register(channels(1));
    drop(gone);
    assert_eq!(shared.watcher_count(), 1);
    assert_eq!(
        shared.lock().routes.values().map(Vec::len).sum::<usize>(),
        2
    );
    drop(keep);
    assert!(shared.lock().routes.is_empty());
}

/// After the dispatcher sees `Closed`, the connection is already forgotten, so
/// the next join sees none to replace. The loss is still remembered, and the
/// reconnect flags every waiting watcher for a recheck.
#[tokio::test]
async fn a_closed_connection_is_rechecked_after_the_reconnect() {
    let shared = SharedSubscriber::new();
    let a = shared.register(channels(1));
    let b = shared.register(channels(2));

    shared.dispatch_closed(0);
    assert_eq!(a.slot.next().await, Event::Closed);
    assert_eq!(b.slot.next().await, Event::Closed);
    assert!(shared.lock().lost);

    shared.finish_reconnect(1);
    assert_eq!(a.slot.next().await, Event::Recheck);
    assert_eq!(b.slot.next().await, Event::Recheck);
    assert!(!shared.lock().lost);

    // A reconnect with nothing lost flags nobody.
    shared.finish_reconnect(1);
    assert_eq!(wakeups(&a), 2);
}

/// The client ends the message channel and the error channel in no fixed
/// order. Whichever closes first, the watchers are told that nothing will be
/// pushed to them any more.
#[tokio::test]
async fn the_end_of_either_channel_tells_the_watchers() {
    for errors_end in [true, false] {
        let shared = SharedSubscriber::new();
        let waiting = shared.register(channels(1));
        let (messages, message_rx) = tokio::sync::broadcast::channel(1);
        let (errors, error_rx) = tokio::sync::broadcast::channel(1);
        let still_open: Box<dyn std::any::Any> = if errors_end {
            drop(errors);
            Box::new(messages)
        } else {
            drop(messages);
            Box::new(errors)
        };

        dispatch(message_rx, error_rx, Arc::downgrade(&shared), 0).await;

        drop(still_open);
        assert!(shared.lock().lost, "errors end first: {errors_end}");
        assert_eq!(waiting.slot.next().await, Event::Closed);
    }
}

/// A dead connection that is replaced and whose replacement cannot be opened
/// tells the waiting watchers, and the loss survives to the next success.
#[tokio::test]
async fn a_failed_replacement_tells_the_waiting_watchers() {
    let shared = SharedSubscriber::new();
    let waiting = shared.register(channels(1));
    shared.connection_lost();
    assert_eq!(waiting.slot.next().await, Event::Closed);
    assert!(shared.lock().lost);
    shared.finish_reconnect(1);
    assert_eq!(waiting.slot.next().await, Event::Recheck);
}

/// A loss recorded after the connection was heard is not cleared with those
/// before it: the watchers go on polling until the next connection is heard.
#[tokio::test]
async fn a_loss_after_the_connection_was_heard_stands() {
    let shared = SharedSubscriber::new();
    let waiting = shared.register(channels(1));
    let heard_after = shared.lose_if_current(0).expect("a loss");
    shared.connection_lost();

    shared.finish_reconnect(heard_after);
    assert!(shared.lock().lost);
    assert_eq!(waiting.slot.next().await, Event::Closed);
    assert_eq!(wakeups(&waiting), 2, "no recheck was asked for");
}

/// A client that did not connect in time is let go: the quit that would close
/// it is not waited for without end, and nothing of the client is left.
#[tokio::test(start_paused = true)]
async fn a_client_that_never_connected_leaves_no_task_behind() {
    // The system takes the connection and nobody answers on it.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let config = Config::from_url(&format!("redis://127.0.0.1:{port}")).expect("a valid url");
    let tasks = || {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    };
    let before = tasks();
    {
        let client = Client::new(config, None, None, None);
        let pending = QuitOnDrop(Some(client.clone()));
        let connected = tokio::time::timeout(SETUP_TIMEOUT, client.init()).await;
        assert!(connected.is_err(), "the silent host answered");
        drop(pending);
    }
    // Longer than the client waits for its connection.
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    assert_eq!(tasks(), before);
}

/// A connection of the given generation that was never initialised, with
/// dispatcher and reconnector tasks that never finish: state to hold in a
/// subscriber without a server.
fn idle_connection(generation: u64) -> (Connection, tokio::task::AbortHandle) {
    let client = Client::new(
        Config::from_url("redis://127.0.0.1:1").expect("a valid url"),
        None,
        None,
        None,
    );
    let reconnector = tokio::spawn(std::future::pending::<()>());
    let probe = reconnector.abort_handle();
    let connection = Connection {
        client,
        dispatcher: tokio::spawn(std::future::pending::<()>()),
        reconnector,
        generation,
    };
    (connection, probe)
}

/// The dispatcher of a replaced connection reports its close late: the
/// newer connection stays, its reconnector keeps running, and no watcher is
/// told anything.
#[tokio::test]
async fn a_stale_dispatchers_close_does_not_drop_the_new_connection() {
    let shared = SharedSubscriber::new();
    let watcher = shared.register(channels(1));
    let (connection, probe) = idle_connection(2);
    {
        let mut state = shared.lock();
        state.generation = 2;
        state.connection = Some(connection);
    }

    shared.dispatch_closed(1);

    assert_eq!(
        shared
            .current_connection()
            .map(|(_, generation)| generation),
        Some(2),
        "a stale close took the live connection"
    );
    assert!(!probe.is_finished(), "the live reconnector was aborted");
    assert_eq!(wakeups(&watcher), 0);
    assert!(!shared.lock().lost);
    assert_eq!(shared.lock().generation, 2);
}

/// The close of the current connection drops it, tells the watchers and
/// records the loss.
#[tokio::test]
async fn a_current_dispatchers_close_drops_its_connection() {
    let shared = SharedSubscriber::new();
    let watcher = shared.register(channels(1));
    let (connection, _) = idle_connection(2);
    {
        let mut state = shared.lock();
        state.generation = 2;
        state.connection = Some(connection);
    }

    shared.dispatch_closed(2);

    assert!(shared.current_connection().is_none());
    assert_eq!(watcher.slot.next().await, Event::Closed);
    assert!(shared.lock().lost);
}

/// The reconnector of a replaced connection reports a reconnect late: the
/// newer connection stays at its generation, no watcher is woken, no loss is
/// recorded, and the stale reconnector is told to stop.
#[tokio::test]
async fn a_stale_reconnectors_reconnect_leaves_the_new_connection_alone() {
    let shared = SharedSubscriber::new();
    let watcher = shared.register(channels(1));
    let (connection, probe) = idle_connection(2);
    {
        let mut state = shared.lock();
        state.generation = 2;
        state.connection = Some(connection);
    }

    let resubscribe = on_reconnect(&shared, 1);

    assert_eq!(resubscribe, None, "a stale reconnector resubscribed");
    assert_eq!(wakeups(&watcher), 0, "a stale reconnect woke a watcher");
    assert!(!shared.lock().lost, "a stale reconnect recorded a loss");
    assert_eq!(
        shared
            .current_connection()
            .map(|(_, generation)| generation),
        Some(2)
    );
    assert!(!probe.is_finished());
}

/// A reconnect of the current connection tells every watcher the connection
/// was lost, records the loss for the recheck that follows the resubscribe,
/// and has the reconnector subscribe the patterns again.
#[tokio::test]
async fn a_current_reconnectors_reconnect_tells_the_watchers() {
    let shared = SharedSubscriber::new();
    let watcher = shared.register(channels(1));
    let (connection, _) = idle_connection(2);
    {
        let mut state = shared.lock();
        state.generation = 2;
        state.connection = Some(connection);
    }

    let losses = on_reconnect(&shared, 2).expect("the current reconnector resubscribes");
    assert_eq!(watcher.slot.next().await, Event::Closed);
    assert!(shared.lock().lost);
    shared.finish_reconnect(losses);
    assert_eq!(watcher.slot.next().await, Event::Recheck);
}

/// The connection's name is the registry's prefix after a fixed label, with
/// every byte a client name may not hold, and `%` itself, written as `%XX`.
#[test]
fn the_connection_name_spells_the_prefix_in_printable_ascii() {
    assert_eq!(connection_name("axess"), "axess-revocations:axess");
    assert_eq!(
        connection_name("{tenant-a}:sessions"),
        "axess-revocations:{tenant-a}:sessions"
    );
    assert_eq!(
        connection_name("a b\n%\u{e9}\u{7f}"),
        "axess-revocations:a%20b%0A%25%C3%A9%7F"
    );
    assert_ne!(connection_name("a b"), connection_name("a%20b"));
}

/// A connection that was opened and not handed on, as when the watcher that
/// opened it was aborted, is closed when its guard is dropped: the client
/// would otherwise keep it open, and each such watcher would leave one.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_connection_whose_setup_was_given_up_is_closed() {
    use super::super::registry_tests::connect;
    use super::super::watch_tests::{eventually, subscriber_connections};
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("given_up");
    let name = connection_name(sweep.prefix());
    let subscriber = connect().await;
    name_connection(&subscriber, &name).await;
    subscriber
        .psubscribe(format!("{}:*", sweep.prefix()))
        .await
        .expect("PSUBSCRIBE");
    let pending = QuitOnDrop(Some(subscriber));
    eventually("the connection is subscribed", || async {
        subscriber_connections(&admin, &name).await == 1
    })
    .await;
    drop(pending);
    eventually("the connection is closed", || async {
        subscriber_connections(&admin, &name).await == 0
    })
    .await;
}

/// Of two watchers of one session, the one that leaves takes its own slot
/// and no other: a revocation still wakes the one that stays.
#[test]
fn a_watcher_that_leaves_does_not_take_another_ones_place() {
    let shared = SharedSubscriber::new();
    let (leaves, stays) = (shared.register(channels(1)), shared.register(channels(1)));
    drop(leaves);
    let [_, session] = channels(1);
    shared.dispatch_message(&session);
    assert_eq!(wakeups(&stays), 1);
}

/// A connection answers a `PING` while it is open and not once it is quit.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn an_open_connection_answers_a_ping_and_a_closed_one_does_not() {
    let client = super::super::registry_tests::connect().await;
    assert!(answers_ping(&client).await);
    client.quit().await.expect("QUIT");
    assert!(!answers_ping(&client).await);
}

/// Only a server that refuses the name is said to have left a connection
/// without one.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_connection_that_took_its_name_is_not_reported_as_unnamed() {
    use super::super::registry_tests::{client_denied, connect};
    const UNNAMED: &str = "could not be named";
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("unnamed");
    let name = connection_name(sweep.prefix());
    let user = format!(
        "noname{}",
        crate::authn::ids::UserId::new(&axess_rng::SystemRng)
    )
    .replace('-', "");
    let (user, restricted) = client_denied(&admin, &user, "-client").await;
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    name_connection(&admin, &name).await;
    assert!(!capture.contains_at_level(tracing::Level::DEBUG, UNNAMED));
    name_connection(&restricted, &name).await;
    assert!(capture.contains_at_level(tracing::Level::DEBUG, UNNAMED));
    drop(capture);
    user.remove(&admin).await;
}

/// Each connection a watcher opens is numbered after the one before it, so the
/// late end of a replaced connection leaves the live one alone.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_replaced_connections_late_end_leaves_the_one_opened_after_it() {
    let base = super::super::registry_tests::connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("late_end");
    let shared = SharedSubscriber::new();
    let current = || shared.current_connection().map(|(_, number)| number);

    let first = shared.register(channels(1));
    assert!(shared.connect(&base, sweep.prefix()).await);
    let replaced = current().expect("the first watcher opened a connection");
    shared.dispatch_closed(replaced);
    assert_eq!(current(), None);

    let second = shared.register(channels(2));
    assert!(shared.connect(&base, sweep.prefix()).await);
    let live = current().expect("the second watcher opened a connection");
    shared.dispatch_closed(replaced);
    assert_eq!(current(), Some(live));
    drop((first, second));
}
