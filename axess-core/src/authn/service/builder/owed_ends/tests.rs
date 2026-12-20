use super::OwedEnds;
use std::time::Duration;

/// A task is counted from its spawn until it ends, and a waiter for none
/// running returns once the last one has.
#[tokio::test(start_paused = true)]
async fn a_task_is_counted_until_it_ends() {
    let owed = OwedEnds::default();
    let first = owed.spawn(tokio::time::sleep(Duration::from_secs(5)));
    let second = owed.spawn(tokio::time::sleep(Duration::from_secs(9)));
    assert_eq!(owed.running(), 2);

    first.await.unwrap();
    assert_eq!(owed.running(), 1);
    let idle = tokio::time::timeout(Duration::from_secs(30), owed.idle()).await;
    assert!(idle.is_ok(), "the wait outlasted the last task");
    assert_eq!(owed.running(), 0);
    second.await.unwrap();
}

/// A task a stopping runtime drops unrun gives its place back, so a count
/// never stays above what can still run.
#[test]
fn a_task_dropped_unrun_is_no_longer_counted() {
    let owed = OwedEnds::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    drop(owed.spawn_on(runtime.handle(), std::future::pending::<()>()));
    assert_eq!(owed.running(), 1);
    drop(runtime);
    assert_eq!(owed.running(), 0);
}

/// With nothing running, the wait returns at once.
#[tokio::test(start_paused = true)]
async fn the_wait_returns_at_once_when_nothing_runs() {
    let owed = OwedEnds::default();
    let idle = tokio::time::timeout(Duration::from_millis(1), owed.idle()).await;
    assert!(idle.is_ok());
}
