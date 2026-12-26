use super::*;
use crate::session::data::SessionData;
use crate::session::id::SessionKey;
use crate::session::store::{ConditionalUpdate, MemorySessionStore, SessionStore};
use crate::testing::store_double::StoreDouble;
use std::collections::HashSet;

const KEY: SessionKey = SessionKey::from_bytes([7; 32]);
const TTL: Duration = Duration::from_secs(60);

type Store = StoreDouble<MemorySessionStore>;

/// Reads the row and adds one to its counter. `careful` writes only over the
/// revision it read.
async fn add_one(store: Store, careful: bool) {
    loop {
        let mut row = store.load(&KEY).await.unwrap().unwrap();
        let read = row.revision;
        row.revision += 1;
        row.custom["n"] = (row.custom["n"].as_u64().unwrap() + 1).into();
        if !careful {
            store.save(&KEY, &row, TTL).await.unwrap();
            return;
        }
        let wrote = store.update_if_revision(&KEY, read, &row, TTL).await;
        if wrote.unwrap() == ConditionalUpdate::Written {
            return;
        }
    }
}

async fn count_to_two(careful: bool) -> Vec<Run<u64>> {
    every_order(|turns| async move {
        let store = StoreDouble::over(MemorySessionStore::new()).before(turns.hook());
        let row = SessionData {
            custom: serde_json::json!({ "n": 0 }),
            ..SessionData::default()
        };
        store.save(&KEY, &row, TTL).await.unwrap();
        turns
            .race(
                add_one(store.clone(), careful),
                add_one(store.clone(), careful),
            )
            .await;
        store.load(&KEY).await.unwrap().unwrap().custom["n"]
            .as_u64()
            .unwrap()
    })
    .await
}

#[tokio::test]
async fn every_order_is_run_once() {
    let runs = count_to_two(false).await;
    let orders: HashSet<_> = runs.iter().map(|run| run.order.clone()).collect();
    assert_eq!((runs.len(), orders.len()), (6, 6), "two calls against two");
}

#[tokio::test]
async fn a_lost_update_shows_in_the_orders_that_lose_it_and_no_other() {
    let runs = count_to_two(false).await;
    let lost = runs.iter().filter(|run| run.outcome == 1).count();
    assert_eq!((lost, runs.len() - lost), (4, 2));
}

#[tokio::test]
async fn a_conditional_write_loses_nothing_in_any_order() {
    for run in count_to_two(true).await {
        assert_eq!(run.outcome, 2, "{run}");
    }
}

/// Makes `calls` loads, one after another.
async fn loads(store: Store, calls: usize) {
    for _ in 0..calls {
        store.load(&KEY).await.unwrap();
    }
}

/// Every order of a race between what `a` and `b` make of the store.
async fn race<A, B, FutA, FutB>(a: A, b: B) -> Vec<Run<()>>
where
    A: Fn(Store) -> FutA,
    B: Fn(Store) -> FutB,
    FutA: Future<Output = ()> + Send + 'static,
    FutB: Future<Output = ()> + Send + 'static,
{
    every_order(|turns| {
        let store = StoreDouble::over(MemorySessionStore::new()).before(turns.hook());
        let (a, b) = (a(store.clone()), b(store.clone()));
        async move {
            turns.race(a, b).await;
            // Leaves a task that a request spawned the time to run.
            tokio::time::sleep(Duration::from_millis(5)).await;
            load_in_a_task(store).await;
        }
    })
    .await
}

/// Makes one load in a task of its own and waits for it, as the session
/// layer does when it finishes a request.
async fn load_in_a_task(store: Store) {
    tokio::spawn(loads(store, 1)).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_number_of_orders_is_what_the_calls_allow() {
    for (a, b, orders) in [(1, 1, 2), (2, 3, 10), (3, 3, 20), (5, 5, 252)] {
        let last_in_a_task = move |store: Store| async move {
            loads(store.clone(), a - 1).await;
            load_in_a_task(store).await;
        };
        let runs = race(last_in_a_task, move |store| loads(store, b)).await;
        let distinct: HashSet<_> = runs.iter().map(|run| run.order.clone()).collect();
        assert_eq!((runs.len(), distinct.len()), (orders, orders), "{a} on {b}");
        for run in &runs {
            let of_a = run.order.iter().filter(|(racer, _)| *racer == Racer::A);
            assert_eq!((of_a.count(), run.order.len()), (a, a + b), "{run:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[should_panic(expected = "a runtime of one thread")]
async fn several_threads_are_refused() {
    race(|s| loads(s, 1), |s| loads(s, 1)).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "nothing was raced")]
async fn a_store_without_the_hook_is_not_a_pass() {
    every_order(|turns| async move {
        let store = StoreDouble::over(MemorySessionStore::new());
        turns
            .race(loads(store.clone(), 2), loads(store.clone(), 2))
            .await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "nothing was raced")]
async fn a_request_that_never_reaches_the_store_is_not_a_pass() {
    race(|s| loads(s, 2), |_| async {}).await;
}

/// A request that answers and leaves a task that loads after `wait`.
fn leaves_a_load(
    wait: u64,
) -> impl Fn(Store) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
    move |store| {
        Box::pin(async move {
            loads(store.clone(), 1).await;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(wait)).await;
                loads(store, 1).await;
            });
        })
    }
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "left one to a task")]
async fn a_task_left_to_load_at_once_is_refused() {
    race(leaves_a_load(0), |s| loads(s, 2)).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "while the other moved")]
async fn a_task_left_to_load_while_the_other_waits_is_refused() {
    let slow = |store: Store| async move {
        loads(store.clone(), 1).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        loads(store, 1).await;
    };
    race(leaves_a_load(3), slow).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "another of its own was stopped")]
async fn a_call_beside_one_left_to_a_task_is_refused() {
    let both = |store: Store| async move {
        let task = tokio::spawn(loads(store.clone(), 1));
        loads(store, 1).await;
        task.await.unwrap();
    };
    race(both, |s| loads(s, 1)).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "another of its own was stopped")]
async fn two_calls_of_one_request_at_once_are_refused() {
    let both = |store: Store| async move {
        tokio::join!(loads(store.clone(), 1), loads(store, 1));
    };
    race(both, |s| loads(s, 1)).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "gave one up")]
async fn a_call_given_up_while_stopped_is_refused() {
    let impatient = |store: Store| async move {
        let _ = tokio::time::timeout(Duration::from_millis(1), loads(store, 1)).await;
    };
    let slow = |store: Store| async move {
        loads(store.clone(), 1).await;
        tokio::time::sleep(Duration::from_millis(2)).await;
        loads(store, 1).await;
    };
    race(impatient, slow).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "did not repeat")]
async fn a_scenario_that_changes_between_runs_is_refused() {
    let run = std::sync::atomic::AtomicUsize::new(0);
    let changes = move |store: Store| {
        let saves = run.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 2 == 1;
        async move {
            if saves {
                let row = SessionData::default();
                store.save(&KEY, &row, TTL).await.unwrap();
            } else {
                loads(store.clone(), 1).await;
            }
            loads(store, 1).await;
        }
    };
    race(changes, |s| loads(s, 2)).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "by neither request")]
async fn a_call_of_the_scenario_itself_during_the_race_is_refused() {
    every_order(|turns| async move {
        let store = StoreDouble::over(MemorySessionStore::new()).before(turns.hook());
        tokio::join!(
            turns.race(loads(store.clone(), 1), loads(store.clone(), 1)),
            loads(store.clone(), 1),
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "after the race")]
async fn a_task_left_to_load_after_the_race_is_refused() {
    race(|s| loads(s, 1), leaves_a_load(3)).await;
}

/// As the idle task of a connection pool does.
#[tokio::test(start_paused = true)]
async fn a_task_that_lives_on_without_a_call_is_none_of_our_business() {
    let connects = |store: Store| async move {
        tokio::spawn(std::future::pending::<()>());
        loads(store, 1).await;
    };
    assert_eq!(race(connects, |s| loads(s, 1)).await.len(), 2);
}

/// Races `a` and `b` beside a task of the application's own that loads.
async fn race_beside_a_sweep(calls_of_b: usize) {
    every_order(|turns| async move {
        let store = StoreDouble::over(MemorySessionStore::new()).before(turns.hook());
        let (sweep, a, b) = (store.clone(), store.clone(), store);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(3)).await;
            loads(sweep, 1).await;
        });
        let slow = async move {
            loads(b, calls_of_b).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        turns.race(loads(a, 1), slow).await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "by neither request")]
async fn a_call_of_a_task_from_before_the_race_is_refused() {
    race_beside_a_sweep(1).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "by neither request")]
async fn a_task_from_before_the_race_does_not_stand_in_for_a_request() {
    race_beside_a_sweep(0).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "while the other moved")]
async fn a_call_made_again_after_one_was_given_up_is_refused() {
    let again = |store: Store| async move {
        let _ = tokio::time::timeout(Duration::from_millis(1), loads(store.clone(), 1)).await;
        loads(store, 1).await;
    };
    let slow = |store: Store| async move {
        loads(store.clone(), 1).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    race(again, slow).await;
}

/// The second request makes no call, so a call of the first that is taken
/// for its own would pass for a race.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "another of its own was stopped")]
async fn a_call_that_comes_a_little_after_the_stop_is_still_the_requests_own() {
    let both = |store: Store| async move {
        let late = async {
            tokio::task::yield_now().await;
            tokio::spawn(loads(store.clone(), 1)).await.unwrap();
        };
        tokio::join!(loads(store.clone(), 1), late);
    };
    race(both, |_| tokio::time::sleep(Duration::from_millis(1))).await;
}

/// The request has answered by the time its task makes the call.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "left one to a task")]
async fn a_task_left_to_load_a_little_later_is_refused() {
    let leaves = |store: Store| async move {
        tokio::spawn(async move {
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            loads(store, 1).await;
        });
    };
    race(leaves, |s| loads(s, 1)).await;
}
