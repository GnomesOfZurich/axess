//! The bucket table is split into shards, each behind its own lock: a sweep
//! takes them one at a time, so a request for a key of another shard never
//! waits for the sweep, nor for a request holding a different shard.

use super::*;
use crate::middleware::ratelimit::store::ShardPosition;
use std::sync::mpsc;

/// While a sweep waits on the lock of the last shard, a request for a key
/// of the first shard, which the sweep has already swept, is answered: the
/// sweep let go of the first shard before it went on, and does not hold the
/// shards it has passed while it waits for the next one.
#[test]
fn a_sweep_holds_one_shard_at_a_time() {
    let store = test_store(100, Duration::from_secs(10));
    let candidates = || (0..100_000).map(|i| format!("ip:key-{i}"));
    let held = store
        .key_in_shard(candidates(), ShardPosition::Last)
        .unwrap_or_default();
    let other = store
        .key_in_shard(candidates(), ShardPosition::First)
        .unwrap_or_default();
    assert!(
        !held.is_empty() && !other.is_empty(),
        "no candidate key falls in the first or the last shard"
    );
    assert!(
        !store.shares_lock(&held, &other),
        "one lock guards every bucket"
    );
    // Both buckets date from the start, so the sweep below finds both
    // expired.
    store.try_acquire(&held);
    store.try_acquire(&other);

    let guard = store.lock_of(&held);
    let answered = std::thread::scope(|scope| {
        scope.spawn(|| store.evict_expired_at(secs(t_zero(), 60)));
        let (tx, rx) = mpsc::channel();
        let (store, other) = (&store, other.as_str());
        scope.spawn(move || {
            // The sweep has swept the first shard once `other`'s expired
            // bucket is gone from it, and is then on its way to the last
            // shard's lock, which this test holds. A sweep that kept each
            // shard it took until it had taken them all never lets this
            // read in.
            while store.contains(other) {
                std::thread::yield_now();
            }
            let outcome = store.try_acquire(other);
            // The test stops waiting after its timeout; an answer sent later
            // has no one to read it.
            let _ = tx.send(matches!(outcome, Acquire::Allowed { .. }));
        });
        let answered = rx.recv_timeout(Duration::from_secs(10));
        drop(guard);
        answered
    });
    assert_eq!(
        answered,
        Ok(true),
        "a request for a shard the sweep had passed waited for the sweep"
    );
}
