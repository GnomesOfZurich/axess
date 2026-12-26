//! What the entity index holds beside the entries, against a running Valkey
//! (`VALKEY_URL`): ignored by default, run by `scripts/check-live-stores.sh`.
//! Each test removes what it wrote, also when it fails. No test waits for a
//! TTL to end: `lapse` leaves an entry as Valkey does once it has.

use super::index_ops::{IndexOps, lapse_key, store_indexed};
use super::live_tests::live_client;
use super::*;
use crate::authz::cache::test_support::{CountingProvider, uid};
use crate::testing::valkey_sweep::{KeySweep, Swept};
use std::sync::atomic::AtomicUsize;

/// The time an entry of these tests lives, in milliseconds.
const MINUTE: i64 = 60_000;

/// An index of a cache over a fresh prefix: that of a folder many entries
/// hold.
struct FolderIndex {
    cache: Swept<ValkeyEntityCache<CountingProvider>>,
    folder: EntityUid,
    index: String,
}

impl FolderIndex {
    async fn fresh() -> Self {
        let sweep = crate::testing::valkey_sweep::on_node("index");
        Self::over(sweep, live_client().await)
    }

    fn over(sweep: KeySweep, client: Client) -> Self {
        let provider = CountingProvider {
            calls: Arc::new(AtomicUsize::new(0)),
        };
        let cache = ValkeyEntityCache::with_options(
            provider,
            client,
            sweep.prefix(),
            Duration::from_secs(60),
        );
        let folder = uid("App::Folder::\"f\"");
        let index = cache.index_key(&folder);
        Self {
            cache: sweep.hold(cache),
            folder,
            index,
        }
    }

    fn client(&self) -> &Client {
        &self.cache.client
    }

    /// The key of the entry of document `n`.
    fn entry(&self, n: usize) -> String {
        self.cache.cache_key(
            &uid("App::User::\"alice\""),
            None,
            &uid(&format!("App::Doc::\"d{n:03}\"")),
            &uid("App::Action::\"View\""),
            None,
        )
    }

    /// Store the entry of document `n` for `ttl_ms`, as a load does.
    async fn store(&self, n: usize, ttl_ms: i64) {
        let indexes = [self.index.clone()];
        store_indexed(self.client(), &indexes, &self.entry(n), "[]", ttl_ms)
            .await
            .expect("store");
    }

    /// Leave the entry of document `n` as Valkey leaves one whose TTL has
    /// ended: the entry is gone, and the time its name lapses is past.
    async fn lapse(&self, n: usize) {
        let _: () = self.client().del(self.entry(n)).await.expect("DEL");
        let past = vec![(1.0, self.entry(n))];
        let _: () = self
            .client()
            .zadd(lapse_key(&self.index), None, None, false, false, past)
            .await
            .expect("ZADD");
    }

    /// The names the index holds, sorted.
    async fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.client().smembers(&self.index).await.expect("SMEMBERS");
        names.sort();
        names
    }

    async fn holds_entry(&self, n: usize) -> bool {
        let held: i64 = self.client().exists(self.entry(n)).await.expect("EXISTS");
        held == 1
    }
}

/// Each new entry keeps the index of an entity alive: it takes the names of
/// lapsed entries out, and leaves the names of the entries that live.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_new_entry_takes_the_names_of_lapsed_ones_out_of_the_index() {
    let f = FolderIndex::fresh().await;
    for n in 0..5 {
        f.store(n, MINUTE).await;
    }
    for n in 0..4 {
        f.lapse(n).await;
    }

    f.store(5, MINUTE).await;

    assert_eq!(f.names().await, [f.entry(4), f.entry(5)]);
}

/// An entry stored again after its name lapsed is named again, by a write
/// that takes the lapsed name out in the same step.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_an_entry_stored_again_after_it_lapsed_is_named_again() {
    let f = FolderIndex::fresh().await;
    f.store(0, MINUTE).await;
    f.lapse(0).await;

    let indexes = [f.index.clone()];
    f.client()
        .add_members(&indexes, &f.entry(0), MINUTE)
        .await
        .expect("one write of the index");
    assert_eq!(f.names().await, [f.entry(0)]);

    f.store(0, MINUTE).await;
    f.store(1, MINUTE).await;

    assert_eq!(f.names().await, [f.entry(0), f.entry(1)]);
}

/// The index lives as long as the entry it names longest, also when a cache
/// with a shorter TTL stores the next one: an invalidation after the shorter
/// TTL has to find the longer entry.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_an_entry_with_a_shorter_ttl_leaves_the_index_its_longer_life() {
    let f = FolderIndex::fresh().await;
    f.store(0, 10 * MINUTE).await;
    f.store(1, MINUTE).await;

    for key in [f.index.clone(), lapse_key(&f.index)] {
        let left: i64 = f.client().pttl(&key).await.expect("PTTL");
        assert!(left > 5 * MINUTE, "{key} lives {left} ms");
    }
}

/// One new entry takes a bounded number of lapsed names out, and the next
/// ones the rest.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_many_lapsed_names_leave_over_several_new_entries() {
    let f = FolderIndex::fresh().await;
    for n in 0..600 {
        f.store(n, MINUTE).await;
    }
    for n in 0..600 {
        f.lapse(n).await;
    }

    f.store(600, MINUTE).await;
    f.store(601, MINUTE).await;

    assert_eq!(f.names().await, [f.entry(600), f.entry(601)]);
}

/// During a rolling upgrade, an instance of 0.21.0 and one of this release
/// find each other's entries: both name an entry in the one SET, 0.21.0 with
/// `SADD` and `PEXPIRE`, and 0.21.0 invalidates with `SPOP` and `DEL`.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_an_instance_of_0_21_and_this_one_find_each_others_entries() {
    let f = FolderIndex::fresh().await;
    let client = f.client();
    let _: () = client.sadd(&f.index, f.entry(0)).await.expect("SADD");
    let _: () = client
        .pexpire(&f.index, MINUTE, None)
        .await
        .expect("PEXPIRE");
    let _: () = client
        .set(f.entry(0), "[]", Some(Expiration::PX(MINUTE)), None, false)
        .await
        .expect("SET");
    f.store(1, MINUTE).await;

    f.cache
        .invalidate_resource(&f.folder)
        .await
        .expect("the invalidation");
    assert!(!f.holds_entry(0).await, "the entry 0.21.0 stored");
    assert!(!f.holds_entry(1).await, "the entry this release stored");

    f.store(2, MINUTE).await;
    let popped: Vec<String> = client.spop(&f.index, Some(256)).await.expect("SPOP");
    assert_eq!(popped, [f.entry(2)], "what 0.21.0 deletes");
}

/// An instance of 0.21.0 that stores an entry again names it in the SET and
/// leaves the time of its earlier life in the sorted set. The entry lives, so
/// its name stays, and an invalidation finds it.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_an_entry_0_21_stored_again_keeps_its_name() {
    let f = FolderIndex::fresh().await;
    let client = f.client();
    f.store(0, MINUTE).await;
    f.lapse(0).await;
    let _: () = client.sadd(&f.index, f.entry(0)).await.expect("SADD");
    let _: () = client
        .set(f.entry(0), "[]", Some(Expiration::PX(MINUTE)), None, false)
        .await
        .expect("SET");

    f.store(1, MINUTE).await;

    assert_eq!(f.names().await, [f.entry(0), f.entry(1)]);
    f.cache
        .invalidate_resource(&f.folder)
        .await
        .expect("the invalidation");
    assert!(!f.holds_entry(0).await, "the entry 0.21.0 stored again");
}

mod valkey_cluster {
    use super::*;

    mod authz_cluster {
        use super::*;

        /// The entries a write looks up by their names are in the slot of the
        /// index, so a cluster node takes the script.
        #[tokio::test]
        #[ignore = "requires a Valkey cluster (VALKEY_CLUSTER_URL)"]
        async fn a_new_entry_takes_lapsed_names_out_of_the_index() {
            let f = FolderIndex::over(
                crate::testing::valkey_sweep::on_cluster("authz_index"),
                crate::testing::valkey_cluster::cluster_client().await,
            );
            for n in 0..3 {
                f.store(n, MINUTE).await;
            }
            f.lapse(0).await;
            f.lapse(1).await;

            f.store(3, MINUTE).await;

            assert_eq!(f.names().await, [f.entry(2), f.entry(3)]);
        }
    }
}
