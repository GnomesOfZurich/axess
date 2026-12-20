//! [`ClockTtlCache`] and its single-flight in-flight machinery.
//!
//! The cache implementation itself lives here; the public counters
//! snapshot is in [`crate::stats`].

use crate::lru::LruMap;
use crate::stats::{CacheCounters, CacheStats};
use axess_clock::{Clock, Until};
use std::collections::HashMap;
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::OnceCell;

/// `Mutex::lock` that takes the guard back from a poisoned lock.
trait LockUnpoisoned<T> {
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T>;
}

impl<T> LockUnpoisoned<T> for Mutex<T> {
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Cached value plus the end of its life.
///
/// `expires_at` is computed at insert time as the end of a life of `ttl`
/// that starts at `clock.now()`, then compared against `clock.now()` at
/// every read. A TTL that runs past the range of the clock's readings never
/// ends ([`Until::Forever`]). Storing the absolute expiry rather than the
/// insert-time + a static TTL means changing the cache's TTL doesn't
/// retroactively re-validate stale entries.
struct Entry<V> {
    value: V,
    expires_at: Until,
}

/// TTL and LRU cache that reads time only through an injected [`Clock`].
///
/// An entry expires `ttl` after its insert, checked on read; an expired
/// entry is removed when read, or by
/// [`cleanup_expired`](Self::cleanup_expired). Inserting into a full cache
/// evicts the least recently used entry. No background task runs, so a
/// test that advances a `MockClock` sees eviction at the time it sets.
///
/// State sits behind one [`std::sync::Mutex`], which every read takes to
/// update recency. A poisoned lock is recovered. The cache is not
/// sharded; `benches/cache_bench.rs` measures contention on one key.
pub struct ClockTtlCache<K, V>
where
    K: Hash + Eq + Send + Sync,
    V: Clone + Send + Sync,
{
    inner: Mutex<LruMap<K, Entry<V>>>,
    /// In-flight loads for [`Self::get_or_try_insert_with`]. Held under a
    /// dedicated mutex so cache reads aren't blocked by single-flight
    /// bookkeeping. The TOCTOU between this map and `inner` is benign:
    /// the worst case is one extra fetch (which is the work we'd be
    /// doing anyway), and `OnceCell` semantics still guarantee a single
    /// fetcher per cell across concurrent waiters.
    inflight: Mutex<HashMap<K, Arc<OnceCell<V>>>>,
    clock: Arc<dyn Clock>,
    ttl: Duration,
    pub(crate) stats: CacheCounters,
}

impl<K, V> ClockTtlCache<K, V>
where
    K: Hash + Eq + Clone + Send + Sync,
    V: Clone + Send + Sync,
{
    /// Construct a cache with the given capacity, TTL, and Clock.
    pub fn new(capacity: NonZeroUsize, ttl: Duration, clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Mutex::new(LruMap::new(capacity)),
            inflight: Mutex::new(HashMap::new()),
            clock,
            ttl,
            stats: CacheCounters::default(),
        }
    }

    /// Snapshot of the counters (hits, misses, evictions, joins), read with
    /// atomic loads only. See [`CacheStats`].
    pub fn stats(&self) -> CacheStats {
        self.stats.snapshot()
    }

    /// Reset every counter to zero.
    pub fn reset_stats(&self) {
        self.stats.reset();
    }

    /// Look up a key. Returns `None` if absent or expired (and removes
    /// the expired entry as a side effect; lazy TTL sweep). An entry is
    /// expired from exactly `insert + ttl` onward: the expiry instant is
    /// exclusive.
    pub fn get(&self, key: &K) -> Option<V> {
        let now = Until::At(self.clock.now());
        let mut guard = self.inner.lock_unpoisoned();
        // LruMap::get updates recency, which is what we want on a hit;
        // on an expired-hit we then `pop` to evict.
        if let Some(entry) = guard.get(key)
            && entry.expires_at > now
        {
            let v = entry.value.clone();
            drop(guard);
            self.stats.hits.fetch_add(1, Ordering::Relaxed);
            return Some(v);
        }
        // Either absent or stale. `pop` is a no-op for the absent case;
        // we count both as a miss (TTL-expired hits are semantically
        // misses to the caller; they get None).
        guard.pop(key);
        drop(guard);
        self.stats.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Insert or replace a value with the configured TTL.
    pub fn insert(&self, key: K, value: V) {
        // A TTL that runs past the range of the clock's readings never
        // ends, instead of wrapping into the past (which would make every
        // entry born expired).
        let expires_at = Until::after(self.clock.now(), self.ttl);
        let mut guard = self.inner.lock_unpoisoned();
        let len_before = guard.len();
        let cap = guard.cap().get();
        guard.put(key, Entry { value, expires_at });
        // LruMap::put on a full cache evicts the LRU entry to make room.
        // Detect the eviction by checking that we hit (or were already at)
        // capacity and the cache size didn't grow. Counts both
        // "displaced existing key" and "popped LRU" paths; the former
        // is also useful telemetry (tells you about overwrites under
        // capacity pressure).
        let inserted_displaced = len_before >= cap;
        drop(guard);
        self.stats.inserts.fetch_add(1, Ordering::Relaxed);
        if inserted_displaced {
            self.stats
                .capacity_evictions
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Remove one entry, and any in-flight load for the same key.
    ///
    /// A concurrent
    /// [`get_or_try_insert_with`](Self::get_or_try_insert_with) load for
    /// the key does not store its value after this call; the key is not
    /// cached afterward. Returns `true` if a cached entry, an in-flight
    /// load or both were removed.
    pub fn invalidate(&self, key: &K) -> bool {
        let inflight_removed = self.inflight.lock_unpoisoned().remove(key).is_some();
        let lru_removed = self.inner.lock_unpoisoned().pop(key).is_some();
        let removed = inflight_removed || lru_removed;
        if removed {
            self.stats.invalidations.fetch_add(1, Ordering::Relaxed);
        }
        removed
    }

    /// Remove every entry whose key matches `predicate`, and the matching
    /// in-flight loads, which then do not store their values. Returns the
    /// number of cached entries removed.
    ///
    /// O(n) over the cache plus O(m) over the in-flight loads.
    #[tracing::instrument(
        name = "axess_cache.invalidate_by",
        skip(self, predicate),
        fields(removed = tracing::field::Empty),
    )]
    pub fn invalidate_by(&self, predicate: impl Fn(&K) -> bool) -> usize {
        // Inflight first, then LRU; lock-ordering rule.
        {
            let mut inflight = self.inflight.lock_unpoisoned();
            let to_remove: Vec<K> = inflight.keys().filter(|k| predicate(k)).cloned().collect();
            for k in &to_remove {
                inflight.remove(k);
            }
        }

        let mut guard = self.inner.lock_unpoisoned();
        let to_remove: Vec<K> = guard
            .iter()
            .filter_map(|(k, _)| if predicate(k) { Some(k.clone()) } else { None })
            .collect();
        let count = to_remove.len();
        for k in &to_remove {
            guard.pop(k);
        }
        drop(guard);
        self.stats
            .invalidations
            .fetch_add(count as u64, Ordering::Relaxed);
        tracing::Span::current().record("removed", count);
        count
    }

    /// Remove every cache entry whose key and value match `predicate`.
    /// Returns the number removed.
    ///
    /// For entries that must go when something their *value* refers to
    /// changes (a parent held inside a cached entity set), which a
    /// key-only predicate cannot see. In-flight loads are not touched: a
    /// load's value is not known until it resolves, so one that started
    /// before this call may still be stored.
    ///
    /// O(n) over the cache.
    pub fn invalidate_entries_by(&self, predicate: impl Fn(&K, &V) -> bool) -> usize {
        let mut guard = self.inner.lock_unpoisoned();
        let to_remove: Vec<K> = guard
            .iter()
            .filter(|(k, entry)| predicate(k, &entry.value))
            .map(|(k, _)| k.clone())
            .collect();
        let count = to_remove.len();
        for k in &to_remove {
            guard.pop(k);
        }
        drop(guard);
        self.stats
            .invalidations
            .fetch_add(count as u64, Ordering::Relaxed);
        count
    }

    /// Remove every entry and every in-flight load; a load that resolves
    /// after this call does not store its value.
    #[tracing::instrument(
        name = "axess_cache.invalidate_all",
        skip(self),
        fields(removed = tracing::field::Empty),
    )]
    pub fn invalidate_all(&self) {
        // Inflight first, then LRU; lock-ordering rule.
        self.inflight.lock_unpoisoned().clear();

        let mut guard = self.inner.lock_unpoisoned();
        let count = guard.len();
        guard.clear();
        drop(guard);
        self.stats
            .invalidations
            .fetch_add(count as u64, Ordering::Relaxed);
        tracing::Span::current().record("removed", count);
    }

    /// Remove every expired entry and return how many were removed.
    ///
    /// Optional: [`get`](Self::get) removes an expired entry when it reads
    /// it. Call this to free memory before then.
    #[tracing::instrument(
        name = "axess_cache.cleanup_expired",
        skip(self),
        fields(removed = tracing::field::Empty),
    )]
    pub fn cleanup_expired(&self) -> usize {
        let now = Until::At(self.clock.now());
        let mut guard = self.inner.lock_unpoisoned();
        let to_remove: Vec<K> = guard
            .iter()
            .filter_map(|(k, e)| {
                if e.expires_at <= now {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();
        let count = to_remove.len();
        for k in &to_remove {
            guard.pop(k);
        }
        drop(guard);
        self.stats
            .invalidations
            .fetch_add(count as u64, Ordering::Relaxed);
        tracing::Span::current().record("removed", count);
        count
    }

    /// Load `key` from the cache, or run `fetcher` to populate it.
    /// Single-flight: concurrent calls for the same key share one fetcher
    /// invocation, and the rest await the in-flight cell.
    ///
    /// # Errors
    ///
    /// Returns the error `fetcher` returned; only the caller whose fetcher
    /// failed receives it. A caller that joined the failing load runs its
    /// own fetcher; a caller arriving while that fetch runs joins it, and
    /// one arriving after it starts a new load.
    ///
    /// # Panics
    ///
    /// A panic in `fetcher` propagates to the caller. The in-flight load is
    /// removed while unwinding, so the next caller starts a new one.
    ///
    /// # Invalidation and fetchers
    ///
    /// An `invalidate`, `invalidate_by` or `invalidate_all` that runs
    /// while a load for `key` is in flight wins: the caller and its
    /// joiners still receive the loaded value, but it is not cached.
    ///
    /// Of concurrent callers, only the first one's `fetcher` runs; the
    /// others are dropped. Pass a fetcher that depends only on the key.
    #[tracing::instrument(
        name = "axess_cache.get_or_try_insert_with",
        skip(self, key, fetcher),
        fields(joined = tracing::field::Empty, error = tracing::field::Empty),
    )]
    pub async fn get_or_try_insert_with<F, Fut, E>(&self, key: K, fetcher: F) -> Result<V, E>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<V, E>>,
    {
        // Fast path: cache hit.
        if let Some(v) = self.get(&key) {
            return Ok(v);
        }

        // Slow path: claim or join an in-flight cell.
        let (cell, joined) = {
            let mut inflight = self.inflight.lock_unpoisoned();
            match inflight.get(&key) {
                Some(existing) => (existing.clone(), true),
                None => {
                    let cell = Arc::new(OnceCell::<V>::new());
                    inflight.insert(key.clone(), cell.clone());
                    (cell, false)
                }
            }
        };
        tracing::Span::current().record("joined", joined);
        if joined {
            self.stats
                .single_flight_joins
                .fetch_add(1, Ordering::Relaxed);
        }

        // RAII cleanup of the in-flight slot. Drops on Ok / Err / panic-
        // unwind, ensuring the slot doesn't leak even if `fetcher` panics
        // mid-await. Same `Arc::ptr_eq`-gated removal as before.
        let inflight_guard = InflightGuard {
            cache: self,
            key: key.clone(),
            cell: cell.clone(),
        };

        // Race-resolve: `OnceCell::get_or_try_init` ensures exactly one
        // closure runs across all concurrent callers for this cell.
        // Subsequent callers `.await` the same future internally.
        let result: Result<&V, E> = cell.get_or_try_init(fetcher).await;

        let outcome = match result {
            Ok(v_ref) => {
                let v = v_ref.clone();
                // Atomic publication against `invalidate*`: hold the
                // inflight lock while we (a) check that our cell is still
                // the active one and (b) promote to LRU. Since invalidate
                // *must* take inflight first (lock-ordering rule), it
                // cannot interleave between our check and our LRU insert.
                {
                    let mut inflight = self.inflight.lock_unpoisoned();
                    if let Some(existing) = inflight.get(&key)
                        && Arc::ptr_eq(existing, &cell)
                    {
                        // Still our cell. Insert into LRU under inflight
                        // hold so a racing invalidate is forced to wait;
                        // when it does run, it'll then remove the just-
                        // inserted LRU entry, converging on "invalidated."
                        // Critically: when invalidate runs *during* our
                        // load (before this point), the cell is removed
                        // from inflight, so this `if let Some(...)` won't
                        // match and we skip the promotion entirely.
                        self.insert(key.clone(), v.clone());
                        inflight.remove(&key);
                    }
                    // else: either invalidate ran during our load, or
                    // another caller's cleanup ran first. Either way,
                    // refuse to promote.
                };
                // Guard's Drop is now a no-op for the active path (we
                // removed our own slot); for the !active path it's also
                // a no-op (slot was already gone).
                Ok(v)
            }
            Err(e) => {
                self.stats
                    .single_flight_errors
                    .fetch_add(1, Ordering::Relaxed);
                tracing::Span::current().record("error", true);
                // Guard's Drop removes the slot so retries get a fresh
                // fetcher rather than re-awaiting the failed future.
                Err(e)
            }
        };
        drop(inflight_guard);
        outcome
    }

    /// Current number of entries (including any that are expired but not
    /// yet evicted by a read or [`cleanup_expired`](Self::cleanup_expired)).
    pub fn len(&self) -> usize {
        self.inner.lock_unpoisoned().len()
    }

    /// `true` if the cache holds zero entries.
    pub fn is_empty(&self) -> bool {
        self.inner.lock_unpoisoned().len() == 0
    }

    /// Configured capacity (LRU bound).
    pub fn capacity(&self) -> NonZeroUsize {
        self.inner.lock_unpoisoned().cap()
    }

    /// Number of in-flight loads not yet resolved.
    pub fn pending_loads_count(&self) -> usize {
        self.inflight.lock_unpoisoned().len()
    }
}

/// References to an in-flight cell held when no joiner is waiting: the map
/// entry, the load's local handle and its [`InflightGuard`].
const IDLE_CELL_REFS: usize = 3;

/// RAII guard that removes an in-flight cell from the cache's
/// pending-loads map on drop (including panic-unwind), gated on
/// `Arc::ptr_eq` so a slot replaced mid-resolve is left intact.
struct InflightGuard<'a, K, V>
where
    K: Hash + Eq + Clone + Send + Sync,
    V: Clone + Send + Sync,
{
    cache: &'a ClockTtlCache<K, V>,
    key: K,
    cell: Arc<OnceCell<V>>,
}

impl<K, V> Drop for InflightGuard<'_, K, V>
where
    K: Hash + Eq + Clone + Send + Sync,
    V: Clone + Send + Sync,
{
    fn drop(&mut self) {
        let mut inflight = self.cache.inflight.lock_unpoisoned();
        // Joiners clone the cell under this same lock, so the count is
        // exact here: the map's reference, the caller's local `cell` and
        // this guard's make three. Anything above that is a joiner still
        // waiting on the cell (the leader failed and the joiner is running
        // its own fetch). Leave the slot for it: removing it would let a
        // third caller start a duplicate fetch and would make the joiner's
        // successful result skip promotion. The last participant out removes it.
        if let Some(existing) = inflight.get(&self.key)
            && Arc::ptr_eq(existing, &self.cell)
            && Arc::strong_count(&self.cell) <= IDLE_CELL_REFS
        {
            inflight.remove(&self.key);
        }
    }
}
