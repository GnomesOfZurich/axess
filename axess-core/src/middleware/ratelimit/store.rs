//! The bucket table: sliding-window counters per key, with a hard cap, a
//! per-address-group budget and expiry sweeps.
//!
//! The table is split into shards by a keyed hash of the bucket key, each
//! behind its own lock, so requests for different keys rarely wait for one
//! another and a sweep holds one shard at a time. The hard cap is counted
//! across every shard in one atomic, and the per-group counts are touched
//! only when a bucket is created or swept, never on a request whose bucket
//! exists.

use super::keys::{AddressGroup, GROUP_BUCKET_CAP, Target};
use crate::locked::lock;
use axess_clock::Clock;
use axess_clock::Timestamp;
use std::{
    collections::{HashMap, hash_map::Entry, hash_map::RandomState},
    hash::BuildHasher,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Number of buckets at which a request for a key with no bucket is refused.
/// Live buckets are never evicted to make room: a flood of distinct keys
/// cannot push a real client's bucket out and reset its count, so the
/// limiter answers the flood with 429 until the next expiry sweep frees room.
pub(super) const HARD_BUCKET_CAP: usize = 256 * 1024;

/// Smallest gap between two expiry sweeps.
const MIN_SWEEP_INTERVAL_MS: u64 = 1_000;

/// The fewest shards a table is split into.
const MIN_SHARDS: usize = 16;

/// The most shards a table is split into.
const MAX_SHARDS: usize = 64;

/// One shard of the table: the buckets whose keys hash to it.
type Shard = Mutex<HashMap<Box<str>, TokenBucket>>;

/// The number of shards: four per core the process may use, from
/// [`MIN_SHARDS`] to [`MAX_SHARDS`], a power of two.
fn shard_count() -> usize {
    std::thread::available_parallelism()
        .map_or(MIN_SHARDS, |cores| cores.get().saturating_mul(4))
        .clamp(MIN_SHARDS, MAX_SHARDS)
        .next_power_of_two()
}

/// Milliseconds since the Unix epoch, floored at zero.
fn epoch_millis(now: Timestamp) -> u64 {
    u64::try_from(now.unix_millis()).unwrap_or(0)
}

/// One key's sliding-window counter: the requests admitted in the current
/// fixed window and in the one before it.
///
/// The estimate of requests in the trailing window is the previous window's
/// count weighted by how much of it still overlaps, plus the current count,
/// all in integer arithmetic. The weight takes the previous requests as spread
/// evenly over their window. Of requests that all came at its end it counts
/// too few later in the next one, so up to twice `max_requests` can pass in a
/// trailing window, and never more: no fixed window admits more than
/// `max_requests`, and a trailing one lies in two of them.
#[derive(Debug)]
pub(super) struct TokenBucket {
    /// Requests admitted in the window that began at `window_start_ms`.
    curr: u32,
    /// Requests admitted in the window before it.
    prev: u32,
    /// When the current window started, in epoch milliseconds from the
    /// injected clock.
    window_start_ms: u64,
    /// The address group this bucket is counted against, if any.
    group: Option<AddressGroup>,
}

impl TokenBucket {
    fn new(now_ms: u64, group: Option<AddressGroup>) -> Self {
        Self {
            curr: 0,
            prev: 0,
            window_start_ms: now_ms,
            group,
        }
    }
}

/// Shared bucket store: the bucket table, split into shards.
#[derive(Clone)]
pub(super) struct BucketStore {
    /// The table's shards; a key's shard is picked by `shard_hasher`.
    shards: Arc<[Shard]>,
    /// The keyed hash a key's shard is picked by, drawn per store so a
    /// caller cannot choose keys that all land in one shard of every
    /// deployment.
    shard_hasher: RandomState,
    max_requests: u32,
    window_ms: u64,
    clock: Arc<dyn Clock>,
    /// Live buckets per address group (see [`GROUP_BUCKET_CAP`]), touched
    /// when a bucket is created or swept, never when one is found.
    group_counts: Arc<Mutex<HashMap<AddressGroup, usize>>>,
    /// Table size at which a request for a key with no bucket is refused.
    hard_cap: usize,
    /// Per-group bucket budget.
    group_cap: usize,
    /// Number of buckets in every shard together, kept beside them so the
    /// per-request cap check takes no lock.
    pub(super) bucket_count: Arc<AtomicUsize>,
    /// Clock time (epoch milliseconds) of the last expiry sweep. The caller
    /// that wins the compare-exchange on it runs the sweep; the rest carry on.
    last_sweep_ms: Arc<AtomicU64>,
}

/// A shard named by its place in a sweep, for a test that picks keys by it.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(super) enum ShardPosition {
    /// The shard a sweep takes first.
    First,
    /// The shard a sweep takes last.
    Last,
}

/// Whether an acquire created the bucket it drew from.
enum Created {
    Yes,
    No,
}

/// Result of trying to acquire a token.
pub(super) enum Acquire {
    /// Token granted; remaining count returned for `X-RateLimit-Remaining` header.
    Allowed {
        remaining: u32,
        /// The token came from a bucket other callers draw on too (the
        /// group's overflow bucket), so `remaining` says something about
        /// them and is not sent back.
        shared: bool,
    },
    /// Rate limited; seconds until the bucket resets.
    Limited { retry_after_secs: u64 },
    /// The bucket table is at its hard cap and this key has no bucket yet;
    /// refused until a sweep frees room.
    Saturated { retry_after_secs: u64 },
}

impl BucketStore {
    pub(super) fn new(max_requests: u32, window: Duration, clock: Arc<dyn Clock>) -> Self {
        let now_ms = epoch_millis(clock.now());
        Self {
            shards: (0..shard_count()).map(|_| Shard::default()).collect(),
            shard_hasher: RandomState::new(),
            max_requests,
            // A window under a millisecond is a millisecond: the counter works in
            // whole milliseconds and divides by the window.
            window_ms: u64::try_from(window.as_millis()).unwrap_or(u64::MAX).max(1),
            clock,
            group_counts: Arc::default(),
            hard_cap: HARD_BUCKET_CAP,
            group_cap: GROUP_BUCKET_CAP,
            bucket_count: Arc::new(AtomicUsize::new(0)),
            last_sweep_ms: Arc::new(AtomicU64::new(now_ms)),
        }
    }

    /// Gap between sweeps: an eighth of the window, never under a second.
    pub(super) fn sweep_interval_ms(&self) -> u64 {
        (self.window_ms / 8).max(MIN_SWEEP_INTERVAL_MS)
    }

    /// A store with its own caps, so a test fills the table with a few keys
    /// instead of a quarter of a million.
    #[cfg(test)]
    pub(super) fn with_caps(mut self, hard_cap: usize, group_cap: usize) -> Self {
        self.hard_cap = hard_cap;
        self.group_cap = group_cap;
        self
    }

    /// Buckets in the table.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.bucket_count.load(Ordering::Acquire)
    }

    /// The position of `key`'s shard, which is also its place in a sweep.
    fn shard_index(&self, key: &str) -> usize {
        let hash = self.shard_hasher.hash_one(key);
        // The count is a power of two at most 64, so the low bits pick one.
        usize::try_from(hash % self.shards.len() as u64).unwrap_or(0)
    }

    /// The shard `key`'s bucket is in.
    fn shard(&self, key: &str) -> &Shard {
        &self.shards[self.shard_index(key)]
    }

    /// The first of `candidates` whose bucket would be in the shard at
    /// `position` in a sweep.
    #[cfg(test)]
    pub(super) fn key_in_shard(
        &self,
        candidates: impl IntoIterator<Item = String>,
        position: ShardPosition,
    ) -> Option<String> {
        let index = match position {
            ShardPosition::First => 0,
            ShardPosition::Last => self.shards.len().saturating_sub(1),
        };
        candidates
            .into_iter()
            .find(|candidate| self.shard_index(candidate) == index)
    }

    /// The lock that guards `key`'s bucket, held.
    #[cfg(test)]
    pub(super) fn lock_of(
        &self,
        key: &str,
    ) -> std::sync::MutexGuard<'_, HashMap<Box<str>, TokenBucket>> {
        lock(self.shard(key))
    }

    /// Whether one lock guards the buckets of `a` and `b`.
    #[cfg(test)]
    pub(super) fn shares_lock(&self, a: &str, b: &str) -> bool {
        std::ptr::eq(self.shard(a), self.shard(b))
    }

    /// Whether `key` has a bucket.
    #[cfg(test)]
    pub(super) fn contains(&self, key: &str) -> bool {
        lock(self.shard(key)).contains_key(key)
    }

    /// The buckets in every shard, counted one by one rather than read from
    /// the count kept beside them.
    #[cfg(test)]
    pub(super) fn entries(&self) -> usize {
        self.shards.iter().map(|shard| lock(shard).len()).sum()
    }

    /// The keys of every bucket.
    #[cfg(test)]
    pub(super) fn keys(&self) -> Vec<String> {
        self.shards
            .iter()
            .flat_map(|shard| {
                lock(shard)
                    .keys()
                    .map(|key| key.to_string())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The injected clock's current time.
    pub(super) fn now(&self) -> Timestamp {
        self.clock.now()
    }

    #[cfg(test)]
    pub(super) fn try_acquire(&self, key: &str) -> Acquire {
        self.try_acquire_at(key, self.clock.now())
    }

    /// Take a token for the plain key `key` at an explicit `now`.
    #[cfg(test)]
    pub(super) fn try_acquire_at(&self, key: &str, now: Timestamp) -> Acquire {
        let key = super::bucket_key::BucketKey::of(format_args!("{key}"));
        self.try_acquire_target(&Target::plain(key), now)
    }

    /// Take a token for `target` at `now`.
    ///
    /// A key that already has a bucket uses it, under its shard's lock alone
    /// and with nothing allocated. A new key gets a bucket of its own unless
    /// its address group already holds its budget, or (for a key that asks
    /// for it) the table is three quarters full; it then folds into the
    /// target's shared overflow bucket, which limits the whole overflow
    /// together instead of letting it grow the table.
    pub(super) fn try_acquire_target(&self, target: &Target, now: Timestamp) -> Acquire {
        let now_ms = epoch_millis(now);
        self.sweep_if_due(now_ms);

        // A key that already has a bucket is never refused for capacity.
        if let Some(bucket) = lock(self.shard(&target.key)).get_mut(target.key.as_str()) {
            return self.take(bucket, now_ms);
        }

        let near_cap = target.fold_near_cap
            && self.bucket_count.load(Ordering::Acquire) >= self.hard_cap / 4 * 3;
        let reserved_group = match target.group {
            Some(group) if !near_cap => self.reserve_group(group).then_some(group),
            _ => None,
        };
        let own_bucket = !near_cap && (target.group.is_none() || reserved_group.is_some());
        if !own_bucket && let Some(overflow) = target.fold_into {
            return match self
                .acquire_new_or_existing(&overflow.key(), None, now_ms)
                .0
            {
                Acquire::Allowed { remaining, .. } => Acquire::Allowed {
                    remaining,
                    shared: true,
                },
                refused => refused,
            };
        }
        let outcome = self.acquire_new_or_existing(&target.key, reserved_group, now_ms);
        if let Some(group) = reserved_group
            && !matches!(outcome.1, Created::Yes)
        {
            self.release_group(group);
        }
        outcome.0
    }

    /// Take a token from `key`, creating its bucket (counted against `group`)
    /// when none exists and the table has room.
    fn acquire_new_or_existing(
        &self,
        key: &str,
        group: Option<AddressGroup>,
        now_ms: u64,
    ) -> (Acquire, Created) {
        let mut buckets = lock(self.shard(key));
        if let Some(bucket) = buckets.get_mut(key) {
            return (self.take(bucket, now_ms), Created::No);
        }
        // Reserve a slot before inserting so concurrent first requests for
        // distinct keys cannot overshoot the cap.
        if self.bucket_count.fetch_add(1, Ordering::AcqRel) >= self.hard_cap {
            self.bucket_count.fetch_sub(1, Ordering::AcqRel);
            return (
                Acquire::Saturated {
                    retry_after_secs: (self.sweep_interval_ms() / 1_000).max(1),
                },
                Created::No,
            );
        }
        match buckets.entry(Box::from(key)) {
            Entry::Occupied(mut occupied) => {
                self.bucket_count.fetch_sub(1, Ordering::AcqRel);
                (self.take(occupied.get_mut(), now_ms), Created::No)
            }
            Entry::Vacant(vacant) => {
                let bucket = vacant.insert(TokenBucket::new(now_ms, group));
                (self.take(bucket, now_ms), Created::Yes)
            }
        }
    }

    /// Count one more bucket against `group`; false when it is at its budget.
    pub(super) fn reserve_group(&self, group: AddressGroup) -> bool {
        let mut counts = lock(&self.group_counts);
        let count = counts.entry(group).or_insert(0);
        if *count >= self.group_cap {
            return false;
        }
        *count += 1;
        true
    }

    pub(super) fn release_group(&self, group: AddressGroup) {
        if let Some(count) = lock(&self.group_counts).get_mut(&group) {
            *count = count.saturating_sub(1);
        }
    }

    pub(super) fn take(&self, bucket: &mut TokenBucket, now_ms: u64) -> Acquire {
        self.roll(bucket, now_ms);
        let estimate = self.estimate(bucket, now_ms);
        if estimate < u128::from(self.max_requests) {
            bucket.curr += 1;
            let remaining = u128::from(self.max_requests) - estimate - 1;
            Acquire::Allowed {
                remaining: u32::try_from(remaining).unwrap_or(u32::MAX),
                shared: false,
            }
        } else {
            Acquire::Limited {
                retry_after_secs: self.wait_ms(bucket, now_ms).div_ceil(1_000).max(1),
            }
        }
    }

    /// Advance `bucket` to the window containing `now_ms`.
    ///
    /// One window on, the current count becomes the previous one; two or
    /// more on, both are zero. A clock that steps backwards re-anchors the
    /// window at the earlier time and keeps the counts, so the bucket does
    /// not stay limited until the clock catches up with a future start.
    pub(super) fn roll(&self, bucket: &mut TokenBucket, now_ms: u64) {
        if now_ms < bucket.window_start_ms {
            bucket.window_start_ms = now_ms;
            return;
        }
        let windows = (now_ms - bucket.window_start_ms) / self.window_ms;
        match windows {
            0 => {}
            1 => {
                bucket.prev = bucket.curr;
                bucket.curr = 0;
                bucket.window_start_ms += self.window_ms;
            }
            _ => {
                bucket.prev = 0;
                bucket.curr = 0;
                bucket.window_start_ms =
                    now_ms - (now_ms - bucket.window_start_ms) % self.window_ms;
            }
        }
    }

    /// Requests counted in the trailing window ending at `now_ms`.
    pub(super) fn estimate(&self, bucket: &TokenBucket, now_ms: u64) -> u128 {
        let into = u128::from(now_ms.saturating_sub(bucket.window_start_ms));
        let window = u128::from(self.window_ms);
        let overlap = window.saturating_sub(into);
        u128::from(bucket.prev) * overlap / window + u128::from(bucket.curr)
    }

    /// Milliseconds until a request would be admitted, for a bucket that has
    /// just refused one.
    pub(super) fn wait_ms(&self, bucket: &TokenBucket, now_ms: u64) -> u64 {
        let window = u128::from(self.window_ms);
        let max = u128::from(self.max_requests);
        let into = u128::from(now_ms.saturating_sub(bucket.window_start_ms));
        // Room left in the current window once the next request is counted.
        let (prev, headroom, wait_to_window_end) =
            match max.checked_sub(u128::from(bucket.curr) + 1) {
                Some(headroom) => (u128::from(bucket.prev), headroom, 0),
                // The current window is full: wait for it to end, after which its
                // count is the previous window's.
                None => (
                    u128::from(bucket.curr),
                    max - 1,
                    window.saturating_sub(into),
                ),
            };
        // The estimate is admitting once `prev * overlap / window <= headroom`
        // in integer division, that is `overlap <= ((headroom + 1) * window - 1) / prev`.
        let needed_into = ((headroom + 1) * window - 1)
            .checked_div(prev)
            .map_or(0, |largest_overlap| window - largest_overlap.min(window));
        let wait = if wait_to_window_end > 0 {
            wait_to_window_end + needed_into
        } else {
            needed_into.saturating_sub(into)
        };
        u64::try_from(wait).unwrap_or(u64::MAX)
    }

    /// Run an expiry sweep when one is due, on at most one caller.
    ///
    /// Due means a sweep interval has passed on the injected clock since the
    /// last one. The compare-exchange on the stamp picks the caller that
    /// sweeps; every other request in the same interval skips straight on,
    /// so the full-table scan runs once per interval instead of once per
    /// request.
    pub(super) fn sweep_if_due(&self, now_ms: u64) {
        let last = self.last_sweep_ms.load(Ordering::Acquire);
        // A clock that stepped back leaves the stamp in the future; that
        // counts as due, so the stamp re-anchors instead of the sweep
        // waiting for the clock to catch up while the table fills.
        if now_ms >= last && now_ms - last < self.sweep_interval_ms() {
            return;
        }
        if self
            .last_sweep_ms
            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.evict_expired_ms(now_ms);
        }
    }

    /// Remove buckets that no longer weigh on the estimate at the injected clock's time.
    #[cfg(test)]
    pub(super) fn evict_expired(&self) {
        self.evict_expired_at(self.clock.now());
    }

    /// Remove buckets that no longer weigh on the estimate at `now`.
    #[cfg(test)]
    pub(super) fn evict_expired_at(&self, now: Timestamp) {
        self.evict_expired_ms(epoch_millis(now));
    }

    /// Remove buckets that no longer weigh on the estimate at `now_ms`, one
    /// shard at a time: a shard's lock is held only while that shard is
    /// swept, so a request for a key of any other shard goes on meanwhile.
    pub(super) fn evict_expired_ms(&self, now_ms: u64) {
        let mut freed_groups: Vec<AddressGroup> = Vec::new();
        for shard in self.shards.iter() {
            let mut removed = 0usize;
            lock(shard).retain(|_, bucket| {
                // A bucket dated in the future (the clock stepped back after
                // it was written) would otherwise outlive every sweep until
                // the clock caught up, holding table slots. Re-anchor it at
                // `now`: its counts stay, and it ages out two windows from
                // here.
                if bucket.window_start_ms > now_ms {
                    bucket.window_start_ms = now_ms;
                }
                // A bucket still weighs on the estimate for one window past
                // the one it was last rolled into, so it lives for two.
                let live = now_ms - bucket.window_start_ms < self.window_ms.saturating_mul(2);
                if !live {
                    removed += 1;
                    if let Some(group) = bucket.group.take() {
                        freed_groups.push(group);
                    }
                }
                live
            });
            self.bucket_count.fetch_sub(removed, Ordering::AcqRel);
        }
        for group in freed_groups.iter().copied() {
            self.release_group(group);
        }
        if !freed_groups.is_empty() {
            lock(&self.group_counts).retain(|_, count| *count > 0);
        }
    }
}

#[cfg(test)]
mod group_count_tests;
