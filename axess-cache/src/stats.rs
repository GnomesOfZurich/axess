//! Observability counters for [`ClockTtlCache`](crate::ClockTtlCache).
//! [`CacheStats`] is the `Copy` snapshot returned to callers;
//! `CacheCounters` is the internal atomic-backed live shape.

use std::sync::atomic::{AtomicU64, Ordering};

/// Counters reported by [`ClockTtlCache::stats`](crate::ClockTtlCache::stats),
/// counted since construction or the last `take_stats` or `reset_stats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Successful `get` hits. TTL-expired entries evicted on access count
    /// as misses, not hits.
    pub hits: u64,
    /// `get` calls that returned `None` (key absent or expired). Includes
    /// single-flight cache lookups inside `get_or_try_insert_with`.
    pub misses: u64,
    /// Successful inserts (fresh and overwriting).
    pub inserts: u64,
    /// Entries evicted by LRU capacity pressure during inserts.
    pub capacity_evictions: u64,
    /// Entries removed by `invalidate`, `invalidate_by`,
    /// `invalidate_entries_by`, `invalidate_all` and `cleanup_expired`. An
    /// `invalidate` that found only an in-flight load counts as one.
    pub invalidations: u64,
    /// `get_or_try_insert_with` calls that joined an in-flight load
    /// instead of starting their own.
    pub single_flight_joins: u64,
    /// `get_or_try_insert_with` fetchers that returned an error.
    pub single_flight_errors: u64,
}

/// Live atomic counters backing [`CacheStats`]. Internal; surfaced only
/// via the [`CacheStats`] snapshot.
#[derive(Default)]
pub(crate) struct CacheCounters {
    pub(crate) hits: AtomicU64,
    pub(crate) misses: AtomicU64,
    pub(crate) inserts: AtomicU64,
    pub(crate) capacity_evictions: AtomicU64,
    pub(crate) invalidations: AtomicU64,
    pub(crate) single_flight_joins: AtomicU64,
    pub(crate) single_flight_errors: AtomicU64,
}

impl CacheCounters {
    pub(crate) fn snapshot(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            capacity_evictions: self.capacity_evictions.load(Ordering::Relaxed),
            invalidations: self.invalidations.load(Ordering::Relaxed),
            single_flight_joins: self.single_flight_joins.load(Ordering::Relaxed),
            single_flight_errors: self.single_flight_errors.load(Ordering::Relaxed),
        }
    }

    /// The snapshot, with every counter set back to zero in the step that
    /// reads it.
    pub(crate) fn take(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.swap(0, Ordering::Relaxed),
            misses: self.misses.swap(0, Ordering::Relaxed),
            inserts: self.inserts.swap(0, Ordering::Relaxed),
            capacity_evictions: self.capacity_evictions.swap(0, Ordering::Relaxed),
            invalidations: self.invalidations.swap(0, Ordering::Relaxed),
            single_flight_joins: self.single_flight_joins.swap(0, Ordering::Relaxed),
            single_flight_errors: self.single_flight_errors.swap(0, Ordering::Relaxed),
        }
    }
}
