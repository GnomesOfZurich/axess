//! In-process TTL and LRU cache driven by an injected clock.
//!
//! [`ClockTtlCache`] reads time only through a [`Clock`](axess_clock::Clock)
//! and runs no background task. A test that advances a `MockClock`
//! therefore sees entries expire at exactly the time it sets, which a
//! cache with a wall-clock TTL and a housekeeping task (such as `moka`)
//! cannot offer.
//!
//! TTL is checked on each read. Capacity is enforced on insert by evicting
//! the least recently used entry.
//!
//! axess-core uses it for the entity sets Cedar evaluates (the authz
//! cache decorators) and for device records (`CachedDeviceStore`). A
//! cached entity set still gets a fresh Cedar decision on every request.
//!
//! # Quick start
//!
//! ```rust
//! use axess_cache::ClockTtlCache;
//! use axess_clock::Clock;
//! use axess_clock::testing::MockClock;
//! use std::num::NonZeroUsize;
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! let clock = Arc::new(MockClock::at_reference());
//! let cache: ClockTtlCache<&'static str, u32> = ClockTtlCache::new(
//!     NonZeroUsize::new(128).unwrap(),
//!     Duration::from_secs(60),
//!     clock.clone() as Arc<dyn Clock>,
//! );
//!
//! cache.insert("k", 42);
//! assert_eq!(cache.get(&"k"), Some(42));
//!
//! // Past the TTL, the entry is gone.
//! clock.advance_secs(61);
//! assert_eq!(cache.get(&"k"), None);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod cache;
mod lru;
pub mod stats;

#[cfg(test)]
mod invalidate_tests;
#[cfg(test)]
mod tests;

pub use cache::ClockTtlCache;
pub use stats::CacheStats;
