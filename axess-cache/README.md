# axess-cache

[![Version](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/version.svg)](https://crates.io/crates/axess-cache)
[![Status](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/status.svg)](https://github.com/GnomesOfZurich/axess)
[![License](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/license.svg)](https://github.com/GnomesOfZurich/axess#licence)

[crates.io](https://crates.io/crates/axess-cache) · [docs.rs](https://docs.rs/axess-cache) · [Book](https://gnomesofzurich.github.io/axess/) · [GitHub](https://github.com/GnomesOfZurich/axess)

In-process cache for [Axess](https://github.com/GnomesOfZurich/axess) whose expiry reads an injected clock.

`ClockTtlCache<K, V>` is a TTL and LRU cache. Every expiry decision reads a `Clock` from [`axess-clock`](https://crates.io/crates/axess-clock), so a test moves it with `MockClock`, and it runs no background task. Axess uses it as the Cedar entity cache; it caches any value.

## Usage

```rust,no_run
use axess_cache::ClockTtlCache;
use axess_clock::SystemClock;
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

let cache: ClockTtlCache<String, Vec<u8>> = ClockTtlCache::new(
    NonZeroUsize::new(10_000).expect("non-zero"),
    Duration::from_secs(60),
    Arc::new(SystemClock),
);

cache.insert("key".into(), vec![1, 2, 3]);
let v = cache.get(&"key".to_string());
```

## Features

- TTL and LRU with a bounded capacity.
- Single-flight: concurrent misses for one key share one computation.
- `invalidate_by(predicate)` removes every entry whose key matches (per principal, per tenant); it scans the whole cache.
- `CacheStats` snapshots (hits, misses, inserts, evictions, invalidations) for a periodic metrics flush.

## Licence

Dual-licensed under [MIT](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-MIT) and [Apache-2.0](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-APACHE).
