# axess-rng

[![Version](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/version.svg)](https://crates.io/crates/axess-rng)
[![Status](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/status.svg)](https://github.com/GnomesOfZurich/axess)
[![License](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/license.svg)](https://github.com/GnomesOfZurich/axess#licence)

[crates.io](https://crates.io/crates/axess-rng) · [docs.rs](https://docs.rs/axess-rng) · [Book](https://gnomesofzurich.github.io/axess/) · [GitHub](https://github.com/GnomesOfZurich/axess)

An injected cryptographically secure RNG trait, for deterministic simulation testing (DST) in [Axess](https://github.com/GnomesOfZurich/axess) and other crates.

Production code takes a `SecureRng`. Tests inject `MockRng`, a seeded generator: the same seed gives the same bytes. `MockRng` is in `axess_rng::testing`, behind the `testing` feature.

## Usage

```rust
use axess_rng::testing::MockRng;
use axess_rng::{SecureRng, SystemRng};
use std::sync::Arc;

// Production: the operating system's CSPRNG.
let rng: Arc<dyn SecureRng> = Arc::new(SystemRng);

// Tests: a fixed seed.
let rng: Arc<dyn SecureRng> = Arc::new(MockRng::new(0xDEADBEEF));

let mut buf = [0u8; 32];
rng.fill_bytes(&mut buf);
```

`SecureRng::fill_bytes` takes `&self`, so one generator is shared as `Arc<dyn SecureRng>`. `MockRng` holds its state under a `Mutex`: concurrent calls never return the same bytes, and a single thread gets the same sequence every run.

## Licence

Dual-licensed under [MIT](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-MIT) and [Apache-2.0](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-APACHE).
