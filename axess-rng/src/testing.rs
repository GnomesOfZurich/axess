//! Seeded generators for tests (`testing` feature):
//!
//! ```toml
//! [dev-dependencies]
//! axess-rng = { version = "0.22", features = ["testing"] }
//! ```
//!
//! A release build with this feature fails to compile unless
//! `allow-testing-in-release` is also on.

use crate::SecureRng;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

/// Seeded [`SecureRng`] for tests; not cryptographically secure.
///
/// Two generators from [`MockRng::new`] with the same seed yield the same
/// bytes. It does not implement `Clone`.
#[derive(Debug)]
pub struct MockRng {
    seed: Mutex<u64>,
    calls: Option<Arc<AtomicUsize>>,
}

impl MockRng {
    /// Construct a deterministic RNG seeded by `seed` with no call counter.
    pub fn new(seed: u64) -> Self {
        Self {
            seed: Mutex::new(seed),
            calls: None,
        }
    }

    /// Construct a deterministic RNG that increments `calls` on every
    /// `fill_bytes` invocation, for asserting call counts in tests.
    pub fn with_counter(seed: u64, calls: Arc<AtomicUsize>) -> Self {
        Self {
            seed: Mutex::new(seed),
            calls: Some(calls),
        }
    }
}

impl SecureRng for MockRng {
    fn fill_bytes(&self, dest: &mut [u8]) {
        if let Some(counter) = &self.calls {
            counter.fetch_add(1, Ordering::SeqCst);
        }

        let mut seed = self.seed.lock().expect("MockRng mutex poisoned");
        for chunk in dest.chunks_mut(8) {
            *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let bytes = seed.to_le_bytes();
            let len = chunk.len().min(8);
            chunk[..len].copy_from_slice(&bytes[..len]);
        }
    }
}

// ── Numeric surface (feature-gated) ──────────────────────────────────────

#[cfg(feature = "numeric")]
use crate::numeric::{NumericRng, Xoshiro256pp};

#[cfg(feature = "numeric")]
use std::collections::VecDeque;

/// [`NumericRng`] for tests: a seeded [`Xoshiro256pp`]
/// ([`from_seed`](MockNumericRng::from_seed)) or a fixed list of draws
/// ([`from_sequence`](MockNumericRng::from_sequence)).
#[cfg(feature = "numeric")]
#[derive(Debug)]
pub enum MockNumericRng {
    /// Seeded xoshiro256++.
    Seeded(Xoshiro256pp),
    /// Pre-programmed sequence of `u64` draws.
    Sequence(VecDeque<u64>),
}

#[cfg(feature = "numeric")]
impl MockNumericRng {
    /// Construct a deterministic `NumericRng` from a `u64` seed.
    ///
    /// Yields the same sequence as [`Xoshiro256pp::new`] with that seed.
    pub fn from_seed(seed: u64) -> Self {
        MockNumericRng::Seeded(Xoshiro256pp::new(seed))
    }

    /// Construct a `NumericRng` that replays a pre-programmed sequence of
    /// `u64` draws.
    ///
    /// # Panics
    ///
    /// [`NumericRng::next_u64`] panics once the sequence is exhausted.
    pub fn from_sequence(values: impl IntoIterator<Item = u64>) -> Self {
        MockNumericRng::Sequence(values.into_iter().collect())
    }
}

#[cfg(feature = "numeric")]
impl NumericRng for MockNumericRng {
    fn next_u64(&mut self) -> u64 {
        match self {
            MockNumericRng::Seeded(rng) => rng.next_u64(),
            MockNumericRng::Sequence(queue) => queue.pop_front().expect(
                "MockNumericRng sequence exhausted: test consumed more draws than programmed",
            ),
        }
    }
}

#[cfg(all(test, feature = "numeric"))]
mod tests {
    use super::*;

    #[test]
    fn a_seeded_mock_draws_what_the_generator_of_that_seed_draws() {
        let (mut mock, mut real) = (MockNumericRng::from_seed(7), Xoshiro256pp::new(7));
        for _ in 0..10 {
            assert_eq!(mock.next_u64(), real.next_u64());
        }
    }

    #[test]
    fn a_programmed_mock_replays_its_values_in_order() {
        let mut mock = MockNumericRng::from_sequence([5, 0, u64::MAX]);
        assert_eq!([mock.next_u64(), mock.next_u64()], [5, 0]);
        assert_eq!(mock.next_uniform(), 1.0 - f64::EPSILON / 2.0);
    }

    #[test]
    #[should_panic(expected = "sequence exhausted")]
    fn a_programmed_mock_panics_past_its_last_value() {
        MockNumericRng::from_sequence([]).next_u64();
    }
}
