#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! Injectable [`Clock`] and the base time types of the axess workspace.
//!
//! Code that takes a [`Clock`] instead of reading the system clock lets a
//! test pass a
#![cfg_attr(feature = "testing", doc = "[`testing::MockClock`]")]
#![cfg_attr(not(feature = "testing"), doc = "`testing::MockClock`")]
//! and move time by hand. [`SystemClock`] is the one place the system
//! clock is read, and [`axess`](https://crates.io/crates/axess) reads time
//! only through this crate. [`FixedClock`] always reads the one time it was
//! made at, for code that judges a value as of a stated time.
//!
//! # Time types
//!
//! Built on the standard library alone:
//!
//! - [`Timestamp`], a reading of the UTC wall clock to the nanosecond, with
//!   its RFC 3339 text;
//! - [`SignedDuration`], an exact signed span of elapsed time;
//! - [`Until`], an end that comes at a reading or never;
//! - [`UtcDate`], the calendar day in UTC a reading falls on.
//!
//! Their arithmetic is checked and none of them reads a clock. With the
//! `serde` feature a `Timestamp`, an `Until` and a `UtcDate` are written as
//! their text and read back through their readers.
//!
//! # Quick start
//!
//! ```rust,no_run
//! use axess_clock::{Clock, SystemClock};
//!
//! fn seconds_now<C: Clock>(clock: &C) -> i64 {
//!     clock.now().unix_seconds()
//! }
//!
//! let production = SystemClock;
//! let _ = seconds_now(&production);
//! ```
//!
//! And in tests (requires the `testing` feature):
//!
#![cfg_attr(feature = "testing", doc = "```rust")]
#![cfg_attr(not(feature = "testing"), doc = "```rust,ignore")]
//! use axess_clock::testing::MockClock;
//! use axess_clock::{Clock, SignedDuration, Timestamp};
//!
//! const NEW_YEAR: Timestamp = Timestamp::from_utc(2026, 1, 1, 0, 0, 0).unwrap();
//!
//! let clock = MockClock::at(NEW_YEAR);
//! assert_eq!(clock.now().unix_seconds(), 1_767_225_600);
//! clock.advance(SignedDuration::seconds(60));
//! assert_eq!(clock.now().unix_seconds(), 1_767_225_660);
//! ```

// The `testing` feature compiles deterministic clocks and random sources and
// constructors that skip key checks. A release build that links it ships
// those in a production binary, and cargo feature unification lets any one
// dependent switch it on for the whole build, so the build refuses by name.
// `allow-testing-in-release` is the named opt-out for a build that means it.
#[cfg(all(
    feature = "testing",
    not(debug_assertions),
    not(feature = "allow-testing-in-release")
))]
compile_error!(
    "the `testing` feature of axess-clock is enabled in a release build; it ships test doubles in a \
     production binary. Remove the feature from the release build, or enable \
     `allow-testing-in-release` to keep it on purpose."
);

// The modules below hold the library's code, so none of them may panic: an
// `unwrap`, an `expect` or a `panic!` outside their tests is refused when
// the code is linted. `serde_impl` and `strict_serde` are among them and are
// compiled only with the `serde` feature. `testing` is not among them; its
// fixtures panic by contract, as their docs say.
#[cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
mod clock;
#[cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
mod date;
#[cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
mod duration;
#[cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
mod error;
#[cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
mod rfc3339;
#[cfg(test)]
mod sample;
#[cfg(feature = "serde")]
#[cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
mod serde_impl;
#[cfg(feature = "serde")]
#[cfg_attr(docsrs, doc(cfg(feature = "serde")))]
#[cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
pub mod strict_serde;
#[cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
mod timestamp;
#[cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
mod until;

pub use clock::{
    Clock, FixedClock, SystemClock, epoch_to_rfc3339, now_epoch, now_rfc3339,
    parse_datetime_flexible,
};
pub use date::UtcDate;
pub use duration::SignedDuration;
pub use error::TimeError;
pub use timestamp::Timestamp;
pub use until::Until;

#[cfg(any(test, feature = "testing"))]
#[cfg_attr(docsrs, doc(cfg(feature = "testing")))]
pub mod testing;

/// Top-level alias for [`testing::MockClock`]. Crates that prefer the
/// "deterministic clock" naming can reach for `axess_clock::DeterministicClock`
/// without spelling out the `testing::` path. Same type, same `::at(time)` /
/// `advance` / `set` surface, different name. Gated on the `testing` feature
/// like the underlying mock.
#[cfg(any(test, feature = "testing"))]
#[cfg_attr(docsrs, doc(cfg(feature = "testing")))]
pub use testing::MockClock as DeterministicClock;

/// Doctests: the examples of the README compile and run.
#[cfg(all(doctest, feature = "testing"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

#[cfg(test)]
mod clock_tests;
