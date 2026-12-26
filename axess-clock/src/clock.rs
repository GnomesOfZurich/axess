//! The [`Clock`] trait, the system clock, a clock that stands still and the
//! helpers over a clock.

use crate::error::TimeError;
use crate::timestamp::Timestamp;
use std::time::SystemTime;

/// Clock trait to enable deterministic simulation/testing.
pub trait Clock: Send + Sync + 'static {
    /// Return the current reading of the wall clock in UTC.
    fn now(&self) -> Timestamp;
}

/// A shared clock is a clock, so an `Arc<dyn Clock>` can be handed to any
/// API that takes `impl Clock`.
impl<C: Clock + ?Sized> Clock for std::sync::Arc<C> {
    fn now(&self) -> Timestamp {
        (**self).now()
    }
}

/// Production [`Clock`] backed by [`std::time::SystemTime::now`], the one
/// read of the system clock in the crate.
///
/// A host whose clock is set outside the range of a [`Timestamp`] (before
/// the year -262143 or after 262142) reads as the nearer end of the range,
/// [`Timestamp::MIN`] or [`Timestamp::MAX`]: the read does not fail and
/// does not panic ([`Timestamp::from_system_time`]).
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_system_time(SystemTime::now())
    }
}

/// A [`Clock`] that always reads the one [`Timestamp`] it was made at.
///
/// For code that judges a value as of a stated reading rather than the
/// present: a stored token checked as of the time of the request it came
/// with, an audit row examined again, an example or a fuzz target whose
/// every run must be the same. It reads no system clock and never moves; a
/// test that moves time by hand uses `testing::MockClock`.
///
/// A service that runs on one never sees anything expire, so production
/// code that serves requests takes [`SystemClock`].
///
/// ```
/// use axess_clock::{Clock, FixedClock, Timestamp};
///
/// const NEW_YEAR: Timestamp = Timestamp::from_utc(2026, 1, 1, 0, 0, 0).unwrap();
/// const AS_OF: FixedClock = FixedClock::at(NEW_YEAR);
///
/// assert_eq!(AS_OF.now(), NEW_YEAR);
/// assert_eq!(AS_OF.now(), NEW_YEAR);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedClock {
    reading: Timestamp,
}

impl FixedClock {
    /// The clock that always reads `reading`.
    pub const fn at(reading: Timestamp) -> FixedClock {
        FixedClock { reading }
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.reading
    }
}

/// Return the current time as RFC 3339 text in UTC with the numeric offset
/// `+00:00` ([`Timestamp::to_rfc3339_numeric_offset`]).
pub fn now_rfc3339<C: Clock>(clock: &C) -> String {
    clock.now().to_rfc3339_numeric_offset()
}

/// Return current time as unix epoch seconds (i64).
pub fn now_epoch<C: Clock>(clock: &C) -> i64 {
    clock.now().unix_seconds()
}

/// The reading a row holds as text, as a count of Unix seconds, or not at all.
///
/// - `txt`, when there is one, is read by [`Timestamp::parse_rfc3339`],
///   whatever `secs` is.
/// - `secs` counts when there is no text.
/// - `None` is the answer to neither, and to nothing else: a value that is
///   there and is not read is an error, so an end that cannot be read is not
///   taken for one that was never set.
///
/// # Errors
///
/// What [`Timestamp::parse_rfc3339`] answers for a text it does not read, and
/// [`TimeError::OutOfRange`] for a count outside the range of a [`Timestamp`].
///
/// ```
/// use axess_clock::{TimeError, Timestamp, parse_datetime_flexible};
///
/// let end = parse_datetime_flexible(None, Some(0))?;
/// assert_eq!(end, Some(Timestamp::UNIX_EPOCH));
/// assert_eq!(parse_datetime_flexible(None, None)?, None);
/// let unread = parse_datetime_flexible(Some("2026-01-01T12:34:60Z"), None);
/// assert_eq!(unread, Err(TimeError::OutOfRange));
/// # Ok::<(), TimeError>(())
/// ```
pub fn parse_datetime_flexible(
    txt: Option<&str>,
    secs: Option<i64>,
) -> Result<Option<Timestamp>, TimeError> {
    match (txt, secs) {
        (Some(text), _) => Timestamp::parse_rfc3339(text).map(Some),
        (None, Some(secs)) => Timestamp::from_unix_seconds(secs)
            .map(Some)
            .ok_or(TimeError::OutOfRange),
        (None, None) => Ok(None),
    }
}

/// Convert epoch seconds -> RFC 3339 text in UTC with the numeric offset
/// `+00:00`, or `None` outside the range of a [`Timestamp`].
pub fn epoch_to_rfc3339(secs: i64) -> Option<String> {
    Timestamp::from_unix_seconds(secs).map(|at| at.to_rfc3339_numeric_offset())
}
