//! The [`Clock`] trait, the system clock and the helpers over a clock.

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

/// Return the current time as RFC 3339 text in UTC with the numeric offset
/// `+00:00` ([`Timestamp::to_rfc3339_numeric_offset`]).
pub fn now_rfc3339<C: Clock>(clock: &C) -> String {
    clock.now().to_rfc3339_numeric_offset()
}

/// Return current time as unix epoch seconds (i64).
pub fn now_epoch<C: Clock>(clock: &C) -> i64 {
    clock.now().unix_seconds()
}

/// Parse a flexible datetime representation:
/// - If `txt` is Some and text [`Timestamp::parse_rfc3339`] reads -> the
///   reading it names
/// - Else if `secs` is Some -> treat as unix epoch seconds
/// - Else -> None
///
/// A count of seconds outside the range of a [`Timestamp`] is `None`.
pub fn parse_datetime_flexible(txt: Option<&str>, secs: Option<i64>) -> Option<Timestamp> {
    if let Some(s) = txt
        && let Ok(at) = Timestamp::parse_rfc3339(s)
    {
        return Some(at);
    }
    secs.and_then(Timestamp::from_unix_seconds)
}

/// Convert epoch seconds -> RFC 3339 text in UTC with the numeric offset
/// `+00:00`, or `None` outside the range of a [`Timestamp`].
pub fn epoch_to_rfc3339(secs: i64) -> Option<String> {
    Timestamp::from_unix_seconds(secs).map(|at| at.to_rfc3339_numeric_offset())
}
