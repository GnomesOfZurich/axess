//! The age of a sign-in against a limit, where the clock it was read on may
//! not agree with the one that judges it.

use std::time::Duration;

use axess_clock::{SignedDuration, Timestamp};

/// How far ahead of now a time may read and still count as one that has
/// spent nothing of its limit: the clocks of the instances that serve one
/// session differ by a little.
pub(crate) const MAX_AHEAD: SignedDuration = SignedDuration::minutes(1);

/// Whether `at` lies further ahead of `now` than [`MAX_AHEAD`]: a clock was
/// set back since, and how old `at` is cannot be told.
pub(crate) fn is_ahead(at: Timestamp, now: Timestamp) -> bool {
    at.since(now) > MAX_AHEAD
}

/// Whether `at` is no older than `max_age` at `now`. A time that
/// [is ahead](is_ahead) has no age to judge and is not.
pub(crate) fn is_within(at: Timestamp, now: Timestamp, max_age: Duration) -> bool {
    match Duration::try_from(now.since(at)) {
        Ok(age) => age <= max_age,
        Err(_) => !is_ahead(at, now),
    }
}
