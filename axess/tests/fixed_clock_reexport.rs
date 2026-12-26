//! The facade names the clock that stands still, so an application judges a
//! value as of a stated time without a dependency on `axess-clock` of its own.

use axess::{Clock, FixedClock, Timestamp};

#[test]
fn the_facade_names_the_clock_that_stands_still() {
    let clock: &dyn Clock = &FixedClock::at(Timestamp::UNIX_EPOCH);
    assert_eq!(clock.now(), Timestamp::UNIX_EPOCH);
}
