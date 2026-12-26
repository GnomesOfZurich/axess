//! How many refused rows are tracked at once, and how long one is left out.

use super::*;
use axess_clock::{Clock, testing::MockClock};

/// A full record takes no further row, so refusals cannot grow it without
/// bound, and goes on counting the rows it holds, so those are still set
/// aside after their third refusal.
#[test]
fn a_full_record_takes_no_new_row_and_still_counts_the_rows_it_holds() {
    let now = MockClock::reference_time();
    let mut skipped = Skipped::default();
    for id in 0..MAX_TRACKED_ROWS {
        skipped.refused(id.to_string(), false, now);
    }
    for _ in 0..STRIKES_BEFORE_SKIP {
        skipped.refused("one too many".to_owned(), false, now);
    }
    assert!(!skipped.is_held("one too many"));
    assert_eq!(skipped.rows.len(), MAX_TRACKED_ROWS);

    for _ in 1..STRIKES_BEFORE_SKIP {
        skipped.refused("0".to_owned(), false, now);
    }
    assert!(skipped.is_held("0"), "its third refusal sets it aside");
    assert_eq!(skipped.held(), 1);
}

/// A refused row is left out for an hour, then for twice as long each time
/// it is refused again, and never for more than a week.
#[test]
fn a_refused_row_is_left_out_for_an_hour_and_doubling_up_to_a_week() {
    let clock = MockClock::at_reference();
    let mut skipped = Skipped::default();
    for hours in [1, 2, 4, 8, 16, 32, 64, 128, 168, 168] {
        skipped.refused("row".to_owned(), true, clock.now());
        clock.advance(axess_clock::SignedDuration::seconds(hours * 3600 - 1));
        skipped.expire(clock.now());
        assert!(skipped.is_held("row"), "{hours} h, a second before");
        clock.advance(axess_clock::SignedDuration::seconds(1));
        skipped.expire(clock.now());
        assert!(!skipped.is_held("row"), "{hours} h");
    }
}
