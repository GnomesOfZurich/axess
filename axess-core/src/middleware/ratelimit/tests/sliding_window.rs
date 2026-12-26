//! The sliding-window counter.

use super::*;
use axess_clock::testing::Shift;

fn millis(t: Timestamp, ms: i64) -> Timestamp {
    t.plus(axess_clock::SignedDuration::milliseconds(ms))
}

fn allowed(a: Acquire) -> bool {
    matches!(a, Acquire::Allowed { .. })
}

/// The boundary burst: one request at the start and four at the end of a
/// 60 s window are not followed by five more in the first instant of the
/// next window. The second burst is refused until the first has aged out.
#[test]
fn a_burst_across_the_window_boundary_is_not_doubled() {
    let store = test_store(5, Duration::from_secs(60));
    let t0 = t_zero();
    assert!(allowed(store.try_acquire_at("k", t0)));
    for _ in 0..4 {
        assert!(allowed(store.try_acquire_at("k", millis(t0, 59_900))));
    }
    assert!(!allowed(store.try_acquire_at("k", millis(t0, 59_950))));
    let mut passed = 0;
    for _ in 0..9 {
        if allowed(store.try_acquire_at("k", secs(t0, 60))) {
            passed += 1;
        }
    }
    assert_eq!(passed, 0, "the 5 just used still weigh on the next window");
}

/// Requests that all came at the end of a window weigh less as the next one
/// goes on, though all are still within one window of the last: in that time
/// twice the limit can pass, and never more.
#[test]
fn a_trailing_window_holds_at_most_twice_the_limit() {
    for limit in [1, 5, 10] {
        let store = test_store(limit, Duration::from_secs(60));
        let t0 = t_zero();
        // The first request sets where the windows begin. The burst comes at
        // the end of the second, by when it no longer counts.
        assert!(allowed(store.try_acquire_at("k", t0)));
        let burst = 119_999;
        let mut within = 0;
        for ms in burst..burst + 60_000 {
            while allowed(store.try_acquire_at("k", millis(t0, ms))) {
                within += 1;
            }
        }
        assert_eq!(within, 2 * limit, "a limit of {limit}");
    }
}

/// The weight of the previous window decays linearly: half way through the
/// next window about half of the old allowance is free again.
#[test]
fn the_previous_window_decays_linearly() {
    let store = test_store(10, Duration::from_secs(60));
    let t0 = t_zero();
    for _ in 0..10 {
        assert!(allowed(store.try_acquire_at("k", t0)));
    }
    let mut passed = 0;
    for _ in 0..10 {
        if allowed(store.try_acquire_at("k", secs(t0, 90))) {
            passed += 1;
        }
    }
    assert_eq!(passed, 5, "10 * 30/60 = 5 still counted at 90 s");
}

/// A full allowance is free again two windows after the burst.
#[test]
fn two_windows_later_the_whole_allowance_is_free() {
    let store = test_store(5, Duration::from_secs(60));
    let t0 = t_zero();
    for _ in 0..5 {
        store.try_acquire_at("k", t0);
    }
    for _ in 0..5 {
        assert!(allowed(store.try_acquire_at("k", secs(t0, 120))));
    }
}

/// `remaining` is derived from the estimate.
#[test]
fn remaining_counts_down_and_follows_the_estimate() {
    let store = test_store(3, Duration::from_secs(60));
    let t0 = t_zero();
    for want in [2, 1, 0] {
        match store.try_acquire_at("k", t0) {
            Acquire::Allowed { remaining, .. } => assert_eq!(remaining, want),
            Acquire::Limited { .. } | Acquire::Saturated { .. } => panic!("refused"),
        }
    }
}

/// `retry_after` names a time at which the request really is admitted, and
/// not a second earlier, in both the full-window and the decaying case.
#[test]
fn the_retry_after_is_when_the_request_is_actually_admitted() {
    let t0 = t_zero();
    for (max, hits) in [(5u32, 5u32), (1, 1), (10, 10)] {
        let store = test_store(max, Duration::from_secs(60));
        for _ in 0..hits {
            store.try_acquire_at("k", t0);
        }
        let Acquire::Limited { retry_after_secs } = store.try_acquire_at("k", t0) else {
            panic!("max {max}: expected a refusal");
        };
        let early = millis(t0, i64::try_from(retry_after_secs).unwrap() * 1000 - 1000);
        assert!(
            !allowed(store.try_acquire_at("k", early)),
            "max {max}: admitted before the advertised {retry_after_secs}s"
        );
        let at = millis(t0, i64::try_from(retry_after_secs).unwrap() * 1000);
        assert!(
            allowed(store.try_acquire_at("k", at)),
            "max {max}: still refused at the advertised {retry_after_secs}s"
        );
    }
}

/// After a backwards clock step the bucket is not limited until the clock
/// catches up: its window re-anchors at the earlier time.
#[test]
fn a_clock_step_back_re_anchors_the_window() {
    let store = test_store(2, Duration::from_secs(60));
    let t0 = t_zero();
    let late = secs(t0, 3_600);
    store.try_acquire_at("k", late);
    store.try_acquire_at("k", late);
    let back = secs(t0, 3_000);
    assert!(!allowed(store.try_acquire_at("k", back)));
    assert!(
        allowed(store.try_acquire_at("k", secs(back, 120))),
        "two windows after the step the bucket is free, not held until 3600"
    );
}

/// A bucket survives one window after its own and is gone after two.
#[test]
fn a_bucket_is_evicted_only_after_two_windows() {
    let store = test_store(1, Duration::from_secs(10));
    let t0 = t_zero();
    store.try_acquire_at("k", t0);
    store.evict_expired_at(secs(t0, 15));
    assert!(store.contains("k"), "still weighs on the next window");
    store.evict_expired_at(secs(t0, 20));
    assert!(!store.contains("k"));
}

/// A window shorter than a millisecond is a one millisecond window, not a
/// division by zero.
#[test]
fn a_window_under_a_millisecond_does_not_divide_by_zero() {
    let store = test_store(3, Duration::from_micros(500));
    let t0 = t_zero();
    assert!(allowed(store.try_acquire_at("k", t0)));
    assert!(allowed(store.try_acquire_at("k", millis(t0, 5))));
}

/// A clock that steps back between two sweeps, where no sweep re-anchors
/// the bucket first, moves the window to the earlier time and keeps the
/// count: the step buys no fresh allowance and strands no bucket.
#[test]
fn a_step_back_between_two_sweeps_keeps_the_count() {
    let store = test_store(1, Duration::from_secs(60));
    let t0 = t_zero();
    assert!(allowed(store.try_acquire_at("k", secs(t0, 5))));
    assert!(
        !allowed(store.try_acquire_at("k", secs(t0, 3))),
        "a step back of two seconds gave a fresh allowance"
    );
    assert!(!allowed(store.try_acquire_at("k", secs(t0, 62))));
    assert!(
        allowed(store.try_acquire_at("k", secs(t0, 64))),
        "the window runs from the earlier time, 3 s to 63 s"
    );
}

/// A bucket found more than two windows on, before a sweep has dropped it,
/// starts empty in the window of its own grid that holds the request: made
/// at 20 s, its windows start at 20, 80, 140 and 200 s. It admits one
/// allowance there, no more until 200 s, and again after it.
#[test]
fn a_bucket_found_two_windows_on_keeps_to_its_own_windows() {
    let store = test_store(5, Duration::from_secs(60));
    let t0 = t_zero();
    store.try_acquire_at("k", secs(t0, 20));
    // This request runs the sweep, a second before "k" would be dropped;
    // the next sweep is due 7.5 s later.
    store.try_acquire_at("tick", secs(t0, 139));
    let passed = (0..10)
        .filter(|_| allowed(store.try_acquire_at("k", secs(t0, 145))))
        .count();
    assert_eq!(passed, 5, "one allowance");
    assert!(
        !allowed(store.try_acquire_at("k", secs(t0, 199))),
        "the window that began at 140 s is not over"
    );
    assert!(
        allowed(store.try_acquire_at("k", secs(t0, 201))),
        "the window that began at 140 s is over"
    );
}

/// While the previous window still weighs on a window with room, the wait
/// counts from now to the first moment the weight has decayed enough:
/// two requests at 0 s and one at 80 s leave the next until 90.001 s.
#[test]
fn the_retry_after_of_a_decaying_window_counts_from_now() {
    let store = test_store(2, Duration::from_secs(60));
    let t0 = t_zero();
    for at in [0, 0, 80] {
        assert!(allowed(store.try_acquire_at("k", secs(t0, at))));
    }
    let Acquire::Limited { retry_after_secs } = store.try_acquire_at("k", secs(t0, 80)) else {
        panic!("expected a refusal at 80 s");
    };
    assert_eq!(retry_after_secs, 11);
    assert!(!allowed(store.try_acquire_at("k", secs(t0, 90))));
    assert!(allowed(store.try_acquire_at("k", secs(t0, 91))));
}
