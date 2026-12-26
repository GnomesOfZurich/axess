//! What the held lockout policy reports: a setting that was looser, and
//! nothing for one that held.

use super::*;
use crate::profile::SecurityProfile;

fn policy(attempts: u32, first: u64, max: u64) -> LockoutPolicy {
    LockoutPolicy {
        max_attempts: attempts,
        throttle: Some(Throttle {
            first_delay: Duration::from_secs(first),
            max_delay: Duration::from_secs(max),
            ..Throttle::default()
        }),
        ..LockoutPolicy::default()
    }
}

/// A policy at the profile's own values holds it: it comes back as it was
/// and no setting is reported, so an operator who followed the profile is
/// not told that their store is looser.
#[test]
fn a_policy_at_the_floor_is_kept_and_reports_nothing() {
    let floor = SecurityProfile::Strict.values().lockout_floor();
    let own = policy(5, 2, 300);
    let (held, short) = floor.hold(own.clone(), &[]);
    assert!(short.is_empty(), "{short:?}");
    assert_eq!(short.iter().count(), 0, "{short:?}");
    assert_eq!(held.max_attempts, own.max_attempts);
    assert_eq!(held.throttle, own.throttle);
}

/// With the largest delay waived, only the first delay is raised and only
/// it is reported: the doubling stops at the held first delay, not at the
/// profile's largest one, which the operator waived.
#[test]
fn a_waived_largest_delay_is_neither_raised_to_the_floor_nor_reported() {
    let floor = SecurityProfile::Strict.values().lockout_floor();
    let (held, short) = floor.hold(policy(5, 1, 1), &[ProfileSetting::LockoutThrottleMaxDelay]);
    assert_eq!(held.throttle, policy(5, 2, 2).throttle);
    let reported: Vec<_> = short.iter().map(|shortfall| shortfall.setting).collect();
    assert_eq!(reported, [ProfileSetting::LockoutThrottleFirstDelay]);
}

/// A policy without a throttle has no delay of its own to fall back on: held
/// to the first delay alone, its largest delay is that one too.
#[test]
fn a_policy_without_a_throttle_takes_no_delay_but_the_held_one() {
    let floor = SecurityProfile::Strict.values().lockout_floor();
    let none = LockoutPolicy {
        throttle: None,
        ..policy(5, 2, 300)
    };
    let (held, _) = floor.hold(none.clone(), &[ProfileSetting::LockoutThrottleMaxDelay]);
    assert_eq!(held.throttle, policy(5, 2, 2).throttle);
    let (held, short) = SecurityProfile::Standard
        .values()
        .lockout_floor()
        .hold(none, &[]);
    assert_eq!(held.throttle, Some(Throttle::default()));
    let reported: Vec<_> = short.iter().map(|shortfall| shortfall.setting).collect();
    assert_eq!(
        reported,
        [
            ProfileSetting::LockoutThrottleFirstDelay,
            ProfileSetting::LockoutThrottleMaxDelay
        ]
    );
}
