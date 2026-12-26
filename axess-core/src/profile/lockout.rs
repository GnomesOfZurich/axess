//! The lockout and throttle values a profile holds: applied to a policy a
//! store builds from configuration, and held by a service built under the
//! profile on every policy its store gives it.

use std::fmt;
use std::time::Duration;

use super::{ProfileSetting, ProfileValues};
use crate::authn::types::{LockoutPolicy, Throttle};

/// The lockout values a policy is held to: the most failed attempts in
/// force before the lockout, and the shortest first and largest throttle
/// delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LockoutFloor {
    /// The most failed attempts in force
    /// ([`LockoutPolicy::effective_max_attempts`]), so a zero reads as the
    /// default it stands for.
    max_attempts: u32,
    /// The shortest delay after the first consecutive wrong guess.
    first_delay: Duration,
    /// The shortest delay the doubling may stop at.
    max_delay: Duration,
}

/// A lockout value as the fault report names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockoutValue {
    /// A number of failed attempts.
    Attempts(u32),
    /// A throttle delay.
    Delay(Duration),
    /// A policy with no throttle, read for a delay.
    NoThrottle,
}

impl fmt::Display for LockoutValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Attempts(attempts) => write!(f, "{attempts}"),
            Self::Delay(delay) => write!(f, "{delay:?}"),
            Self::NoThrottle => f.write_str("no throttle"),
        }
    }
}

/// One lockout setting a policy held looser than the floor, as the service
/// reports it when it raises the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LockoutShortfall {
    /// The setting.
    pub(crate) setting: ProfileSetting,
    /// The value the policy held.
    pub(crate) found: LockoutValue,
    /// The value it is held to.
    pub(crate) floor: LockoutValue,
}

/// The settings a policy held looser than the floor, at most one per
/// lockout setting, in the order of [`ProfileSetting::ALL`].
///
/// Held inline, with no text: the pipeline reads a tenant's policy several
/// times per guess, and the report that turns these into text is made once
/// per service.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LockoutShortfalls([Option<LockoutShortfall>; 3]);

impl LockoutShortfalls {
    fn push(&mut self, shortfall: Option<LockoutShortfall>) {
        if let Some(slot) = self.0.iter_mut().find(|slot| slot.is_none()) {
            *slot = shortfall;
        }
    }

    /// Whether the policy held every setting.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }

    /// Each setting the policy held looser than the floor.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &LockoutShortfall> {
        self.0.iter().flatten()
    }
}

impl ProfileValues {
    /// The lockout values these hold, as a floor.
    pub(crate) fn lockout_floor(&self) -> LockoutFloor {
        LockoutFloor {
            max_attempts: LockoutPolicy {
                max_attempts: self.lockout_max_attempts,
                ..LockoutPolicy::default()
            }
            .effective_max_attempts(),
            first_delay: self.lockout_throttle_first_delay,
            max_delay: self.lockout_throttle_max_delay,
        }
    }
}

impl LockoutFloor {
    /// The tighter of the two floors, setting by setting: the fewer
    /// attempts and the longer delays.
    pub(crate) fn tighter(self, other: Self) -> Self {
        Self {
            max_attempts: self.max_attempts.min(other.max_attempts),
            first_delay: self.first_delay.max(other.first_delay),
            max_delay: self.max_delay.max(other.max_delay),
        }
    }

    /// `policy` with every lockout setting that `waived` does not name held
    /// at the floor or tighter, and the settings that were looser.
    ///
    /// The attempts compared are the ones in force
    /// ([`LockoutPolicy::effective_max_attempts`]). The doubling stops at
    /// the largest delay, so the first delay in force is the smaller of the
    /// policy's first and largest delay: a held first delay raises both to
    /// the floor's first delay, and a largest delay whose own floor is
    /// waived still never caps the first delay below it. A policy with no
    /// throttle has a first delay of zero: unless that floor is waived it
    /// takes a throttle with the floor's delays and the default key, and
    /// with it waived it keeps none, as a throttle whose first delay is zero
    /// delays nothing.
    pub(crate) fn hold(
        &self,
        mut policy: LockoutPolicy,
        waived: &[ProfileSetting],
    ) -> (LockoutPolicy, LockoutShortfalls) {
        let mut short = LockoutShortfalls::default();
        let held = |setting| !waived.contains(&setting);

        let own = policy.effective_max_attempts();
        if own > self.max_attempts && held(ProfileSetting::LockoutMaxAttempts) {
            short.push(Some(LockoutShortfall {
                setting: ProfileSetting::LockoutMaxAttempts,
                found: LockoutValue::Attempts(own),
                floor: LockoutValue::Attempts(self.max_attempts),
            }));
            policy.max_attempts = self.max_attempts;
        }

        let current = policy.throttle.unwrap_or(Throttle {
            first_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            ..Throttle::default()
        });
        let found = |delay: Duration| match policy.throttle {
            Some(_) => LockoutValue::Delay(delay),
            None => LockoutValue::NoThrottle,
        };
        let mut throttle = current;
        let first_in_force = current.first_delay.min(current.max_delay);
        let mut first_short = None;
        if first_in_force < self.first_delay && held(ProfileSetting::LockoutThrottleFirstDelay) {
            first_short = Some(LockoutShortfall {
                setting: ProfileSetting::LockoutThrottleFirstDelay,
                found: found(first_in_force),
                floor: LockoutValue::Delay(self.first_delay),
            });
            throttle.first_delay = throttle.first_delay.max(self.first_delay);
            throttle.max_delay = throttle.max_delay.max(self.first_delay);
        }
        let mut max_short = None;
        if current.max_delay < self.max_delay && held(ProfileSetting::LockoutThrottleMaxDelay) {
            max_short = Some(LockoutShortfall {
                setting: ProfileSetting::LockoutThrottleMaxDelay,
                found: found(current.max_delay),
                floor: LockoutValue::Delay(self.max_delay),
            });
            throttle.max_delay = throttle.max_delay.max(self.max_delay);
        }
        // A throttle whose first delay is zero delays nothing: a policy that
        // had none keeps none rather than gain one that only reads as held.
        if policy.throttle.is_some() || !throttle.first_delay.is_zero() {
            policy.throttle = Some(throttle);
            short.push(first_short);
            short.push(max_short);
        }
        (policy, short)
    }
}

#[cfg(test)]
mod tests;
