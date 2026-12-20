//! The step-up a profile asks for, applied to an application's policy.

use super::ProfileValues;
use crate::authn::service::StepUpPolicy;
use crate::device::types::DeviceTrustLevel;

impl ProfileValues {
    /// `base` asking for step-up at every device trust level where the
    /// profile does: a level whose list in `base` is empty takes the
    /// profile's list, and a level where `base` already asks for step-up
    /// keeps its own list, as two lists of accepted factors have no other
    /// order.
    ///
    /// The levels are read as [`StepUpPolicy::for_level`] reads them, so an
    /// empty `revoked` list stands for the `unknown` one: it is left empty
    /// while the `unknown` list it stands for asks for step-up, and takes
    /// the profile's list for a revoked device only when it would ask for
    /// none.
    #[must_use]
    pub fn step_up_policy(&self, mut base: StepUpPolicy) -> StepUpPolicy {
        for level in [
            DeviceTrustLevel::Unknown,
            DeviceTrustLevel::Seen,
            DeviceTrustLevel::Trusted,
            DeviceTrustLevel::Revoked,
        ] {
            let wanted = self.step_up.for_level(level);
            if wanted.is_empty() || !base.for_level(level).is_empty() {
                continue;
            }
            let wanted = wanted.to_vec();
            match level {
                DeviceTrustLevel::Unknown => base.unknown = wanted,
                DeviceTrustLevel::Seen => base.seen = wanted,
                DeviceTrustLevel::Trusted => base.trusted = wanted,
                DeviceTrustLevel::Revoked => base.revoked = wanted,
            }
        }
        base
    }
}
