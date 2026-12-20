//! [`AuthMethod`]: a named sequence of factor steps.

use crate::authn::factor::{FactorKind, FactorStep};
use crate::authn::types::AuthnScope;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// An authentication method: a named sequence of factor steps.
///
/// Each step is either a required factor or a choice among alternatives.
///
/// # Examples
///
/// Sequential MFA (password then TOTP):
/// ```text
/// AuthMethod {
///     name: "password+totp",
///     steps: vec![FactorStep::Required(Password), FactorStep::Required(Totp)],
///     ..
/// }
/// ```
///
/// Factor choice (FIDO2 or password):
/// ```text
/// AuthMethod {
///     name: "passkey-or-password",
///     steps: vec![FactorStep::AnyOf(vec![Fido2, Password])],
///     ..
/// }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthMethod {
    /// Human-readable method name, e.g. `"password"`, `"password+totp"`.
    pub name: Arc<str>,
    /// Factor steps in the order they must be completed.
    ///
    /// Each step is either [`FactorStep::Required`] (exactly one factor) or
    /// [`FactorStep::AnyOf`] (user chooses one from the list).
    ///
    /// For a plain sequential flow, [`factors`](AuthMethod::factors) gives
    /// the flat list of factor kinds.
    pub steps: Vec<FactorStep>,
    /// The scope at which this method is defined.
    pub scope: AuthnScope,
}

impl AuthMethod {
    /// Create a method from a flat list of required factors (sequential MFA).
    pub fn sequential(
        name: impl Into<Arc<str>>,
        factors: Vec<FactorKind>,
        scope: AuthnScope,
    ) -> Self {
        Self {
            name: name.into(),
            steps: factors.into_iter().map(FactorStep::Required).collect(),
            scope,
        }
    }

    /// Whether the method can be run as defined: it has a step, and every
    /// step has a factor to offer (an `AnyOf` with no choices has none). A
    /// method that is not complete is skipped whole by a login; dropping
    /// only the empty step would let it pass with fewer steps than it
    /// requires.
    pub fn is_complete(&self) -> bool {
        !self.steps.is_empty() && self.steps.iter().all(|step| step.primary().is_some())
    }

    /// The factor a login by this method begins with: the first choice of
    /// its first step when the method [is complete](Self::is_complete), and
    /// `None` when it is not.
    pub fn first_factor(&self) -> Option<&FactorKind> {
        if !self.is_complete() {
            return None;
        }
        self.steps.first().and_then(FactorStep::primary)
    }

    /// Return the flat list of factor kinds for simple sequential methods.
    ///
    /// For methods using `AnyOf` steps, this returns the first choice of
    /// each `AnyOf` step, and nothing for an `AnyOf` with no choices; use
    /// `steps` directly for full fidelity.
    pub fn factors(&self) -> Vec<FactorKind> {
        // A step with no factor to offer (an empty `AnyOf`) contributes
        // nothing: reported as `Password`, it would name a factor the method
        // never listed.
        self.steps
            .iter()
            .filter_map(|step| step.primary().cloned())
            .collect()
    }
}
