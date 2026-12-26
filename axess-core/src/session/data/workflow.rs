//! Post-authentication workflows a session can be held in.

use super::*;

/// Post-authentication workflow tracking.
///
/// Holds a user who has proven who they are, or is signing up, in a step
/// they must finish first (KYC, a password reset). The session is not signed
/// in meanwhile: [`AuthState::is_authenticated`] answers `false` and the
/// gates refuse it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkflowState {
    /// The kind of workflow that must be completed.
    pub kind: WorkflowKind,
    /// Zero-based index of the current step.
    pub current_step: u32,
    /// Total number of steps in this workflow.
    pub total_steps: u32,
    /// When this workflow was initiated.
    pub initiated_at: Timestamp,
    /// Lowercase hex SHA-256 of the secret that completes the workflow, when
    /// it has one (signup). Only the digest is kept in the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_digest: Option<String>,
    /// When the secret stops being accepted: never, for a verification
    /// lifetime that runs past the range of a reading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_expires_at: Option<axess_clock::Until>,
    /// The account a signup creates once its secret is verified, and the
    /// hash of the password it stores then; written by `begin_signup` and
    /// read by `complete_signup` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) signup: Option<PendingSignup>,
}

/// What a signup in flight holds until its secret is verified: nothing of it
/// is in the stores before then.
///
/// Its size is bounded by what it carries: the user's identifier and display
/// name within the limits `begin_signup` checks first, a PHC hash of fixed
/// shape and the password rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingSignup {
    /// The account to create, in the tenant the signup named.
    pub(crate) user: crate::authn::types::User,
    /// The chosen password's hash at the service's cost, and the rules it
    /// was admitted under; `None` for a signup that sets no password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) password: Option<PendingPassword>,
}

/// A chosen password as a pending signup holds it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingPassword {
    /// The Argon2id PHC string, made at the service's current cost.
    pub(crate) hash: axess_factors::ZeroizedString,
    /// The rules the password was admitted under, stored with the factor.
    pub(crate) rules: axess_factors::PasswordRules,
}

impl PartialEq for PendingSignup {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (&self.user, &other.user);
        a.id == b.id
            && a.tenant_id == b.tenant_id
            && a.identifier == b.identifier
            && a.display_name == b.display_name
            && a.webauthn_id == b.webauthn_id
            && match (&self.password, &other.password) {
                (None, None) => true,
                (Some(a), Some(b)) => {
                    a.rules == b.rules
                        && crate::validation::compare_secrets(a.hash.as_bytes(), b.hash.as_bytes())
                }
                _ => false,
            }
    }
}

impl WorkflowState {
    /// Create a new workflow. Pass `clock.now()` as `now` for DST compatibility.
    pub fn new(kind: WorkflowKind, total_steps: u32, now: Timestamp) -> Self {
        Self {
            kind,
            current_step: 0,
            total_steps,
            initiated_at: now,
            verification_digest: None,
            verification_expires_at: None,
            signup: None,
        }
    }

    /// Require a secret to complete this workflow: its hex SHA-256 `digest`,
    /// accepted until `expires_at`.
    pub fn with_verification(mut self, digest: String, expires_at: axess_clock::Until) -> Self {
        self.verification_digest = Some(digest);
        self.verification_expires_at = Some(expires_at);
        self
    }
}

/// The classification of a post-authentication workflow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum WorkflowKind {
    /// New-user registration workflow.
    Signup,
    /// Password reset flow initiated by the user or an admin.
    PasswordReset,
    /// Email verification after account creation or address change.
    EmailVerification,
    /// Application-defined workflow with a custom name.
    Custom(Arc<str>),
}
