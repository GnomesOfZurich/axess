//! The security profile a service runs under: recorded on the builder when
//! a profile is applied, and held when the service is built.
//!
//! [`ProfileValues::authn_service_builder`](crate::profile::ProfileValues::authn_service_builder)
//! tightens the builder and records the profile it came from. From then on
//! the profile is a property of the service, not of that one call:
//! [`AuthnServiceBuilder::try_build`] refuses a setting looser than the
//! profile's value, whichever setter wrote it and whenever, unless the
//! caller named that setting with
//! [`waive_profile_floor`](AuthnServiceBuilder::waive_profile_floor). A
//! waived setting that is below its floor is a deviation: it is logged once
//! when the service is built and read back from it with
//! [`AuthnService::profile_deviations`](crate::authn::service::AuthnService::profile_deviations).
//!
//! The lockout settings are held at run time instead, on the policy each
//! tenant's store gives the service: a looser value is served at the floor
//! and the fault is logged once per service. The floor is the profile's
//! value, or a tighter one assigned on the values the builder was put
//! under; a looser one assigned there does not lower it, as at build. A
//! waived lockout setting is left as each store gives it, so it is a
//! deviation from the start.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::AuthnServiceBuilder;
use crate::authn::ids::TenantId;
use crate::authn::store::{FactorStore, IdentityStore};
use crate::authn::types::LockoutPolicy;
use crate::profile::{LockoutFloor, SecurityProfile};

/// A setting of the authentication service that a security profile governs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProfileSetting {
    /// The Argon2id cost of new password hashes (`with_argon2_cost`): at
    /// least the profile's memory and passes.
    Argon2Cost,
    /// The longest lifetime a password reset token may be given
    /// (`with_max_password_reset_ttl`): at most the profile's.
    MaxPasswordResetTtl,
    /// The default lifetime of a password reset token
    /// (`with_password_reset_ttl`): at most the profile's, when both name
    /// one.
    PasswordResetTtl,
    /// How recently an administrator must have authenticated to impersonate
    /// (`with_impersonation_max_authn_age`): a limit, at most the profile's.
    ImpersonationMaxAuthnAge,
    /// How recently a session must have authenticated to change a passkey
    /// (`Fido2Options::max_authn_age`): a limit, at most the profile's.
    Fido2MaxAuthnAge,
    /// The failed attempts before the lockout
    /// ([`LockoutPolicy::max_attempts`]): at most the profile's, held at run
    /// time on every tenant's policy. The failure counter is handed the same
    /// held policy, so a lockout at the held count stays in force however
    /// many attempts the store's own policy allows.
    LockoutMaxAttempts,
    /// The throttle's delay after the first consecutive wrong guess
    /// ([`Throttle::first_delay`](crate::authn::types::Throttle::first_delay)):
    /// at least the profile's, held at run time on every tenant's policy; a
    /// policy with no throttle is given the profile's.
    LockoutThrottleFirstDelay,
    /// The delay the throttle's doubling stops at
    /// ([`Throttle::max_delay`](crate::authn::types::Throttle::max_delay)):
    /// at least the profile's, held at run time on every tenant's policy.
    LockoutThrottleMaxDelay,
}

impl ProfileSetting {
    /// Every setting the service holds for a profile: first the ones held
    /// when it is built, in the order [`AuthnServiceBuilder::validate`]
    /// checks them, then the ones held at run time.
    pub const ALL: [Self; 8] = [
        Self::Argon2Cost,
        Self::MaxPasswordResetTtl,
        Self::PasswordResetTtl,
        Self::ImpersonationMaxAuthnAge,
        Self::Fido2MaxAuthnAge,
        Self::LockoutMaxAttempts,
        Self::LockoutThrottleFirstDelay,
        Self::LockoutThrottleMaxDelay,
    ];

    /// Whether the service holds this setting at run time, on the lockout
    /// policy each tenant's store gives it, rather than when it is built.
    #[must_use]
    pub const fn held_at_run_time(self) -> bool {
        matches!(
            self,
            Self::LockoutMaxAttempts
                | Self::LockoutThrottleFirstDelay
                | Self::LockoutThrottleMaxDelay
        )
    }

    /// The name of the `ProfileValues` field that holds the profile's value.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Argon2Cost => "argon2_cost",
            Self::MaxPasswordResetTtl => "max_password_reset_ttl",
            Self::PasswordResetTtl => "password_reset_ttl",
            Self::ImpersonationMaxAuthnAge => "impersonation_max_authn_age",
            Self::Fido2MaxAuthnAge => "fido2_max_authn_age",
            Self::LockoutMaxAttempts => "lockout_max_attempts",
            Self::LockoutThrottleFirstDelay => "lockout_throttle_first_delay",
            Self::LockoutThrottleMaxDelay => "lockout_throttle_max_delay",
        }
    }
}

impl std::fmt::Display for ProfileSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Why [`AuthnServiceBuilder::try_build`] refused to build a service.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthnBuildError {
    /// The default password reset lifetime is above the cap on reset
    /// lifetimes: every reset under the default lifetime would be refused
    /// when requested. Shorten the lifetime or raise the cap.
    #[error(
        "the default password reset lifetime (with_password_reset_ttl, {ttl:?}) is above the \
         cap on reset lifetimes (with_max_password_reset_ttl, {cap:?}): every reset under the \
         default lifetime would be refused"
    )]
    PasswordResetTtlAboveCap {
        /// The default lifetime.
        ttl: Duration,
        /// The cap.
        cap: Duration,
    },
    /// A limit on a user's sessions was set and no session registry, which is
    /// what counts them: every login would pass. Attach a registry with
    /// [`with_registry`](AuthnServiceBuilder::with_registry), or set no limit.
    #[error(
        "a limit of {max} sessions per user (with_max_sessions_per_user) has no session registry \
         to count them: attach one with with_registry, or set no limit"
    )]
    SessionLimitWithoutRegistry {
        /// The limit.
        max: usize,
    },
    /// A setting is looser than the security profile the builder was put
    /// under, and the caller did not waive it. Tighten the setting, or name
    /// the exception with
    /// [`waive_profile_floor`](AuthnServiceBuilder::waive_profile_floor).
    #[error(
        "{setting} is looser than SecurityProfile::{profile:?} allows: it is {found}, and the \
         profile's is {floor}; tighten it, or name the exception with \
         waive_profile_floor(ProfileSetting::{setting:?})"
    )]
    BelowProfileFloor {
        /// The profile the builder was put under.
        profile: SecurityProfile,
        /// The setting that is looser than the profile's.
        setting: ProfileSetting,
        /// The value the builder holds, as text.
        found: String,
        /// The profile's value, as text.
        floor: String,
    },
    /// A registered OAuth provider names no issuer. The callback is held to
    /// the issuer its login began with, so every login through the provider
    /// would begin and then be refused. Answer the issuer from the
    /// provider's `OAuthProvider::issuer`, whose default is `None`.
    #[error(
        "the OAuth provider {provider:?} names no issuer: every login through it would be \
         refused at the callback; return the issuer from OAuthProvider::issuer"
    )]
    ProviderWithoutIssuer {
        /// The name the provider is registered under.
        provider: String,
    },
}

/// What a builder knows of the profile it was put under.
#[derive(Debug, Clone, Default)]
pub(crate) struct ProfileRecord {
    /// The profile applied, the stricter one when several were.
    applied: Option<SecurityProfile>,
    /// The lockout values held at run time: the applied profile's, each
    /// tightened by a value assigned on the profile values applied.
    lockout: Option<LockoutFloor>,
    /// The settings the caller waived by name.
    waived: Vec<ProfileSetting>,
    /// The waived settings that are below their floor, settled at build,
    /// and the waived settings held at run time.
    deviations: Vec<ProfileSetting>,
    /// Whether a tenant's lockout policy looser than the profile has been
    /// reported.
    lockout_fault_reported: ReportedOnce,
}

/// A flag set once, by the first report of a fault, so the log names the
/// fault without repeating it on every request. A copy starts unset.
#[derive(Debug, Default)]
struct ReportedOnce(AtomicBool);

impl Clone for ReportedOnce {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl ReportedOnce {
    /// Whether this is the first report: `true` once, then `false`.
    fn first(&self) -> bool {
        !self.0.swap(true, Ordering::Relaxed)
    }
}

/// A limit as an error message carries it.
fn limit_text(limit: Option<Duration>) -> String {
    limit.map_or_else(|| "no limit".to_owned(), |limit| format!("{limit:?}"))
}

/// Whether `value` is a limit at most `floor`; a value with no limit is not.
fn within_limit(value: Option<Duration>, floor: Duration) -> bool {
    value.is_some_and(|value| value <= floor)
}

impl<I, F> AuthnServiceBuilder<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Put the builder under `profile`: every setting the profile governs
    /// must hold the profile's value or a tighter one when the service is
    /// built. A builder already under a profile keeps the stricter of the
    /// two. `assigned` is the lockout floor of the values applied: the
    /// service holds each lockout setting at the tighter of it and the
    /// profile's, and of any floor recorded before.
    pub(crate) fn under_profile(
        mut self,
        profile: SecurityProfile,
        assigned: LockoutFloor,
    ) -> Self {
        let stricter = match (self.profile.applied, profile) {
            (Some(SecurityProfile::Strict), _) | (_, SecurityProfile::Strict) => {
                SecurityProfile::Strict
            }
            (_, SecurityProfile::Standard) => SecurityProfile::Standard,
        };
        self.profile.applied = Some(stricter);
        let floor = stricter.values().lockout_floor().tighter(assigned);
        self.profile.lockout = Some(
            self.profile
                .lockout
                .map_or(floor, |recorded| recorded.tighter(floor)),
        );
        self
    }

    /// The security profile this builder was put under by
    /// [`ProfileValues::authn_service_builder`](crate::profile::ProfileValues::authn_service_builder),
    /// if any: the stricter one when several were applied.
    #[must_use]
    pub fn security_profile(&self) -> Option<SecurityProfile> {
        self.profile.applied
    }

    /// Let `setting` be looser than the security profile's value: the one
    /// way below a profile's floor, written out by name.
    ///
    /// Without it, [`try_build`](Self::try_build) refuses a setting looser
    /// than the profile the builder is under. With it, the setting may hold
    /// any value; when that value is below the floor the service is built,
    /// says so once at `warn`, and lists the setting in
    /// [`AuthnService::profile_deviations`](crate::authn::service::AuthnService::profile_deviations).
    /// A waiver for a setting that holds its floor changes nothing, and so
    /// does one on a builder under no profile. It can be written before or
    /// after the profile is applied.
    ///
    /// A setting held at run time
    /// ([`ProfileSetting::held_at_run_time`]) is not raised on any tenant's
    /// lockout policy once waived. Which tenants hold it looser is not known
    /// when the service is built, so the waiver is said at `warn` and listed
    /// as a deviation whenever the builder is under a profile.
    #[must_use]
    pub fn waive_profile_floor(mut self, setting: ProfileSetting) -> Self {
        if !self.profile.waived.contains(&setting) {
            self.profile.waived.push(setting);
        }
        self
    }

    /// The settings the built service holds below its security profile's
    /// floor: each was waived by name. Empty before the service is built.
    pub(crate) fn profile_deviations(&self) -> &[ProfileSetting] {
        &self.profile.deviations
    }

    /// What [`try_build`](Self::try_build) would refuse, without building:
    /// a default reset lifetime above the cap, then the first OAuth provider
    /// (by name) without an issuer, then a session limit without a registry,
    /// then the first setting (in the order of [`ProfileSetting::ALL`]) that
    /// is looser than the security profile the builder is under and was not
    /// waived.
    ///
    /// # Errors
    ///
    /// The refusal.
    pub fn validate(&self) -> Result<(), AuthnBuildError> {
        if let Some(ttl) = self.hardening.password_reset_ttl
            && ttl > self.hardening.max_password_reset_ttl
        {
            return Err(AuthnBuildError::PasswordResetTtlAboveCap {
                ttl,
                cap: self.hardening.max_password_reset_ttl,
            });
        }
        #[cfg(feature = "oauth")]
        if let Some(provider) = self.oauth_providers.load().first_without_issuer() {
            return Err(AuthnBuildError::ProviderWithoutIssuer {
                provider: provider.to_string(),
            });
        }
        if let Some(max) = self.max_sessions_per_user
            && self.registry.is_none()
        {
            return Err(AuthnBuildError::SessionLimitWithoutRegistry { max });
        }
        match self
            .below_floor()
            .into_iter()
            .find(|below| !self.profile.waived.contains(&below.setting))
        {
            Some(below) => Err(below.into_error()),
            None => Ok(()),
        }
    }

    /// Settle the profile record for the built service: refuse what
    /// [`validate`](Self::validate) refuses, record the waived settings that
    /// are below their floor, and say once what the service runs under.
    pub(super) fn settle_profile(&mut self) -> Result<(), AuthnBuildError> {
        self.validate()?;
        let Some(profile) = self.profile.applied else {
            return Ok(());
        };
        let below = self.below_floor();
        for below in &below {
            tracing::warn!(
                profile = ?profile,
                setting = %below.setting,
                value = %below.found,
                profile_value = %below.floor,
                "AuthnService holds a setting below its security profile, by a named waiver"
            );
        }
        self.profile.deviations = below.iter().map(|below| below.setting).collect();
        for setting in ProfileSetting::ALL {
            if setting.held_at_run_time() && self.profile.waived.contains(&setting) {
                tracing::warn!(
                    profile = ?profile,
                    setting = %setting,
                    "AuthnService leaves a lockout setting as each tenant's store gives it, \
                     below its security profile where the store's is looser, by a named waiver"
                );
                self.profile.deviations.push(setting);
            }
        }
        tracing::info!(
            profile = ?profile,
            deviations = self.profile.deviations.len(),
            "AuthnService built under a security profile"
        );
        Ok(())
    }

    /// `policy`, a tenant's lockout policy, with every lockout setting the
    /// service's profile names held at the recorded floor or tighter,
    /// except the ones waived by name. Unchanged under no profile.
    ///
    /// A policy looser than the floor is served at the floor's value,
    /// which locks and delays at least as much as the one asked for, and
    /// the fault is reported once per service at error level, in one line
    /// naming each setting with both values, so the operator sees what the
    /// store holds.
    pub(crate) fn held_lockout_policy(
        &self,
        policy: LockoutPolicy,
        tenant_id: &TenantId,
    ) -> LockoutPolicy {
        let (Some(profile), Some(floor)) = (self.profile.applied, self.profile.lockout) else {
            return policy;
        };
        let (held, short) = floor.hold(policy, &self.profile.waived);
        if !short.is_empty() && self.profile.lockout_fault_reported.first() {
            let settings = short
                .iter()
                .map(|short| {
                    format!(
                        "{} is {}, the profile's is {}",
                        short.setting, short.found, short.floor
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            tracing::error!(
                tenant_id = %tenant_id,
                profile = ?profile,
                %settings,
                "the tenant's lockout policy is looser than the service's security profile; \
                 the profile's values are applied (reported once per service)"
            );
        }
        held
    }

    /// Every setting held at build that is looser than the applied
    /// profile's value, waived or not, in the order of
    /// [`ProfileSetting::ALL`]. Empty under no profile.
    fn below_floor(&self) -> Vec<BelowFloor> {
        let Some(profile) = self.profile.applied else {
            return Vec::new();
        };
        let floor = profile.values();
        let hardening = &self.hardening;
        let mut below = Vec::new();
        let mut note = |setting, found: String, most: String| {
            below.push(BelowFloor {
                profile,
                setting,
                found,
                floor: most,
            });
        };
        if !hardening.argon2_cost.is_at_least(floor.argon2_cost) {
            note(
                ProfileSetting::Argon2Cost,
                format!("{:?}", hardening.argon2_cost),
                format!("{:?}", floor.argon2_cost),
            );
        }
        if hardening.max_password_reset_ttl > floor.max_password_reset_ttl {
            note(
                ProfileSetting::MaxPasswordResetTtl,
                format!("{:?}", hardening.max_password_reset_ttl),
                format!("{:?}", floor.max_password_reset_ttl),
            );
        }
        // A builder with no default lifetime issues none: only a default
        // longer than the profile's is looser.
        if let (Some(own), Some(most)) = (hardening.password_reset_ttl, floor.password_reset_ttl)
            && own > most
        {
            note(
                ProfileSetting::PasswordResetTtl,
                format!("{own:?}"),
                format!("{most:?}"),
            );
        }
        if let Some(most) = floor.impersonation_max_authn_age
            && !within_limit(hardening.impersonation_max_authn_age, most)
        {
            note(
                ProfileSetting::ImpersonationMaxAuthnAge,
                limit_text(hardening.impersonation_max_authn_age),
                format!("{most:?}"),
            );
        }
        #[cfg(feature = "fido2")]
        if let Some(most) = floor.fido2_max_authn_age
            && !within_limit(self.fido2_options.max_authn_age, most)
        {
            note(
                ProfileSetting::Fido2MaxAuthnAge,
                limit_text(self.fido2_options.max_authn_age),
                format!("{most:?}"),
            );
        }
        below
    }
}

/// One governed setting found looser than the profile's value.
struct BelowFloor {
    profile: SecurityProfile,
    setting: ProfileSetting,
    found: String,
    floor: String,
}

impl BelowFloor {
    fn into_error(self) -> AuthnBuildError {
        AuthnBuildError::BelowProfileFloor {
            profile: self.profile,
            setting: self.setting,
            found: self.found,
            floor: self.floor,
        }
    }
}
