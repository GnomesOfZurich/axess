//! Account-level hardening knobs of [`AuthnServiceBuilder`]: the password
//! hashing cost, the password reset lifetime and its cap, and how recently an
//! administrator must have authenticated to impersonate.
//!
//! Each starts at the behaviour the library has always had; the strict
//! security profile (`crate::profile`) names the stricter value of each.

use std::time::Duration;

use axess_factors::Argon2Cost;

use super::AuthnServiceBuilder;
use crate::authn::store::{FactorStore, IdentityStore};

/// The longest a password reset token may live unless
/// [`with_max_password_reset_ttl`](AuthnServiceBuilder::with_max_password_reset_ttl)
/// says otherwise: seven days.
pub const DEFAULT_MAX_PASSWORD_RESET_TTL: Duration = Duration::from_secs(7 * 24 * 3600);

/// The settings this module's builder methods write, with the library's
/// long-standing behaviour as the default.
pub(crate) struct AccountHardening {
    /// Cost of new password hashes.
    pub(crate) argon2_cost: Argon2Cost,
    /// Lifetime `begin_password_reset_with_default_ttl` gives a token; `None`
    /// until configured.
    pub(crate) password_reset_ttl: Option<Duration>,
    /// Longest lifetime `begin_password_reset` accepts.
    pub(crate) max_password_reset_ttl: Duration,
    /// How recent the administrator's authentication must be for an
    /// impersonation; `None` applies no limit.
    pub(crate) impersonation_max_authn_age: Option<Duration>,
    /// A hash of a fixed password under each cost a refusal spends a run
    /// at, made on first use, that a login with no hash to check verifies
    /// against.
    pub(crate) dummy_password_hashes: std::sync::Arc<DummyHashes>,
    /// The costs stored hashes may still carry from before `argon2_cost`;
    /// see [`previous_argon2_costs`](Self::previous_argon2_costs).
    pub(crate) previous_argon2_costs: PreviousArgon2Costs,
}

/// Which earlier Argon2 costs a stored hash may carry and every password
/// refusal also spends a run at; see
/// [`AuthnServiceBuilder::with_previous_argon2_costs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PreviousArgon2Costs {
    /// The pinned [`Argon2Cost::default`] whenever the current cost is
    /// another: the cost every hash had before a deployment raised it.
    LibraryDefault,
    /// The costs the deployment named, none for a deployment whose hashes
    /// are all current.
    Named(Vec<Argon2Cost>),
}

/// The dummy hash of each cost, made once per service inside the first
/// executor job that needs it.
#[derive(Default)]
pub(crate) struct DummyHashes(std::sync::Mutex<Vec<(Argon2Cost, DummyHash)>>);

/// One cost's dummy hash, made on first use.
pub(crate) type DummyHash = std::sync::Arc<std::sync::OnceLock<String>>;

impl DummyHashes {
    /// The cell holding the dummy hash under `cost`, made empty on first
    /// asking.
    pub(crate) fn under(&self, cost: Argon2Cost) -> DummyHash {
        let mut cells = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, cell)) = cells.iter().find(|(at, _)| *at == cost) {
            return std::sync::Arc::clone(cell);
        }
        let cell = DummyHash::default();
        cells.push((cost, std::sync::Arc::clone(&cell)));
        cell
    }
}

impl AccountHardening {
    /// The earlier costs in force, in the order named, without the current
    /// cost and without repeats: the generations a stored hash is verified
    /// under besides the current one, and the runs every refusal spends
    /// besides the one at the current cost.
    pub(crate) fn previous_argon2_costs(&self) -> Vec<Argon2Cost> {
        let named = match &self.previous_argon2_costs {
            PreviousArgon2Costs::LibraryDefault => vec![Argon2Cost::default()],
            PreviousArgon2Costs::Named(costs) => costs.clone(),
        };
        let mut costs: Vec<Argon2Cost> = Vec::with_capacity(named.len());
        for cost in named {
            if cost != self.argon2_cost && !costs.contains(&cost) {
                costs.push(cost);
            }
        }
        costs
    }

    /// Every cost a refusal spends a run at: the current one first, then
    /// each [earlier one](Self::previous_argon2_costs).
    pub(crate) fn refusal_costs(&self) -> Vec<Argon2Cost> {
        let mut costs = vec![self.argon2_cost];
        costs.extend(self.previous_argon2_costs());
        costs
    }
}

impl Default for AccountHardening {
    fn default() -> Self {
        Self {
            argon2_cost: Argon2Cost::default(),
            password_reset_ttl: None,
            max_password_reset_ttl: DEFAULT_MAX_PASSWORD_RESET_TTL,
            impersonation_max_authn_age: None,
            dummy_password_hashes: std::sync::Arc::default(),
            previous_argon2_costs: PreviousArgon2Costs::LibraryDefault,
        }
    }
}

impl<I, F> AuthnServiceBuilder<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The Argon2id cost new password hashes are made under (default
    /// [`Argon2Cost::default`]: 19 MiB, two passes, one lane).
    ///
    /// Applies to a password a person chooses through
    /// [`AuthnService::hash_chosen_password`](crate::authn::service::AuthnService::hash_chosen_password)
    /// and through a signup that sets one, a password reset, the rehash a
    /// successful login performs when the stored hash was made under an
    /// earlier cost, and the dummy hash the unknown-user path verifies
    /// against, so that path costs what a real one does. A password hashed
    /// outside the service, with `axess_factors::hash_new_password`, takes
    /// the cost passed to it: pass this one. Recovery codes are hashed at the
    /// pinned cost whatever is set here.
    #[must_use]
    pub fn with_argon2_cost(mut self, cost: Argon2Cost) -> Self {
        self.hardening.argon2_cost = cost;
        self
    }

    /// The Argon2id cost the service will hash new passwords under: what
    /// [`with_argon2_cost`](Self::with_argon2_cost) set, or the default.
    #[must_use]
    pub fn argon2_cost(&self) -> Argon2Cost {
        self.hardening.argon2_cost
    }

    /// Every earlier Argon2id cost stored hashes may still carry, one per
    /// generation the deployment hashed under before the current cost. A
    /// stored hash is verified only under the current cost or one of these;
    /// every wrong password and every refusal on the password form spends a
    /// run at the current cost and one at each of these, so a dormant
    /// account whose hash predates a cost change answers in the same work as
    /// any other.
    ///
    /// The default is the pinned [`Argon2Cost::default`] whenever
    /// [`with_argon2_cost`](Self::with_argon2_cost) names another cost (the
    /// cost every hash had before the deployment raised it, a security
    /// profile included), and nothing while the cost is the default. Name
    /// every generation here when the hashes came from other costs; the
    /// list replaces the default, so name the pinned cost too when hashes
    /// made under it remain. The current cost and repeats in the list are
    /// ignored.
    /// [`without_previous_argon2_costs`](Self::without_previous_argon2_costs)
    /// is the opt-out for a deployment whose hashes are all current.
    ///
    /// With `n` earlier costs every refusal runs Argon2id `n + 1` times, once
    /// at each cost, in `n + 1` executor jobs: an unknown identifier, a wrong
    /// password against a hash of any named generation, a locked or
    /// throttled account. A right password against an earlier hash spends
    /// its check and the rehash at the current cost. A stored hash under a
    /// cost that is neither current nor named, or one that is not Argon2id
    /// at version 19, is never verified: the attempt is answered as an
    /// unknown identifier is, with the same work, audited with the reason
    /// `password_hash_unusable` and counted by
    /// [`FactorMetrics::password_hash_unusable`](crate::metrics::FactorMetrics::password_hash_unusable).
    /// An Argon2id version 19 hash under another cost signs in again once
    /// that cost is named here; any other hash only after a password reset.
    #[must_use]
    pub fn with_previous_argon2_costs(
        mut self,
        costs: impl IntoIterator<Item = Argon2Cost>,
    ) -> Self {
        self.hardening.previous_argon2_costs =
            PreviousArgon2Costs::Named(costs.into_iter().collect());
        self
    }

    /// No earlier Argon2id cost: a stored hash is verified only under the
    /// current cost, and a refusal spends one run at it. Right for a
    /// deployment that hashed at its current cost from the start; a hash
    /// under any other cost is then answered as an unknown identifier is
    /// and audited as unusable. See
    /// [`with_previous_argon2_costs`](Self::with_previous_argon2_costs).
    #[must_use]
    pub fn without_previous_argon2_costs(mut self) -> Self {
        self.hardening.previous_argon2_costs = PreviousArgon2Costs::Named(Vec::new());
        self
    }

    /// The opt-out under its earlier name.
    #[deprecated(note = "renamed to `without_previous_argon2_costs`")]
    #[must_use]
    pub fn without_previous_argon2_cost(self) -> Self {
        self.without_previous_argon2_costs()
    }

    /// The lifetime `begin_password_reset_with_default_ttl` gives a reset
    /// token. Not set by default: that method refuses until it is, and
    /// `begin_password_reset` keeps taking the lifetime from its caller.
    ///
    /// A value above the cap
    /// ([`with_max_password_reset_ttl`](Self::with_max_password_reset_ttl))
    /// could never be issued, so the service is not built with one:
    /// [`try_build`](Self::try_build) refuses the pair, naming both
    /// settings.
    #[must_use]
    pub fn with_password_reset_ttl(mut self, ttl: Duration) -> Self {
        self.hardening.password_reset_ttl = Some(ttl);
        self
    }

    /// The lifetime `begin_password_reset_with_default_ttl` will give a
    /// reset token: what
    /// [`with_password_reset_ttl`](Self::with_password_reset_ttl) set, or
    /// `None` while it is not configured.
    #[must_use]
    pub fn password_reset_ttl(&self) -> Option<Duration> {
        self.hardening.password_reset_ttl
    }

    /// The longest lifetime a password reset token may be given (default
    /// [`DEFAULT_MAX_PASSWORD_RESET_TTL`], seven days). A request for a
    /// longer one is refused before anything is looked up.
    #[must_use]
    pub fn with_max_password_reset_ttl(mut self, cap: Duration) -> Self {
        self.hardening.max_password_reset_ttl = cap;
        self
    }

    /// The longest lifetime the service will give a password reset token:
    /// what
    /// [`with_max_password_reset_ttl`](Self::with_max_password_reset_ttl)
    /// set, or the default.
    #[must_use]
    pub fn max_password_reset_ttl(&self) -> Duration {
        self.hardening.max_password_reset_ttl
    }

    /// How recently an administrator must have authenticated to begin an
    /// impersonation: what
    /// [`with_impersonation_max_authn_age`](Self::with_impersonation_max_authn_age)
    /// set, or `None` for no limit.
    #[must_use]
    pub fn impersonation_max_authn_age(&self) -> Option<Duration> {
        self.hardening.impersonation_max_authn_age
    }

    /// Take off the limit
    /// [`with_impersonation_max_authn_age`](Self::with_impersonation_max_authn_age)
    /// set: an impersonation may then begin however long ago the
    /// administrator authenticated, which is the default.
    ///
    /// A builder under a security profile that names a limit is refused at
    /// [`try_build`](Self::try_build) without one, unless
    /// `waive_profile_floor(ProfileSetting::ImpersonationMaxAuthnAge)` is
    /// written out.
    #[must_use]
    pub fn without_impersonation_max_authn_age(mut self) -> Self {
        self.hardening.impersonation_max_authn_age = None;
        self
    }
}
