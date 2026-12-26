//! Shared building blocks for the factor verify/prepare pipelines.
//!
//! [`RequestAuthnService::verify_factor`] and [`RequestAuthnService::prepare_factor`] both:
//! - extract the `Authenticating` triple from the session (or fail with
//!   [`AuthnError::NoFlow`]),
//! - re-check account status against the store on every step (lockout
//!   enforcement bypass-proofing: the store is authoritative, never
//!   the session),
//! - emit audit rows on attempts against locked accounts.
//!
//! `verify_factor` additionally needs:
//! - a `FailWithUpdate` CAS-retry loop for atomic counter increments
//!   (Email OTP / HOTP),
//! - the generic failure-handling block (audit + counter + lockout-policy
//!   verdict),
//! - user-scope CAS-or-insert persistence on `PassWithUpdate` (TOTP
//!   replay-prevention step / HOTP counter advance).
//!
//! Each concern lives here as a `pub(super)` method so:
//! - they can be tested independently (rather than only through the
//!   full factor-flow surface),
//! - the calling pipelines read top-to-bottom, with orthogonal
//!   concerns delegated rather than nested in `if let` ladders.
//!
//! `verify_factor` is a short pipeline of these steps, and
//! `prepare_factor` and `verify_factor` share one account-status block,
//! [`RequestAuthnService::enforce_account_status`].
//!
//! [`AuthnError::NoFlow`]: crate::authn::error::AuthnError::NoFlow

use super::outcomes::FactorOutcome;
use super::verification::{apply_email_otp_failure, apply_hotp_failure};
use super::{AuthnService, RequestAuthnService};
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType},
    factor::{FactorConfig, FactorKind},
    ids::{TenantId, UserId},
    store::{FactorStore, IdentityStore},
    types::{AuthnScope, CounterUnavailable, EntityState},
};
use crate::session::extractor::AuthSession;

/// Outcome of [`RequestAuthnService::enforce_account_status`].
///
/// Caller maps each variant to its own response shape:
/// - `verify_factor` → `Locked { until }` becomes [`FactorOutcome::Locked { until }`],
///   `Throttled { retry_after }` becomes [`FactorOutcome::Throttled { retry_after }`],
/// - `prepare_factor` → `Locked { until }` becomes `Err(AuthnError::Locked { until })`,
///   `Throttled { retry_after }` becomes `Err(AuthnError::Throttled { retry_after })`,
///   `NotActive(status)` becomes `Err(AuthnError::NotActive(status))`.
///
/// Both call sites audit identically before reaching this point: the
/// `Failure` row was emitted by `enforce_account_status` itself.
///
/// The `Locked` variant carries only `until` (not the full
/// `EntityState`): `Locked` and `NotActive` map to distinct
/// `AuthnError` variants, so the suspended-state carrier is not
/// needed downstream.
#[derive(Debug)]
pub(super) enum AccountStatusEnforcement {
    /// Account is in good standing: proceed.
    Ok,
    /// Account is `Suspended`, or the failure counter locks it. Audit row
    /// already emitted.
    Locked {
        /// When the lockout ends, for a lockout derived from the counter or
        /// kept by a store as a `Suspended` state with
        /// [`StatusCause::Lockout`](crate::authn::types::StatusCause::Lockout);
        /// `None` for an indefinite one and for every other suspension,
        /// whose cause and end are not the caller's to learn here.
        until: Option<axess_clock::Until>,
    },
    /// Account is in some other non-login-allowing state
    /// (`Pending`, `Terminated`, `Archived`, `Candidate`, `Guest`).
    /// Audit row already emitted.
    NotActive(EntityState),
    /// Consecutive wrong guesses under this request's key have earned a
    /// delay that has not run (see [`Throttle`](crate::authn::types::Throttle)).
    /// Audit row already emitted. Checked after the lock, so a locked account
    /// answers `Locked` whatever its throttle says.
    Throttled {
        /// How long until a guess under the key runs again.
        retry_after: std::time::Duration,
    },
}

/// The end of a suspension that an answer to the caller may carry.
///
/// The end is shown for a lockout a store keeps as a state, and for nothing
/// else: an administrative hold, a pending verification or a closure answers
/// as an indefinite lockout does, so a step after a passed factor does not
/// say that an operator holds the account or until when. Every place that
/// answers [`FactorOutcome::Locked`] or [`AuthnError::Locked`] from a stored
/// account status reads the end here: the status read before a factor step,
/// the one read after a session is registered, the refusal of a passkey
/// ceremony and the status gate of an OAuth completion cannot differ.
pub(super) fn shown_suspension_end(status: &EntityState) -> Option<axess_clock::Until> {
    match status {
        EntityState::Suspended(detail)
            if detail.cause == crate::authn::types::StatusCause::Lockout =>
        {
            detail.until
        }
        _ => None,
    }
}

/// The row of an attempt against a locked account, at `kind` when it is known.
fn locked_attempt_row(
    user_id: &UserId,
    tenant_id: &TenantId,
    kind: Option<FactorKind>,
    session: crate::session::id::SessionKey,
) -> AuthEventBuilder {
    let row = AuthEventBuilder::locked(AuthEventType::FactorVerified)
        .attributed_to(user_id, tenant_id)
        .with_session(session);
    match kind {
        Some(kind) => row.with_factor(kind),
        None => row,
    }
}

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Re-check account status from the store and emit the audit
    /// row when the account is locked.
    ///
    /// The store is queried on every factor step rather than relying
    /// on session state: a session-based counter can be bypassed by
    /// the client starting a new session; the store-side counter
    /// cannot.
    ///
    /// Locked-account attempts MUST emit a `Failure` audit
    /// row. Without it, every attempt against a locked account
    /// vanishes from the audit log, losing visibility into the *most
    /// interesting* phase of an attack (the attacker confirming the
    /// username is valid by tripping the lockout).
    pub(super) async fn enforce_account_status(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        next_kind: Option<FactorKind>,
        session: &AuthSession,
    ) -> Result<AccountStatusEnforcement, AuthnError<I::Error>> {
        let status = self.current_account_status(user_id).await?;

        if status.is_suspended() {
            // The audit row is the same for every suspension; the end shown
            // to the caller is not.
            let until = shown_suspension_end(&status);
            self.record_locked_attempt_audit(
                user_id,
                tenant_id,
                next_kind,
                session.session_key().await,
            )
            .await?;
            return Ok(AccountStatusEnforcement::Locked { until });
        }
        if !status.allows_login() {
            self.record_not_active_attempt_audit(
                user_id,
                tenant_id,
                next_kind,
                session.session_key().await,
            )
            .await?;
            return Ok(AccountStatusEnforcement::NotActive(status));
        }
        // The counter is the lockout, whatever the store did with the
        // status. Checked here, before any verifier runs, so a locked
        // account answers `Locked` to a correct guess as to a wrong one.
        if let Some(lock) = self
            .derived_lockout_for(user_id, tenant_id, session)
            .await?
        {
            self.inner.metrics.auth_flow.account_locked();
            self.record_locked_attempt_audit(
                user_id,
                tenant_id,
                next_kind,
                session.session_key().await,
            )
            .await?;
            return Ok(AccountStatusEnforcement::Locked { until: lock.until });
        }
        // The throttle, after the lock: a guess inside its delay is refused
        // before anything is reserved or hashed, so a guesser pays the delay
        // and the account pays nothing.
        if let Some(retry_after) = self.throttle_for(user_id, tenant_id, session).await? {
            self.inner.metrics.factors.attempt_throttled();
            self.record_throttled_attempt_audit(user_id, tenant_id, next_kind, session)
                .await?;
            return Ok(AccountStatusEnforcement::Throttled { retry_after });
        }
        Ok(AccountStatusEnforcement::Ok)
    }

    /// The tenant's lockout policy as the pipeline applies it: the store's
    /// policy clamped into its bounds by
    /// [`LockoutPolicy::bounded`](crate::authn::types::LockoutPolicy::bounded),
    /// then, for a service built under a security profile, held at the
    /// profile's attempts and throttle delays or tighter.
    ///
    /// The policy's fields are public and a store builds one from its rows,
    /// so a value past a bound reaches here; the request is served under
    /// the clamped policy, which is at least as closed as the one asked
    /// for, and the fault is reported once per service at error level with
    /// the field and the bound, so the operator sees what the store holds.
    /// A value looser than the profile's, a store's `throttle: None`
    /// included, is served at the profile's value and reported once per
    /// service the same way, unless the setting was waived by name.
    pub(super) fn lockout_policy(
        &self,
        tenant_id: &TenantId,
    ) -> crate::authn::types::LockoutPolicy {
        let policy = self.inner.identity.lockout_policy_for_tenant(tenant_id);
        if let Err(fault) = policy.validate()
            && !self
                .inner
                .lockout_policy_fault_reported
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            tracing::error!(
                tenant = %tenant_id,
                %fault,
                "the tenant's lockout policy is past a bound; the bound is applied \
                 (reported once per service)"
            );
        }
        self.inner.held_lockout_policy(policy.bounded(), tenant_id)
    }

    /// The lockout the failure counter and the tenant's policy impose now,
    /// if any.
    ///
    /// The shared helper behind every gate that runs before a verifier:
    /// reads [`IdentityAuthnLog::failed_attempts`](crate::authn::store::IdentityAuthnLog::failed_attempts)
    /// and applies [`LockoutPolicy::derived_lockout`](crate::authn::types::LockoutPolicy::derived_lockout)
    /// at the injected clock's now. It runs the same store read for every
    /// caller, so a gate that finds no lockout costs what one that does.
    ///
    /// A counter that cannot be read follows the policy's
    /// [`CounterUnavailable`]: `Lock` refuses (the attempt would not have been
    /// counted either), `Allow` lets the attempt through.
    pub(super) async fn derived_lockout(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
    ) -> Result<Option<crate::authn::types::DerivedLockout>, AuthnError<I::Error>> {
        let policy = self.lockout_policy(tenant_id);
        let now = self.inner.clock.now();
        match self.inner.identity.failed_attempts(user_id, &policy).await {
            Ok((count, last)) => Ok(policy.derived_lockout(count, last, now)),
            Err(e) => {
                self.inner.metrics.factors.factor_counter_store_outage();
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    outage = "factor_counter_store",
                    on_counter_unavailable = ?policy.on_counter_unavailable,
                    "failed_attempts errored; lockout state unknown"
                );
                Ok(match policy.on_counter_unavailable {
                    CounterUnavailable::Lock => Some(crate::authn::types::DerivedLockout {
                        until: policy.lockout_until(now),
                    }),
                    CounterUnavailable::Allow => None,
                })
            }
        }
    }

    /// [`derived_lockout`](Self::derived_lockout) for a request: none when the
    /// session's device is one the account has used (see
    /// [`with_device_store`](super::AuthnServiceBuilder::with_device_store)),
    /// so the lock keeps every other origin out and not the owner's own.
    pub(super) async fn derived_lockout_for(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        session: &AuthSession,
    ) -> Result<Option<crate::authn::types::DerivedLockout>, AuthnError<I::Error>> {
        let lock = self.derived_lockout(user_id, tenant_id).await?;
        if lock.is_some() && self.on_known_device(user_id, tenant_id, session).await {
            return Ok(None);
        }
        Ok(lock)
    }

    /// Whether the session's device is one `user_id` has used: a `Seen` or
    /// `Trusted` row of the tenant owned by the user, in the store given to
    /// [`with_device_store`](super::AuthnServiceBuilder::with_device_store).
    /// Always `false` without one.
    pub(super) async fn on_known_device(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        session: &AuthSession,
    ) -> bool {
        #[cfg(feature = "device")]
        if let (Some(devices), Some(device)) =
            (&self.inner.known_devices, session.proven_device().await)
            && devices.is_known(tenant_id, &device, user_id).await
        {
            tracing::debug!(
                user_id = %user_id,
                "lockout: the session's device is one the account has used"
            );
            return true;
        }
        #[cfg(not(feature = "device"))]
        let _ = (user_id, tenant_id, session);
        false
    }

    /// Emit the `FactorVerified Failure` audit row for an
    /// attempt against a locked account.
    pub(super) async fn record_locked_attempt_audit(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        next_kind: Option<FactorKind>,
        session: crate::session::id::SessionKey,
    ) -> Result<(), AuthnError<I::Error>> {
        self.emit_audit(locked_attempt_row(user_id, tenant_id, next_kind, session))
            .await
    }

    /// Write the `FactorVerified Failure` row naming `not_active` for an
    /// attempt refused because the account is in a state that may not log in
    /// and is not suspended (a suspension writes the locked row).
    ///
    /// The check before the factor step and the status read after a session
    /// is registered both write this row, so the same state leaves the same
    /// row on either path.
    pub(super) async fn record_not_active_attempt_audit(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        next_kind: Option<FactorKind>,
        session: crate::session::id::SessionKey,
    ) -> Result<(), AuthnError<I::Error>> {
        let mut builder = AuthEventBuilder::failure(AuthEventType::FactorVerified)
            .attributed_to(user_id, tenant_id)
            .with_error(crate::authn::event::AuthFailureReason::NotActive)
            .with_session(session);
        if let Some(k) = next_kind {
            builder = builder.with_factor(k);
        }
        self.emit_audit(builder).await
    }

    /// Write the `FactorVerified Failure` audit row for a wrong credential,
    /// with the request's context.
    ///
    /// A failed write is logged with `user_id` context and the flow carries
    /// on ([`record_audit_carrying_on`](Self::record_audit_carrying_on)),
    /// because the counter has already moved and refusing now would be an
    /// answer an attacker can tell apart.
    async fn record_factor_failure_audit(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        current_kind: &FactorKind,
        session: &AuthSession,
    ) {
        if let Err(e) = self
            .record_audit_carrying_on(
                AuthEventBuilder::failure(AuthEventType::FactorVerified)
                    .attributed_to(user_id, tenant_id)
                    .with_factor(current_kind.clone())
                    .with_session(session.session_key().await),
            )
            .await
        {
            tracing::error!(
                user_id = %user_id,
                error = %e,
                "failed to record FactorVerified Failure audit event; \
                 SOC dashboards will be missing this attempt; the counter was already updated"
            );
        }
    }

    /// Record a factor-verification failure: counter increment, audit emit,
    /// lockout-policy verdict.
    ///
    /// Returns the [`FactorOutcome`] to bubble up: `Locked` once the lockout
    /// threshold is reached, with the end of the lockout where the policy
    /// gives it one, otherwise `InvalidCredential`.
    ///
    /// The counter moves BEFORE the audit row is written. The audit write
    /// is an await, and a request cancelled there (a client disconnect, a
    /// timeout) drops the future: were the increment after it, a guess the
    /// client abandoned would never be counted and an attacker could probe
    /// without limit by hanging up. A lost audit row is logged; a lost
    /// count is a brute-force window.
    ///
    /// Store errors on `record_failed_attempt` are NOT
    /// propagated as `Err(AuthnError::Store)`. Doing so would leak a
    /// distinct timing/error signature to the attacker (a Store-error
    /// response is measurably different from a normal
    /// `InvalidCredential`), letting them tell good usernames apart
    /// from bad ones AND letting them brute-force without ever
    /// incrementing the lockout counter. Instead we log and return
    /// `InvalidCredential`, or `Locked` under
    /// [`CounterUnavailable::Lock`](crate::authn::types::CounterUnavailable::Lock).
    /// Persistent counter outages should be
    /// monitored externally (metrics hook + log levels) and a
    /// circuit-breaker added at the application layer if needed.
    #[cfg(any(test, feature = "fido2"))]
    pub(super) async fn record_factor_failure(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        current_kind: &FactorKind,
        session: &AuthSession,
    ) -> Result<FactorOutcome, AuthnError<I::Error>> {
        self.record_factor_failure_after(None, user_id, tenant_id, current_kind, session)
            .await
    }

    /// [`record_factor_failure`](Self::record_factor_failure) for a check
    /// that reserved its guess first.
    ///
    /// `reserved` is the count [`reserve_guess`](Self::reserve_guess) took:
    /// the counter has already moved, so it is not moved again and the
    /// lockout verdict is taken from that count. `None` counts the failure
    /// now, as a check that reserved nothing does.
    pub(super) async fn record_factor_failure_after(
        &self,
        reserved: Option<u32>,
        user_id: &UserId,
        tenant_id: &TenantId,
        current_kind: &FactorKind,
        session: &AuthSession,
    ) -> Result<FactorOutcome, AuthnError<I::Error>> {
        self.inner.metrics.factors.factor_failure();

        let policy = self.lockout_policy(tenant_id);

        let counted = match reserved {
            Some(n) => Ok(n),
            None => {
                self.inner
                    .identity
                    .record_failed_attempt(user_id, &policy)
                    .await
            }
        };
        let count = match counted {
            Ok(n) => n,
            Err(e) => {
                // A counter-store outage is operationally distinct from the
                // user typing a wrong password, and the counter can fail
                // while the reads that got us here keep working: the
                // read-replica split puts reads on a replica and this write
                // on the primary. Tag the metric separately so operators can
                // alert on it without false-firing on every wrong password.
                self.inner.metrics.factors.factor_counter_store_outage();
                let verdict = match policy.on_counter_unavailable {
                    // Fail closed. The attempt counts as locked, so brute
                    // force stays bounded while the counter is dead. This
                    // leaks nothing about user existence: an unknown
                    // identifier never reaches here, having been rejected at
                    // `begin_login` with timing equalization.
                    CounterUnavailable::Lock => {
                        self.inner.metrics.auth_flow.account_locked();
                        FactorOutcome::Locked {
                            until: policy.lockout_until(self.inner.clock.now()),
                        }
                    }
                    // Fail open. Logins keep working and lockout is disabled
                    // until the counter comes back.
                    CounterUnavailable::Allow => FactorOutcome::InvalidCredential,
                };
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    outage = "factor_counter_store",
                    on_counter_unavailable = ?policy.on_counter_unavailable,
                    "record_failed_attempt errored; lockout counter not updated; \
                     monitor counter-store health"
                );
                // The throttle fails on its own terms: its delay keeps
                // building for this key while the lockout counter is down.
                self.record_throttled_guess(user_id, tenant_id).await;
                session.record_attempt_at(self.inner.clock.now()).await;
                self.record_factor_failure_audit(user_id, tenant_id, current_kind, session)
                    .await;
                return Ok(verdict);
            }
        };

        // The wrong guess earns this request's key its next delay. After the
        // counter, so the lock's count is never short of a guess the throttle
        // has seen.
        self.record_throttled_guess(user_id, tenant_id).await;

        // Update session state for UI feedback only; never used for
        // lockout decisions (those are store-authoritative).
        session.record_attempt_at(self.inner.clock.now()).await;

        self.record_factor_failure_audit(user_id, tenant_id, current_kind, session)
            .await;

        if count >= policy.effective_max_attempts() {
            self.inner.metrics.auth_flow.account_locked();
            // Surface the lockout window to the caller as `now +
            // policy.duration`, computed at the verdict that creates
            // the lockout (mirrors what production stores write into
            // the suspension row at the same moment). UIs avoid a
            // follow-up `enforce_account_status` round-trip to learn
            // the expiry.
            return Ok(FactorOutcome::Locked {
                until: policy.lockout_until(self.inner.clock.now()),
            });
        }
        Ok(FactorOutcome::InvalidCredential)
    }
}

mod reserve;
pub(super) use reserve::GuessSlot;
mod throttle;

#[cfg(test)]
mod tests;

/// The failure-counter increment for a factor row read from the store.
///
/// Email OTP and HOTP rows carry a failure counter and return the row with
/// one more failure recorded at `now`; every other kind has none and gives
/// `None`, so the caller falls back to the config it computed or stops.
fn recount_failure(existing: &FactorConfig, now: axess_clock::Timestamp) -> Option<FactorConfig> {
    match existing {
        FactorConfig::EmailOtp(otp) => Some(FactorConfig::EmailOtp(apply_email_otp_failure(otp))),
        FactorConfig::Hotp(otp) => Some(FactorConfig::Hotp(apply_hotp_failure(otp, now))),
        _ => None,
    }
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Atomically apply a `FailWithUpdate` factor-config increment
    /// against the user-scope row.
    ///
    /// Why this exists: when `verify_credential` returns
    /// `FailWithUpdate(updated_config)`, the failure counter must
    /// advance by exactly one regardless of how many concurrent wrong
    /// attempts are in flight. Naïve "load → mutate → save" loses
    /// updates: N parallel attempts all read N=k, all save N=k+1,
    /// the counter ends at k+1 instead of k+N: the brute-force
    /// limit is effectively bypassed.
    ///
    /// Strategy:
    /// 1. **Probe user-scope** before entering the CAS loop.
    ///    The `updated_config` we received was computed against
    ///    whatever scope `resolve_factor` returned: that may have
    ///    been tenant or system. Using it as the CAS
    ///    `prior_config` against a user-scope row would always lose
    ///    the first round (different bytes), then fall through to
    ///    the reload-and-save path which can silently overwrite a
    ///    concurrent user-scope write (admin reconfiguration, prior
    ///    failed attempt). Probing first lets us:
    ///    - plain-insert when no user-scope row exists (no race),
    ///    - CAS against an authoritative user-scope value otherwise.
    /// 2. **Bounded CAS loop**: on swap failure, reload the live
    ///    user-scope value, recompute the `next_config` increment
    ///    from that value via the per-`FactorKind` `apply_*_failure`
    ///    helpers, retry. After `MAX_FAIL_UPDATE_RETRIES` we give up
    ///    and log: better to under-count than to spin forever under
    ///    pathological contention.
    /// 3. **Missing-row fallback**: if a reload returns `None`
    ///    mid-loop (admin deleted the row), insert the failure record
    ///    only if the row is still absent, so a factor enrolled in the
    ///    meantime is never overwritten; the loop then reloads it.
    /// 4. **Wrong-kind bail-out**: if the reloaded row has a
    ///    different `FactorKind` (admin reconfigured the user
    ///    mid-flow), break without retry: the failure update no
    ///    longer makes sense.
    pub(super) async fn persist_fail_with_update(
        &self,
        user_scope: &AuthnScope,
        current_kind: FactorKind,
        updated_config: &FactorConfig,
    ) -> Result<(), AuthnError<I::Error>> {
        const MAX_FAIL_UPDATE_RETRIES: usize = 8;

        // One reading of the clock for every recompute below, so a CAS retry
        // sets the same lock the first attempt would have.
        let now = self.inner.clock.now();
        let initial_user_scope = self
            .inner
            .factors
            .load_factor(user_scope, current_kind.clone())
            .await
            .map_err(AuthnError::Store)?;

        let mut applied = false;
        // Set when the prior held is known not to be what the store has, so
        // the next round reads the row before it writes.
        let mut reload_first = false;
        let (mut prior_config, mut next_config) = if let Some(existing) = initial_user_scope {
            // Recompute the failure update against the live user-scope
            // value rather than the (possibly inherited) template that
            // initial verification used.
            let recomputed =
                recount_failure(&existing, now).unwrap_or_else(|| updated_config.clone());
            (existing, recomputed)
        } else {
            // No user-scope row yet. Insert only if still absent: of N
            // parallel first failures exactly one inserts. A loser
            // reloads the winner's row and takes the CAS loop below, so
            // every failure is counted.
            let inserted = self
                .inner
                .factors
                .insert_factor_if_absent(user_scope, updated_config.clone())
                .await
                .map_err(AuthnError::Store)?;
            if inserted {
                applied = true;
                (updated_config.clone(), updated_config.clone())
            } else {
                let reloaded = self
                    .inner
                    .factors
                    .load_factor(user_scope, current_kind.clone())
                    .await
                    .map_err(AuthnError::Store)?;
                match reloaded {
                    Some(existing) => {
                        let next = recount_failure(&existing, now)
                            .unwrap_or_else(|| updated_config.clone());
                        (existing, next)
                    }
                    // Row vanished between insert and reload (admin
                    // delete): the loop's missing-row fallback records it.
                    None => {
                        reload_first = true;
                        (updated_config.clone(), updated_config.clone())
                    }
                }
            }
        };

        for _ in 0..MAX_FAIL_UPDATE_RETRIES {
            if applied {
                break;
            }
            // CAS-loss here is operationally normal: a concurrent
            // verification incremented the same counter between our
            // load and our save. Reload + recompute the increment
            // against the new prior on the next loop iteration. Not a
            // security signal; only the post-success CAS in
            // `persist_pass_with_update` treats `Ok(false)` as replay.
            if !std::mem::take(&mut reload_first) {
                let swapped = self
                    .inner
                    .factors
                    .compare_and_save_factor(user_scope, &prior_config, next_config.clone())
                    .await
                    .map_err(AuthnError::Store)?;
                if swapped {
                    applied = true;
                    break;
                }
            }
            // CAS lost the race; reload and recompute the increment
            // from whatever the concurrent writer left behind.
            let reloaded = self
                .inner
                .factors
                .load_factor(user_scope, current_kind.clone())
                .await
                .map_err(AuthnError::Store)?;
            let Some(reloaded_config) = reloaded else {
                // No user-scope row exists at all; record the failure
                // with an insert that only lands on an absent row. A
                // factor enrolled since the read wins, and the next
                // round reloads it and counts the failure on top.
                match self
                    .inner
                    .factors
                    .insert_factor_if_absent(user_scope, updated_config.clone())
                    .await
                {
                    Ok(true) => {
                        applied = true;
                        break;
                    }
                    Ok(false) => {
                        // A factor was enrolled since the read: the prior held
                        // is not it, so the next round reads it first.
                        reload_first = true;
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "fallback insert on missing user-scope row \
                             failed; failure counter not persisted"
                        );
                        applied = true;
                        break;
                    }
                }
            };
            let Some(recounted) = recount_failure(&reloaded_config, now) else {
                // Different factor kind appeared under user_scope (race
                // with admin reconfiguration). Bail out without retry.
                break;
            };
            next_config = recounted;
            prior_config = reloaded_config;
        }

        if !applied {
            tracing::warn!("factor: failed to atomically increment failure counter after retries");
        }

        Ok(())
    }

    /// Persist a `PassWithUpdate` factor-config change to the user
    /// scope, using compare-and-swap when a user-scope row already
    /// exists so a concurrent verification cannot race past the
    /// replay-prevention counter.
    ///
    /// For TOTP this records the accepted step (replay prevention).
    /// For HOTP this advances the counter past the matched value.
    ///
    /// The updated config is always saved to the user scope, even
    /// when the original config was loaded from a tenant or global
    /// scope via fallback. This is intentional: per-user mutable
    /// state (TOTP `last_step`, HOTP counter) must be stored
    /// per-user, while the inherited template (secret, digits,
    /// period) remains at the higher scope.
    ///
    /// Returns `Ok(true)` on a successful save, `Ok(false)` when CAS
    /// loses the race (concurrent verification spent the same
    /// step/counter first; caller treats as a replay and rejects).
    pub(super) async fn persist_pass_with_update(
        &self,
        user_scope: &AuthnScope,
        verified: &FactorConfig,
        resolved_from: &AuthnScope,
        updated_config: FactorConfig,
    ) -> Result<bool, AuthnError<I::Error>> {
        // CAS-loss here is a **security signal**: a concurrent
        // verification spent the same TOTP step / HOTP counter first.
        // `Ok(false)` propagates up as replay-detected and the caller
        // rejects the credential. Distinct from the failure-counter CAS
        // in `persist_fail_with_update`, where `Ok(false)` means "retry."
        //
        // The expected value is the config the code was verified
        // against, never a fresh reload: a reload would hand a second
        // concurrent request the state the first one just saved.
        if resolved_from == user_scope {
            self.inner
                .factors
                .compare_and_save_factor(user_scope, verified, updated_config)
                .await
                .map_err(AuthnError::Store)
        } else {
            // Verified against an inherited template: there was no
            // user-scope row. Exactly one concurrent first write may
            // create it; the loser is a replay.
            self.inner
                .factors
                .insert_factor_if_absent(user_scope, updated_config)
                .await
                .map_err(AuthnError::Store)
        }
    }
}
