//! Account management, split into orthogonal sub-modules per concern:
//!
//! - `signup`: `begin_signup` + `complete_signup`.
//! - `admin`: `suspend_user`, `activate_user` and `delete_user`, each with
//!   an `_across_tenants` form for the platform operator.
//! - `impersonation`: `begin_impersonation` + `_across_tenants`,
//!   `end_impersonation`.
//! - `password_reset`: `begin_password_reset`,
//!   `complete_password_reset`, and the cross-tenant rail.
//!
//! Split from the previous monolithic `account.rs` (1067 lines) into
//! these submodules. Each submodule contributes its own
//! `impl<I, F> AuthnService<I, F>` block. Rust allows
//! multiple impl blocks on the same type, so the public method surface
//! is byte-identical to before the split.
//!
//! This `mod.rs` itself only carries the **internal helper**
//! [`RequestAuthnService::complete_factor_step`] that supports the
//! multi-factor login path. Scope resolution moved into the store
//! trait ([`FactorStore::resolve_factor`]); the service layer calls
//! it directly instead of wrapping it.

mod admin;
mod impersonation;
mod password_reset;
mod signup;

pub use signup::SIGNUP_SESSION_NOT_REGISTERED_REASON;

use crate::authn::service::RequestAuthnService;

use crate::authn::service::detached::answer_in_time;
use crate::authn::service::outcomes::FactorOutcome;
use crate::authn::service::pending_entries::PendingEntries;
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType},
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;
use crate::session::layer::handle::SettledBy;
use std::ops::ControlFlow;

impl<I, F> crate::authn::service::AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Tell the store that `user_id` logged in now. The login stands already,
    /// so a store that fails is logged.
    pub(crate) async fn note_last_login(&self, user_id: &crate::authn::ids::UserId) {
        let now = self.inner.clock.now();
        if let Err(e) = self.inner.identity.record_last_login(user_id, now).await {
            tracing::error!(error = %e, "failed to record last login");
        }
    }

    /// The admission of a session whose checks ran at `checked_at`, read
    /// from the injected clock, for a registration made now: the registry
    /// refuses it when the user's sessions were ended since.
    pub(crate) fn admitted_since(
        &self,
        checked_at: axess_clock::Timestamp,
    ) -> crate::session::store::Admission {
        crate::session::store::Admission::since(checked_at, self.inner.clock.now())
    }
}

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The user's account status as of the injected clock's now.
    ///
    /// Reads the store's status and applies
    /// [`EntityState::effective_at`](crate::authn::types::EntityState::effective_at),
    /// so a suspension whose `until` has passed no longer blocks, and no
    /// store has to run a job to lift it. Every login-time status decision
    /// goes through here rather than calling the store directly.
    pub(crate) async fn current_account_status(
        &self,
        user_id: &crate::authn::ids::UserId,
    ) -> Result<crate::authn::types::EntityState, AuthnError<I::Error>> {
        let status = self
            .inner
            .identity
            .account_status(user_id)
            .await
            .map_err(AuthnError::Store)?;
        Ok(status.effective_at(self.inner.clock.now()))
    }

    /// Refuse unless the tenant is loaded and active, the reading every login
    /// gives a tenant: its status as of the injected clock's now, so a timed
    /// suspension that has lapsed no longer blocks. A tenant that does not
    /// load refuses (fail closed) as [`AuthnError::UnknownTenant`]; one that
    /// loads in another state as [`AuthnError::NotActive`]; a store failure
    /// as [`AuthnError::Store`]. Only the last is not a statement about the
    /// tenant, so a caller that audits the refusal skips it for `Store`.
    pub(crate) async fn require_active_tenant(
        &self,
        tenant_id: &crate::authn::ids::TenantId,
    ) -> Result<(), AuthnError<I::Error>> {
        let tenant = self
            .inner
            .identity
            .get_tenant(tenant_id)
            .await
            .map_err(AuthnError::Store)?;
        match tenant.map(|t| t.status.effective_at(self.inner.clock.now())) {
            Some(status) if status.allows_login() => Ok(()),
            Some(status) => Err(AuthnError::NotActive(status)),
            None => Err(AuthnError::UnknownTenant),
        }
    }

    /// Revoke every refresh token of `user_id` when a refresh store was
    /// attached with
    /// [`with_refresh_store`](crate::authn::service::AuthnServiceBuilder::with_refresh_store);
    /// a no-op otherwise.
    ///
    /// An ending of the user's sessions revokes twice: before the sessions
    /// end ([`revoke_refresh_tokens_early`](Self::revoke_refresh_tokens_early)),
    /// and after, because a request in flight may have been issued a token
    /// in between, while its session still stood.
    ///
    /// A store that does not answer in time ([`answer_in_time`]) has failed: the
    /// sessions, which end after the first of the two, do not wait for it.
    pub(crate) async fn revoke_refresh_tokens(
        &self,
        user_id: &crate::authn::ids::UserId,
    ) -> Result<(), AuthnError<I::Error>> {
        let Some(revoker) = &self.inner.refresh_revoker else {
            return Ok(());
        };
        let revoking = revoker.revoke_user_tokens(user_id);
        let revoked = answer_in_time("the refresh token store", revoking).await?;
        revoked.map_err(|e| {
            tracing::error!(
                user_id = %user_id,
                error = %e,
                "could not revoke the user's refresh tokens"
            );
            AuthnError::ExternalService("refresh token revocation failed".to_string())
        })
    }

    /// The first of the two revocations of an ending, so that no token is
    /// left to refresh into a session once the sessions have ended. A
    /// failure is logged only: the second revokes whatever this one could
    /// not, and its answer is the one that counts.
    pub(crate) async fn revoke_refresh_tokens_early(&self, user_id: &crate::authn::ids::UserId) {
        if self.revoke_refresh_tokens(user_id).await.is_err() {
            tracing::warn!(
                user_id = %user_id,
                "the refresh tokens are revoked again once the sessions have ended"
            );
        }
    }

    /// Re-read the account status after the session is registered.
    ///
    /// A status that no longer allows login ends the login
    /// ([`refuse_login`](crate::authn::service::AuthnService::refuse_login)) and answers as the check before the factor step
    /// answers the same state, with the same row: a suspension counts the
    /// lock, writes the locked row and breaks with [`FactorOutcome::Locked`];
    /// any other state that may not log in writes the failed `FactorVerified`
    /// row naming `not_active` and is [`AuthnError::NotActive`]. A
    /// status-read failure ends the login too, and is an error (fail closed).
    /// The rows name the session's own key.
    async fn recheck_status_after_register(
        &self,
        user_id: &crate::authn::ids::UserId,
        tenant_id: &crate::authn::ids::TenantId,
        session: &AuthSession,
    ) -> Result<ControlFlow<FactorOutcome>, AuthnError<I::Error>> {
        // Re-read account status AFTER registering. Closes the
        // race where a concurrent `suspend_user` call lands its
        // status-update + `invalidate_user` between this function's
        // initial status check (in `verify_factor`) and the register
        // above; without this re-check, the just-registered session
        // would survive the suspension as if the suspend never happened.
        let own = session.session_key().await;
        match self.current_account_status(user_id).await {
            Ok(status) if !status.allows_login() => {
                tracing::warn!(
                    user_id = %user_id,
                    status = ?status,
                    "account status flipped to non-loginable mid-flow; \
                     revoking just-registered session and refusing authentication"
                );
                self.refuse_login(user_id, session).await;
                // The answer and the row the check before the step gives the
                // same state: a suspension is a lock, shown with the end of a
                // lockout only; any other state is `NotActive`.
                if status.is_suspended() {
                    self.inner.metrics.auth_flow.account_locked();
                    self.record_locked_attempt_audit(user_id, tenant_id, None, own)
                        .await?;
                    let until = super::factor_pipeline::shown_suspension_end(&status);
                    return Ok(ControlFlow::Break(FactorOutcome::Locked { until }));
                }
                self.record_not_active_attempt_audit(user_id, tenant_id, None, own)
                    .await?;
                return Err(AuthnError::NotActive(status));
            }
            Ok(_) => {}
            Err(e) => {
                // Fail closed on store error; better to force a re-auth
                // than risk leaving a session live across an
                // inconsistent suspension state.
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    "post-register status re-check failed; failing closed"
                );
                self.refuse_login(user_id, session).await;
                return Err(e);
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Register a session a login has just signed in. A refusal clears the
    /// session and is [`AuthnError::NoFlow`]; so is a registry that cannot list
    /// the user's sessions under a concurrent session limit, which is then
    /// refused rather than counted as none.
    ///
    /// The limit ends the user's sessions once this login stands
    /// ([`hold_to_limit`](AuthnService::hold_to_limit)): at the finish, or
    /// with no layer once its audit row is written.
    async fn register_login(
        &self,
        reg: &dyn crate::session::store::SessionRegistryHandle,
        user_id: &crate::authn::ids::UserId,
        session: &AuthSession,
    ) -> Result<(), AuthnError<I::Error>> {
        let sid = session.session_key().await;
        // The login's checks ran up to the factor that completed it; a
        // registry that ended the user's sessions since refuses it.
        let admission = match session.snapshot().await {
            Some(signed_in) => self.admitted_since(signed_in.authn_time),
            None => crate::session::store::Admission::immediate(),
        };
        let Ok(limit) = self.session_limit(reg, user_id, session).await else {
            self.leave_guest(session).await;
            return Err(AuthnError::NoFlow);
        };
        // Register-failure must clear the session and refuse
        // authentication. Without this, the just-set Authenticated state
        // would ride out as a cookie that `invalidate_user` cannot reach.
        if !self
            .register_entry(reg, session, user_id, sid, admission)
            .await
        {
            tracing::error!(
                user_id = %user_id,
                "complete_factor_step register failed; clearing session and \
                 refusing authentication"
            );
            self.refuse_login(user_id, session).await;
            return Err(AuthnError::NoFlow);
        }
        self.hold_to_limit(limit, session).await;
        Ok(())
    }

    /// Make a just-signed-in session reachable by the eviction path.
    ///
    /// What the registry is to hold is decided first
    /// ([`registration_for`]): a login registers the session under the
    /// limit; a completed step-up of a session the registry already holds
    /// registers nothing (the finish moves its entry, or it is moved here
    /// when no layer stands behind the session). Then the account status is read again. Breaks
    /// with [`FactorOutcome::Locked`] (session revoked and cleared) when the
    /// account was suspended in the meantime and is
    /// [`AuthnError::NotActive`] when it moved to another state that may not
    /// log in; a register failure or a status-read failure clears the
    /// session and is an error. With no registry configured only the
    /// credentials are checked again.
    async fn register_authenticated_session(
        &self,
        user_id: &crate::authn::ids::UserId,
        tenant_id: &crate::authn::ids::TenantId,
        session: &AuthSession,
    ) -> Result<ControlFlow<FactorOutcome>, AuthnError<I::Error>> {
        // Register in the session registry BEFORE any other store
        // calls. The session has already transitioned to Authenticated in
        // `advance_factor`; if the registry register is skipped because a
        // subsequent call errored out early, `invalidate_user` would have
        // no way to evict this session; it would be authenticated but
        // un-trackable. Register first so the session is always reachable
        // by the eviction path even if subsequent steps fail.
        //
        // Before that, claim the login: a request that does not get it must
        // not register, move an entry or make room under the limit.
        let stamp = self.claim_flow(session, user_id).await?;
        if let Some(reg) = &self.inner.registry {
            let registration = registration_for(user_id, session).await;
            match &registration {
                Registration::Login => {
                    self.register_login(reg.as_ref(), user_id, session).await?;
                }
                Registration::Held(from) => match session.settled_by().await {
                    SettledBy::LayerRegistry => {}
                    SettledBy::Finish => {
                        self.require_held(reg.as_ref(), user_id, from, session)
                            .await?;
                    }
                    SettledBy::Service => {
                        self.move_entry_now(reg.as_ref(), user_id, from, session)
                            .await?;
                    }
                },
            }
        }

        // The credentials the login began against must still be the
        // credentials now. A password reset that landed after the password
        // was verified invalidates the user's registered sessions, but this
        // one was not registered yet, so it would survive; checked here, after
        // registering, a reset either sees this session (and invalidates it)
        // or is seen by this check. The session is already Authenticated, so a
        // store error ends the login too.
        match self.flow_still_current(&stamp, user_id, tenant_id).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    user_id = %user_id,
                    "credentials changed while the login was in flight; \
                     refusing authentication"
                );
                self.refuse_login(user_id, session).await;
                return Err(AuthnError::NoFlow);
            }
            Err(e) => {
                self.refuse_login(user_id, session).await;
                return Err(e);
            }
        }

        if self.inner.registry.is_some()
            && let ControlFlow::Break(outcome) = self
                .recheck_status_after_register(user_id, tenant_id, session)
                .await?
        {
            return Ok(ControlFlow::Break(outcome));
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Shared post-factor-success logic: check if all factors are complete,
    /// and if so, reset the failed-attempt counter, register in the session
    /// registry, and emit an Authenticated audit event.
    ///
    /// Returns `FactorOutcome::Authenticated` or `FactorOutcome::FactorRequired(next)`,
    /// and [`AuthnError::NoFlow`] when the next step offers no factor.
    pub(crate) async fn complete_factor_step(
        &self,
        user_id: &crate::authn::ids::UserId,
        tenant_id: &crate::authn::ids::TenantId,
        session: &AuthSession,
    ) -> Result<FactorOutcome, AuthnError<I::Error>> {
        let mut owed = None;
        let done = self.complete_step(user_id, tenant_id, session, &mut owed);
        let done = done.await;
        if let Some(mut owed) = owed {
            owed.settle();
        }
        done
    }

    /// [`complete_factor_step`](Self::complete_factor_step), which settles
    /// what this owes: `owed` ends what the login registered and changed should
    /// the caller go away on the way.
    async fn complete_step(
        &self,
        user_id: &crate::authn::ids::UserId,
        tenant_id: &crate::authn::ids::TenantId,
        session: &AuthSession,
        owed: &mut Option<Box<PendingEntries>>,
    ) -> Result<FactorOutcome, AuthnError<I::Error>> {
        let new_state = session.auth_state().await;
        if new_state.is_authenticated() {
            *owed = self.owe_login(session, user_id).await;
            // Capture the verified-factor list off the new state so the
            // audit event records "which factors actually got us here";
            // distinguishes legitimate single-factor login (tenant
            // disabled TOTP) from a bypass attack that skipped a step.
            let factors_completed = match &new_state {
                crate::session::data::AuthState::Authenticated {
                    factors_completed, ..
                } => factors_completed.clone(),
                _ => Vec::new(),
            };

            if let ControlFlow::Break(outcome) = self
                .register_authenticated_session(user_id, tenant_id, session)
                .await?
            {
                return Ok(outcome);
            }
            let sid = session.session_key().await;

            // Reset the failed-attempt counter AFTER registry register
            // and AFTER the status re-check above. If this errors, the
            // session is already authenticated, registered, and tracked; log
            // the error and continue. Worst case the counter stays elevated;
            // the next successful login will reset it. The alternative (fail
            // the request) would leave behind an authenticated registered
            // session with no way to reach it through the response.
            if let Err(e) = self.inner.identity.reset_failed_attempts(user_id).await {
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    "failed to reset failed-attempt counter post-auth; \
                     proceeding (counter will reset on next successful login)"
                );
            }

            // The login is complete: the guesses that led here were right,
            // so the delay they earned goes. Cleared only now, because a
            // factor that passed says nothing about the guesses at a later
            // one.
            self.clear_throttle_for(user_id, tenant_id).await;

            let mut event_builder = AuthEventBuilder::success(AuthEventType::Authenticated)
                .attributed_to(user_id, tenant_id)
                .with_session(sid);
            for (kind, at) in &factors_completed {
                event_builder = event_builder.with_factors_completed(kind.clone(), *at);
            }
            session.sign_in_recording(sid).await;
            if let Err(e) = self.emit_audit(event_builder).await {
                self.refuse_login(user_id, session).await;
                return Err(e);
            }
            // Past its last refusal, the login is held to the session limit
            // where no layer does so at the finish.
            if !self
                .stands_under_limit(&sid, session, &[], owed.as_deref_mut())
                .await
            {
                self.refuse_login(user_id, session).await;
                return Err(AuthnError::NoFlow);
            }
            session.sign_in_recorded(sid).await;

            self.note_last_login(user_id).await;

            self.inner.metrics.auth_flow.auth_success();
            return Ok(FactorOutcome::Authenticated);
        }

        // More factors remain; return the next kind.
        let next_kind = match &new_state {
            crate::session::data::AuthState::Authenticating { remaining, .. } => remaining
                .first()
                .and_then(crate::authn::factor::FactorStep::primary)
                .cloned(),
            _ => None,
        };

        // A step that offers no factor can never be passed: the login ends
        // here, and is not answered as one that worked.
        next_kind
            .map(FactorOutcome::FactorRequired)
            .ok_or(AuthnError::NoFlow)
    }
}

/// What the registry is to hold for a session that has just become signed
/// in.
enum Registration {
    /// A login: register the session's key and hold the user to the limit.
    Login,
    /// The registry holds this session of this user under this other key: its
    /// entry moves, and nothing is registered.
    Held(crate::session::id::SessionKey),
}

/// Decide [`Registration`] before anything is registered: an entry of this
/// user under another key than the session's own is the same session (a
/// completed step-up, or a login again on a session already signed in as
/// the user), which is moved and not counted again; anything else is a
/// login.
async fn registration_for(
    user_id: &crate::authn::ids::UserId,
    session: &AuthSession,
) -> Registration {
    let own = session.session_key().await;
    match session.held_for(user_id).await {
        Some(from) if from != own => Registration::Held(from),
        _ => Registration::Login,
    }
}
