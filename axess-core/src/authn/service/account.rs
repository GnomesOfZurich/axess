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
use crate::authn::service::outcomes::FactorOutcome;
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType},
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;
use crate::session::store::note_revocation;
use std::ops::ControlFlow;

impl<I, F> crate::authn::service::AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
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
    pub(crate) async fn revoke_refresh_tokens(
        &self,
        user_id: &crate::authn::ids::UserId,
    ) -> Result<(), AuthnError<I::Error>> {
        let Some(revoker) = &self.inner.refresh_revoker else {
            return Ok(());
        };
        revoker.revoke_user_tokens(user_id).await.map_err(|e| {
            tracing::error!(
                user_id = %user_id,
                error = %e,
                "could not revoke the user's refresh tokens"
            );
            AuthnError::ExternalService("refresh token revocation failed".to_string())
        })
    }

    /// Undo an authentication whose audit row could not be written.
    ///
    /// The flow fails when the audit store is down, but by then the session
    /// is already authenticated and registered. Returning the error alone
    /// would leave a live session behind a failed login, so end it: drop the
    /// registry entry and wipe the session state. The entry dropped is the
    /// one the registry holds ([`ReadOnlySession::registered_key`]): after a
    /// step-up under a layer that moves the entry itself, the session's own
    /// key names none until the layer's move.
    pub(crate) async fn end_session_after_audit_failure(
        &self,
        user_id: &crate::authn::ids::UserId,
        session: &AuthSession,
    ) {
        if let Some(reg) = &self.inner.registry {
            let held = session.registered_key().await;
            note_revocation(
                reg.invalidate_session(user_id, &held).await,
                "refusing a login step",
            );
        }
        session.clear().await;
    }

    /// Invalidate each of `victims`, oldest first.
    async fn evict_sessions(
        &self,
        reg: &dyn crate::session::store::SessionRegistryHandle,
        user_id: &crate::authn::ids::UserId,
        victims: &[crate::session::id::SessionKey],
    ) {
        for old_sid in victims {
            note_revocation(
                reg.invalidate_session(user_id, old_sid).await,
                "refusing a login step",
            );
            tracing::info!(
                user_id = %user_id,
                evicted_session = %old_sid.prefix(),
                "concurrent session limit reached; evicting oldest session"
            );
            self.inner.metrics.session.session_invalidated();
        }
    }

    /// Re-read the account status after the session is registered.
    ///
    /// A status that no longer allows login revokes the session's registry
    /// entry, clears it and answers as the check before the factor step
    /// answers the same state, with the same row: a suspension counts the
    /// lock, writes the locked row and breaks with [`FactorOutcome::Locked`];
    /// any other state that may not log in writes the failed `FactorVerified`
    /// row naming `not_active` and is [`AuthnError::NotActive`]. A
    /// status-read failure revokes and clears too, and is an error (fail
    /// closed). The entry revoked is the one the registry holds
    /// ([`ReadOnlySession::registered_key`]); the rows name the session's own
    /// key.
    async fn recheck_status_after_register(
        &self,
        reg: &dyn crate::session::store::SessionRegistryHandle,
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
        let held = session.registered_key().await;
        let own = session.session_key().await;
        match self.current_account_status(user_id).await {
            Ok(status) if !status.allows_login() => {
                tracing::warn!(
                    user_id = %user_id,
                    status = ?status,
                    "account status flipped to non-loginable mid-flow; \
                     revoking just-registered session and refusing authentication"
                );
                note_revocation(
                    reg.invalidate_session(user_id, &held).await,
                    "refusing a login step",
                );
                // Wipe the in-memory session state so the response cookie
                // does not ship a Set-Cookie for an authenticated session.
                session.clear().await;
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
                note_revocation(
                    reg.invalidate_session(user_id, &held).await,
                    "refusing a login step",
                );
                session.clear().await;
                return Err(e);
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Register a session a login has just signed in: enforce the
    /// concurrent session limit, register the session's key, note it on
    /// the session, and trim again. A refusal clears the session and is
    /// [`AuthnError::NoFlow`]; a registry that cannot list the user's
    /// sessions under the limit refuses the login.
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
        // Enforce concurrent session limit: evict oldest sessions.
        if let Some(max) = self.inner.max_sessions_per_user {
            // A registry that cannot list the sessions cannot enforce the
            // cap, so the login is refused rather than counted as none.
            let Ok(active) = reg.held_sessions(user_id).await else {
                tracing::error!(
                    user_id = %user_id,
                    "session registry could not list the user's sessions; \
                     clearing session and refusing authentication under the \
                     concurrent session limit"
                );
                session.clear().await;
                return Err(AuthnError::NoFlow);
            };
            let victims = victims_before_register(&active, &sid, max);
            self.evict_sessions(reg, user_id, &victims).await;
        }
        // Register-failure must clear the session and refuse
        // authentication. Without this, the just-set Authenticated state
        // would ride out as a cookie that `invalidate_user` cannot reach.
        if !reg.register(user_id, &sid, admission).await {
            tracing::error!(
                user_id = %user_id,
                "complete_factor_step register failed; clearing session and \
                 refusing authentication"
            );
            session.clear().await;
            return Err(AuthnError::NoFlow);
        }
        self.note_registration(reg, session, user_id, sid).await;

        // Trim again now that this session is registered. The count above
        // and the register are separate registry calls, so parallel logins
        // can each see room and together leave the user above the cap.
        // Every one of them keeps the NEWEST `max` registrations and
        // evicts the rest, itself included, so they all pick the same
        // survivors: the set converges on the cap and the logins that
        // lost the race fail rather than report success with a session
        // a peer has already revoked. (Evicting "everyone but me" would make
        // two parallel logins at a cap of one revoke each other.)
        if let Some(max) = self.inner.max_sessions_per_user {
            let Ok(active) = reg.held_sessions(user_id).await else {
                tracing::error!(
                    user_id = %user_id,
                    "session registry could not list the user's sessions after \
                     registering; revoking this session and refusing authentication \
                     under the concurrent session limit"
                );
                note_revocation(
                    reg.invalidate_session(user_id, &sid).await,
                    "refusing a login step",
                );
                session.clear().await;
                return Err(AuthnError::NoFlow);
            };
            let victims = victims_after_register(&active, max);
            self.evict_sessions(reg, user_id, victims).await;
            if victims.contains(&sid) {
                tracing::warn!(
                    user_id = %user_id,
                    "concurrent session limit: this login lost the race for the \
                     last slot; clearing session and refusing authentication"
                );
                session.clear().await;
                return Err(AuthnError::NoFlow);
            }
        }
        Ok(())
    }

    /// Make a just-signed-in session reachable by the eviction path.
    ///
    /// What the registry is to hold is decided first
    /// ([`registration_for`]): a login registers the session under the
    /// limit; a completed step-up of a session the registry already holds
    /// registers nothing (the layer moves its entry, or it is moved here
    /// when no layer does). Then the account status is read again. Breaks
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
        if let Some(reg) = &self.inner.registry {
            match registration_for(user_id, session).await {
                Registration::Login => self.register_login(reg.as_ref(), user_id, session).await?,
                Registration::LayerMoves => {}
                Registration::MoveNow { from } => {
                    self.move_entry_now(reg.as_ref(), user_id, &from, session)
                        .await?;
                }
            }

            // The credentials the login began against must still be the
            // credentials now. A password reset that landed after the
            // password was verified invalidates the user's registered
            // sessions, but this one was not registered yet, so it would
            // survive; checked here, after registering, a reset either
            // sees this session (and invalidates it) or is seen by this check.
            match self.flow_still_current(session, user_id, tenant_id).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(
                        user_id = %user_id,
                        "credentials changed while the login was in flight; \
                         revoking just-registered session and refusing authentication"
                    );
                    note_revocation(
                        reg.invalidate_session(user_id, &session.registered_key().await)
                            .await,
                        "refusing a login step",
                    );
                    session.clear().await;
                    return Err(AuthnError::NoFlow);
                }
                Err(e) => {
                    note_revocation(
                        reg.invalidate_session(user_id, &session.registered_key().await)
                            .await,
                        "refusing a login step",
                    );
                    session.clear().await;
                    return Err(e);
                }
            }

            if let ControlFlow::Break(outcome) = self
                .recheck_status_after_register(reg.as_ref(), user_id, tenant_id, session)
                .await?
            {
                return Ok(ControlFlow::Break(outcome));
            }
        } else {
            // No registry: nothing could have invalidated this session, but
            // the credentials it was verified against still must be current.
            // The session is already Authenticated here, so a store error
            // clears it too: returning early would leave it authenticated
            // behind the error.
            match self.flow_still_current(session, user_id, tenant_id).await {
                Ok(true) => {}
                Ok(false) => {
                    session.clear().await;
                    return Err(AuthnError::NoFlow);
                }
                Err(e) => {
                    session.clear().await;
                    return Err(e);
                }
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Shared post-factor-success logic: check if all factors are complete,
    /// and if so, reset the failed-attempt counter, register in the session
    /// registry, and emit an Authenticated audit event.
    ///
    /// Returns `FactorOutcome::Authenticated` or `FactorOutcome::FactorRequired(next)`.
    pub(crate) async fn complete_factor_step(
        &self,
        user_id: &crate::authn::ids::UserId,
        tenant_id: &crate::authn::ids::TenantId,
        session: &AuthSession,
    ) -> Result<FactorOutcome, AuthnError<I::Error>> {
        let new_state = session.auth_state().await;
        if new_state.is_authenticated() {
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
            if let Err(e) = self.emit_audit(event_builder).await {
                self.end_session_after_audit_failure(user_id, session).await;
                return Err(e);
            }

            // Record last login time for compliance/audit.
            if let Err(e) = self
                .inner
                .identity
                .record_last_login(user_id, self.inner.clock.now())
                .await
            {
                tracing::error!(error = %e, "failed to record last login");
            }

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

        Ok(next_kind.map_or(FactorOutcome::Authenticated, FactorOutcome::FactorRequired))
    }
}

/// What the registry is to hold for a session that has just become signed
/// in.
enum Registration {
    /// A login: enforce the session limit and register the session's key.
    Login,
    /// The registry holds this session of this user under another key and
    /// the layer moves it: nothing to register.
    LayerMoves,
    /// The same, and no layer moves it: move it now.
    MoveNow {
        from: crate::session::id::SessionKey,
    },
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
    match session.registered().await {
        Some((holder, from)) if holder == *user_id && from != own => {
            if session.layer_moves_registry().await {
                Registration::LayerMoves
            } else {
                Registration::MoveNow { from }
            }
        }
        _ => Registration::Login,
    }
}

/// The sessions to evict to make room for `sid` under a cap of `max`:
/// the oldest of the OTHERS, enough that the others plus `sid` fit.
///
/// `sid` may already be registered (a re-run of the completing step), and
/// is then not counted twice: counting it as an existing session as well
/// as the incoming one evicted one session too many.
pub(super) fn victims_before_register(
    active: &[crate::session::id::SessionKey],
    sid: &crate::session::id::SessionKey,
    max: usize,
) -> Vec<crate::session::id::SessionKey> {
    let others: Vec<_> = active.iter().filter(|s| *s != sid).copied().collect();
    let to_evict = (others.len() + 1).saturating_sub(max).min(others.len());
    others[..to_evict].to_vec()
}

/// The sessions to evict once `active` (oldest first) includes the new
/// login: everything but the newest `max`, the new login itself included
/// if it is not among them.
pub(super) fn victims_after_register(
    active: &[crate::session::id::SessionKey],
    max: usize,
) -> &[crate::session::id::SessionKey] {
    &active[..active.len().saturating_sub(max)]
}

#[cfg(test)]
mod eviction_tests {
    use super::*;
    use crate::session::id::{SessionId, SessionKey};

    fn ids(n: u64) -> Vec<SessionKey> {
        let rng = crate::testing::MockRng::new(n);
        (0..6)
            .map(|_| SessionKey::of(&SessionId::new(&rng)))
            .collect()
    }

    #[test]
    fn an_already_registered_sid_is_not_counted_twice() {
        let s = ids(3);
        let (a, b, mine) = (s[0], s[1], s[2]);
        // a, mine registered; cap 2: nobody needs to go.
        assert!(victims_before_register(&[a, mine], &mine, 2).is_empty());
        // a, b, mine registered; cap 2: only the oldest of the others.
        assert_eq!(victims_before_register(&[a, b, mine], &mine, 2), vec![a]);
    }

    #[test]
    fn the_trim_after_register_keeps_the_newest_max_whoever_they_are() {
        let s = ids(4);
        let (mine, rival) = (s[0], s[1]);
        // The rival registered after this login: this login is the surplus.
        assert_eq!(victims_after_register(&[mine, rival], 1), &[mine]);
        assert!(victims_after_register(&[rival, mine], 1).contains(&rival));
        assert!(victims_after_register(&[mine], 1).is_empty());
    }
}
