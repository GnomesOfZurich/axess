//! The registration of a session a provider login has just signed in.

use super::refusal::Refusal;
use crate::authn::service::AuthnService;
use crate::authn::{
    error::AuthnError,
    event::AuthFailureReason,
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;
use crate::session::layer::handle::SettledBy;

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Register the now-Authenticated session in
    /// the session registry, or clear the session and refuse.
    ///
    /// The register call MUST come before any other store call: the
    /// session has already been flipped to Authenticated; if we
    /// error out before register runs, `invalidate_user` would have
    /// no way to evict this session and it would be authenticated
    /// but un-trackable. Mirrors the ordering used by the
    /// core factor flow's `complete_factor_step`.
    ///
    /// On register failure the session is cleared so the
    /// user does not walk away with an Authenticated cookie that
    /// the registry never saw; the cookie would otherwise survive
    /// a `logout` (or `invalidate_user`) because the registry has
    /// no record of the session id.
    ///
    /// The login is held to the user's session limit as any other is
    /// ([`hold_to_limit`](AuthnService::hold_to_limit)), once it stands.
    pub(super) async fn register_oauth_session_or_clear(
        &self,
        user: &crate::authn::types::User,
        claims: &axess_factors::oauth::OAuthClaims,
        session: &AuthSession,
        sid: &crate::session::id::SessionKey,
    ) -> Result<(), Refusal<I::Error>> {
        // The registry did not take the login: nobody could end it.
        let unregistered =
            || Refusal::because(AuthFailureReason::SessionNotRegistered, AuthnError::NoFlow);
        let Some(reg) = &self.inner.registry else {
            // No registry: nothing was registered, so nothing to revoke, but the
            // account-status gate still applies. Without it a suspended or
            // disabled user completes an OAuth login whenever no registry is
            // configured.
            return self.refuse_unless_active(user, claims, session).await;
        };

        let Ok(limit) = self.session_limit(reg.as_ref(), &user.id, session).await else {
            self.leave_guest(session).await;
            return Err(unregistered());
        };
        let replaced = session.held_for(&user.id).await.filter(|held| held != sid);
        // The login's checks ran up to the moment it was authenticated; a
        // registry that ended the user's sessions since refuses it.
        let admission = match session.snapshot().await {
            Some(signed_in) => self.admitted_since(signed_in.authn_time),
            None => crate::session::store::Admission::immediate(),
        };
        if !self
            .register_entry(reg.as_ref(), session, &user.id, *sid, admission)
            .await
        {
            tracing::error!(
                user_id = %user.id,
                tenant_id = %user.tenant_id,
                provider = %super::super::super::logged_provider_name(&claims.provider),
                "complete_oauth_login register failed; clearing session and refusing"
            );
            self.refuse_login(&user.id, session).await;
            return Err(unregistered());
        }
        // The entry the session had for this user before is the finish's to
        // remove; with no layer there is none, and it goes here.
        if let Some(replaced) = replaced
            && session.settled_by().await == SettledBy::Service
        {
            let entry = (user.id, replaced);
            self.end_entry(reg.as_ref(), session, entry, "replacing a session's entry")
                .await;
        }
        self.hold_to_limit(limit, session).await;

        // Re-read account status AFTER registering so a concurrent
        // `suspend_user` that fired `invalidate_user` between the
        // application's claims-resolver and this point can't survive
        // as an Authenticated OAuth session. Without this check, an
        // invalidate that ran when no session was registered yet
        // would be effectively undone by a subsequent register.
        self.refuse_unless_active(user, claims, session).await
    }

    /// The account-status gate of an OAuth completion: read the status,
    /// `effective_at(now)` so a timed suspension whose `until` has passed
    /// ends (the reading every login-time status decision uses), and refuse
    /// when it does not allow login. A refusal ends the login, with the entry
    /// it has in the registry. A store error fails closed the same way.
    async fn refuse_unless_active(
        &self,
        user: &crate::authn::types::User,
        claims: &axess_factors::oauth::OAuthClaims,
        session: &AuthSession,
    ) -> Result<(), Refusal<I::Error>> {
        let status = self
            .inner
            .identity
            .account_status(&user.id)
            .await
            .map(|status| status.effective_at(self.inner.clock.now()));
        match status {
            Ok(status) if !status.allows_login() => {
                tracing::warn!(
                    user_id = %user.id,
                    tenant_id = %user.tenant_id,
                    provider = %super::super::super::logged_provider_name(&claims.provider),
                    status = ?status,
                    "OAuth completion: account status does not allow login; refusing"
                );
                self.refuse_login(&user.id, session).await;
                self.inner.metrics.auth_flow.account_locked();
                let refused = if status.is_suspended() {
                    AuthnError::Locked {
                        until: crate::authn::service::factor_pipeline::shown_suspension_end(
                            &status,
                        ),
                    }
                } else {
                    AuthnError::NotActive(status)
                };
                Err(Refusal::because(AuthFailureReason::NotActive, refused))
            }
            Ok(_) => Ok(()),
            Err(e) => {
                tracing::warn!(
                    user_id = %user.id,
                    error = %e,
                    "OAuth status check failed; failing closed"
                );
                self.refuse_login(&user.id, session).await;
                Err(AuthnError::Store(e).into())
            }
        }
    }
}
