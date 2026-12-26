//! The logout of the current session.

use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType},
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;

impl<I, F> crate::authn::service::RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Log out the current session: clear it and invalidate it in the registry.
    ///
    /// Only this session ends. The user's other sessions (another browser, a
    /// phone) stay signed in; use
    /// [`invalidate_user_sessions`](crate::authn::service::RequestAuthnService::invalidate_user_sessions)
    /// to end all of them. The registry entry ended is the one the registry
    /// holds for the session ([`ReadOnlySession::registered_key`](crate::session::ReadOnlySession::registered_key)), also after
    /// a rotation earlier in the same request. A session that another request
    /// rotated meanwhile ends with its entry; the two cases in which it does
    /// not are those of [`AuthSession::clear`].
    ///
    /// The session is cleared and its id rotated **whatever the audit store
    /// does**: the session is cleared, its registry entry is dropped, and
    /// only then is the audit event written, so a caller that gives up on a
    /// slow registry or audit store (a timeout, a client that hangs up) has
    /// still logged the user out. When the audit write fails the call returns
    /// the store error so the failure is not hidden, but the user is logged
    /// out: a degraded audit store never leaves a session authenticated.
    ///
    /// A session on which a login or a signup has only begun becomes a guest's
    /// too. No audit event is written then, and nothing is counted: nobody was
    /// signed in, and the person the login names has proved nothing.
    ///
    /// # Errors
    ///
    /// [`AuthnError::SessionNotEnded`] on a session that could not be checked
    /// ([`ReadOnlySession::is_unverified`](crate::session::ReadOnlySession::is_unverified)):
    /// whose it is is not known, so neither its row nor its registry entry
    /// ends, and no audit event is written. The response takes the cookie from
    /// the browser, and the error names the session, to be ended with
    /// [`end_unchecked_session`](Self::end_unchecked_session) once the stores
    /// answer.
    ///
    /// [`AuthnError::BoundSessionNotEnded`] on a request that presented a
    /// session bound to a device key without the proof of the key
    /// ([`ReadOnlySession::missing_key_proof`](crate::session::ReadOnlySession::missing_key_proof)):
    /// nothing ends and nothing changes, the browser's cookies included, and
    /// no audit event is written. The call ends the session on a request that
    /// carries the proof.
    ///
    /// Every other error means that the session ended.
    #[tracing::instrument(skip(self, session))]
    pub async fn logout(&self, session: &AuthSession) -> Result<(), AuthnError<I::Error>> {
        if let Some(unended) = session.give_up_unverified().await {
            tracing::warn!(
                session = %unended.key.prefix(),
                "logout: the session could not be checked, so it is not ended; its cookie is \
                 taken from the browser"
            );
            return Err(AuthnError::SessionNotEnded(unended));
        }
        let Some(user_id) = session.pending_user_id().await else {
            // A guest in the place of a bound session: `reset` would give
            // the browser a guest's cookie for the session's, which the
            // server would still hold.
            if session.missing_key_proof().await.is_some() {
                tracing::debug!("logout: no proof of the session's device key; nothing is ended");
                return Err(AuthnError::BoundSessionNotEnded);
            }
            // `reset` also cycles the session id, which prevents session
            // fixation after logout.
            session.reset().await;
            return Ok(());
        };
        // Who is signed in, and not only named by a login that has not
        // finished: nobody has proved to be that person.
        let signed_in = session
            .signed_in_user()
            .await
            .zip(session.signed_in_tenant().await);
        // The key the registry holds the session under, which a rotation
        // earlier in this request has not moved yet: the session's own key
        // may name no entry at all. It is the entry this logout ends. The
        // audit row names the key the session was under when it ended, as a
        // kick's row does, which another request may have moved it to.
        let held = session.registered_key().await;
        let mut ended = held;
        self.name_registry(session).await;
        let mut entries = session.entries(|known| known.all()).await;
        // Cleared before anything is awaited that a store can keep waiting:
        // the registry here, the audit write below. A handler that a timeout
        // drops there has signed the person out, and the finish ends the
        // entries that are left.
        session.reset().await;
        if let Some(reg) = &self.inner.registry {
            if !entries.contains(&(user_id, held)) {
                entries.push((user_id, held));
            }
            for entry in entries {
                let under = self.end_entry(reg.as_ref(), session, entry, "logout").await;
                if entry == (user_id, held) {
                    ended = under.unwrap_or(held);
                }
            }
        }
        let Some((user_id, tenant_id)) = signed_in else {
            return Ok(());
        };
        self.inner.metrics.session.session_invalidated();

        self.emit_audit(
            AuthEventBuilder::success(AuthEventType::LogoutAttempt)
                .attributed_to(&user_id, &tenant_id)
                .with_session(ended),
        )
        .await
    }
}
