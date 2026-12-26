//! Ending, once the stores answer, a session a sign-out could not end.

use super::RequestAuthnService;
use super::revocation::Actor;
use crate::authn::error::AuthnError;
use crate::authn::ids::UserId;
use crate::authn::store::{FactorStore, IdentityStore};
use crate::session::UncheckedSession;
use crate::session::data::SessionData;
use crate::session::store::{RevocationError, SessionStore};

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// End the session a sign-out could not end
    /// ([`AuthnError::SessionNotEnded`]), when the session store and the
    /// registry answer again.
    ///
    /// The session is read from `store`, the one the session layer uses, for
    /// the user it belongs to, unless `session` names one. The registry is
    /// asked for the key the session has now, which a rotation since the
    /// sign-out may have changed. Its registry entry goes, with the
    /// administrator's for an impersonation, and its row, and a
    /// `SessionInvalidated` audit row is written for the user with `actor` as
    /// who acted: [`Actor::System`] for a person who signed themselves out.
    ///
    /// Answers `true` when the session was found and is over. `false` when
    /// neither the store nor the registry knows it: it has ended meanwhile,
    /// or, with no user named in `session`, it may have moved to another key,
    /// which no store finds without the user. Where that matters, end every
    /// session of the person who signed out
    /// ([`invalidate_user_sessions`](Self::invalidate_user_sessions)).
    ///
    /// # Errors
    ///
    /// [`AuthnError::ExternalService`] when the session store or the registry
    /// did not answer: the session may still be alive, so call again with the
    /// same `session`. The next call finds what this one left.
    /// `Store` when the audit write fails after the session was ended.
    pub async fn end_unchecked_session<S: SessionStore>(
        &self,
        store: &S,
        session: &UncheckedSession,
        actor: Actor<'_>,
    ) -> Result<bool, AuthnError<I::Error>> {
        let unanswered = |e: S::Error| AuthnError::ExternalService(e.to_string());
        let (row, found) = match store.load(&session.key).await {
            Ok(row) => {
                let found = row.is_some();
                (row, found)
            }
            // It serves nobody, and goes like any other.
            Err(e) if S::is_unreadable_row(&e) => (None, true),
            Err(e) => return Err(unanswered(e)),
        };
        let user = row.as_ref().and_then(user_of).or(session.user);
        let registry = user.zip(self.inner.registry.as_ref());
        let mut held = None;
        if let Some((user, registry)) = &registry {
            held = registry
                .current_key(user, &session.key)
                .await
                .map_err(registry_unanswered)?;
        }
        let ended = held.unwrap_or(session.key);
        // The impersonation is read where the session is now: a rotation
        // takes the row with it.
        let row = if ended == session.key {
            row
        } else {
            match store.load(&ended).await {
                Ok(moved) => moved.or(row),
                Err(e) if S::is_unreadable_row(&e) => row,
                Err(e) => return Err(unanswered(e)),
            }
        };

        // A step that fails ends the call, and the next call has to find the
        // session again: by the row under the key it was given, or by the
        // registry's record. So what it is found by goes last.
        if !found {
            store.delete(&session.key).await.map_err(unanswered)?;
        }
        if let Some((user, registry)) = &registry {
            let signed_in = row.as_ref().and_then(|row| row.auth_state.signed_in());
            if let Some(by) = signed_in.and_then(|s| s.impersonator) {
                registry
                    .invalidate_session(&by.admin, &by.registry_anchor(user))
                    .await
                    .map_err(registry_unanswered)?;
            }
        }
        if ended != session.key {
            store.delete(&ended).await.map_err(unanswered)?;
        }
        if let (Some((user, registry)), Some(current)) = (&registry, &held) {
            registry
                .invalidate_session(user, current)
                .await
                .map_err(registry_unanswered)?;
        }
        if found {
            store.delete(&session.key).await.map_err(unanswered)?;
        }
        if held.is_none() && !found {
            return Ok(false);
        }
        if let Some(user) = &user {
            self.audit_invalidation(user, Some(&ended), actor).await?;
        }
        Ok(true)
    }
}

/// The user `row` is signed in as.
fn user_of(row: &SessionData) -> Option<UserId> {
    row.auth_state.signed_in().map(|s| *s.user_id)
}

/// A registry that did not answer.
fn registry_unanswered<E>(error: RevocationError) -> AuthnError<E>
where
    E: std::error::Error + Send + Sync + 'static,
{
    AuthnError::ExternalService(error.to_string())
}

#[cfg(test)]
mod tests;
