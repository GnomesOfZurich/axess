//! Rotating a signed-in session to a new key with its registry entry in
//! step.

use super::{AuthnService, RequestAuthnService};
use crate::authn::{
    error::AuthnError,
    ids::UserId,
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;
use crate::session::id::SessionKey;
use crate::session::layer::SessionEndReason;
use crate::session::layer::handle::SettledBy;
use crate::session::layer::lifecycle::Entry;
use crate::session::store::{
    Admission, MoveOutcome, SessionLiveness, SessionRegistryHandle, note_revocation,
};

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Rotate the key of a signed-in session, one in a step-up included, with
    /// its registry entry in step. Use it at the privilege boundaries
    /// [`AuthSession::regenerate`] documents (factor added, password
    /// changed, tenant switched).
    ///
    /// - A session nobody is signed in on, or a service without a registry: the
    ///   key rotates and nothing else happens.
    /// - Behind a session layer: the key rotates and this method writes
    ///   nothing to the registry. The layer moves the entry, in one step,
    ///   after the session's row has moved, and ends a session the registry
    ///   no longer holds, with its audit record. A layer built with a registry
    ///   uses its own, and one built without uses this service's. In the
    ///   second case the registry is asked for the session here first, since
    ///   nothing asked it when the session was loaded: one it no longer holds
    ///   is ended, and one that another request of the session moved is left to
    ///   that request. Either way the call returns [`AuthnError::NoFlow`].
    /// - A session no layer stands behind: the registry moves the entry from
    ///   [`ReadOnlySession::registered_key`](crate::session::ReadOnlySession::registered_key)
    ///   to the new key in one call. A session the registry no longer holds,
    ///   or cannot move (full, or erring), is ended, with its record in this
    ///   service's own sink, and the call returns [`AuthnError::NoFlow`].
    ///
    /// The registry holds the key it held before until the response is
    /// written: a registry call later in the same handler names the session
    /// by [`ReadOnlySession::registered_key`](crate::session::ReadOnlySession::registered_key).
    ///
    /// # Example
    ///
    /// The session of this example stands behind no layer, so the registry
    /// holds the new key at once and the old one names no session. In a
    /// handler that added a factor or changed a password the call is the
    /// same, and the layer moves the entry with the response:
    ///
    /// ```
    /// # #[cfg(not(feature = "testing"))]
    /// # fn main() {}
    /// # #[cfg(feature = "testing")]
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use axess_core::authn::{AuditContext, AuthnService, RequestAudit};
    /// # use axess_core::testing::test_session;
    /// # use axess_core::{InMemoryBackend, MemorySessionRegistry};
    /// # let backend = InMemoryBackend::new()
    /// #     .with_default_tenant("acme", "Acme Inc.")
    /// #     .with_user_password("alice", "acme", "Sample2+");
    /// # let authn = AuthnService::builder_from_backend(backend.clone())
    /// #     .with_registry(MemorySessionRegistry::new())
    /// #     .build();
    /// # // In a handler: `authn.with_audit_context(audit)`, `audit` its extractor.
    /// # let service = authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    /// # let session = test_session();
    /// service.login_with_password("alice", "acme", "Sample2+", &session).await?;
    /// let before = session.session_key().await;
    ///
    /// service.rotate_session(&session).await?;
    ///
    /// let after = session.session_key().await;
    /// assert_ne!(after, before);
    /// let user = session.user_id().await.ok_or("still signed in")?;
    /// assert_eq!(service.active_sessions(&user).await?, [after]);
    /// # Ok(())
    /// # }
    /// ```
    #[tracing::instrument(skip(self, session))]
    pub async fn rotate_session(&self, session: &AuthSession) -> Result<(), AuthnError<I::Error>> {
        session.require_checked().await?;
        let user = session.signed_in_user().await;
        let (Some(user_id), Some(reg)) = (user, &self.inner.registry) else {
            session.regenerate().await;
            return Ok(());
        };
        let old = session.registered_key().await;
        match session.settled_by().await {
            SettledBy::LayerRegistry => session.regenerate().await,
            SettledBy::Finish => {
                self.require_held(reg.as_ref(), &user_id, &old, session)
                    .await?;
                session.regenerate().await;
            }
            SettledBy::Service => {
                session.regenerate().await;
                self.move_entry_now(reg.as_ref(), &user_id, &old, session)
                    .await?;
            }
        }
        Ok(())
    }
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Refuse a session whose key is to rotate when the registry, which the
    /// session layer was built without, no longer holds it under `held`: it is
    /// ended, or left to the request that moved it first. The finish moves the
    /// entry of one that goes on, and asks again as it does; so a registry that
    /// does not answer here refuses nothing. One that does not say where the
    /// session went leaves that to its row: while one is stored under `held` the
    /// session is ended, and without one another request moved or ended it,
    /// and its entry is left alone.
    pub(super) async fn require_held(
        &self,
        reg: &dyn SessionRegistryHandle,
        user_id: &UserId,
        held: &SessionKey,
        session: &AuthSession,
    ) -> Result<(), AuthnError<I::Error>> {
        self.name_registry(session).await;
        if reg.liveness(user_id, held).await != SessionLiveness::Gone {
            return Ok(());
        }
        let reason = match reg.current_key(user_id, held).await {
            Ok(Some(key)) if key != *held => {
                tracing::info!(
                    user_id = %user_id,
                    "another request of the session rotated it first; this one is refused"
                );
                session.let_go().await;
                return Err(AuthnError::NoFlow);
            }
            Ok(_) => SessionEndReason::RevokedDuringRotation,
            // All that is known is that the registry does not hold it here.
            Err(e) => {
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    "the registry did not say whether the session it no longer holds has moved"
                );
                SessionEndReason::NotRegistered
            }
        };
        tracing::warn!(
            user_id = %user_id,
            "the registry no longer holds the session: it was revoked while its request ran; \
             ending it"
        );
        self.end_through_layer(session, reason, held).await;
        Err(AuthnError::NoFlow)
    }

    /// Move the registry entry of `session` from `from` to the key the
    /// session carries now, in one call, for a session no layer stands behind.
    ///
    /// A session the registry no longer holds under `from` was revoked
    /// while the request ran; a registry that cannot move it (full, or
    /// erring) cannot track it. Either way the session ends and the answer
    /// is [`AuthnError::NoFlow`]; a registry that could not move it first
    /// loses `from`, as far as it answers, which would otherwise stay listed
    /// and counted for a session that ended. A session that another request
    /// moved first goes on under the key it has there: this request is
    /// answered [`AuthnError::NoFlow`] and leaves it alone.
    pub(super) async fn move_entry_now(
        &self,
        reg: &dyn SessionRegistryHandle,
        user_id: &UserId,
        from: &SessionKey,
        session: &AuthSession,
    ) -> Result<(), AuthnError<I::Error>> {
        let new = session.session_key().await;
        let (reason, why) = match reg.move_session(user_id, from, &new).await {
            Ok(MoveOutcome::Moved) => {
                session
                    .entries(|known| known.moved(*user_id, from, new))
                    .await;
                return Ok(());
            }
            Ok(MoveOutcome::OldGone) if self.moved_by_another(reg, user_id, from).await => {
                tracing::info!(
                    user_id = %user_id,
                    "another request of the session rotated it first; this one is refused"
                );
                session.let_go().await;
                return Err(AuthnError::NoFlow);
            }
            Ok(MoveOutcome::OldGone) => (
                SessionEndReason::RevokedDuringRotation,
                "the registry no longer holds the session: it was revoked while its request \
                 ran; ending it",
            ),
            Ok(MoveOutcome::Full) => {
                note_revocation(
                    reg.invalidate_session(user_id, from).await,
                    "ending a session whose registry entry could not move",
                );
                (
                    SessionEndReason::NotTracked,
                    "the registry holds too many former keys of the user to move the session; \
                     ending it",
                )
            }
            Err(e) => {
                tracing::error!(user_id = %user_id, error = %e, "moving a session's registry entry failed");
                note_revocation(
                    reg.invalidate_session(user_id, from).await,
                    "ending a session whose registry entry could not move",
                );
                (
                    SessionEndReason::NotTracked,
                    "the registry could not move the session; ending it",
                )
            }
        };
        tracing::warn!(user_id = %user_id, why);
        self.end_through_layer(session, reason, from).await;
        Err(AuthnError::NoFlow)
    }

    /// Whether the entry the registry no longer holds under `from` was moved to
    /// another key, by another request of the session, and stands there. A
    /// registry that does not answer says no: the session is ended then.
    async fn moved_by_another(
        &self,
        reg: &dyn SessionRegistryHandle,
        user_id: &UserId,
        from: &SessionKey,
    ) -> bool {
        matches!(reg.current_key(user_id, from).await, Ok(Some(key)) if key != *from)
    }

    /// End `session` through the session layer's ending protocol, with
    /// `reason`: under a layer the finish claims the stored row, records the
    /// ending and removes the row; with no stored row and no layer behind
    /// the handle, this service's own sink
    /// ([`session_end_audit`](AuthnService::session_end_audit)) is told
    /// here, of the session under `held`, the key the registry held it
    /// under. The handle is a guest's at once either way. A sink that fails
    /// is logged at `error`.
    async fn end_through_layer(
        &self,
        session: &AuthSession,
        reason: SessionEndReason,
        held: &SessionKey,
    ) {
        let registry = self.inner.registry.clone();
        let Some(mut record) = session.end_through_layer(reason, registry).await else {
            return;
        };
        record.session_key = *held;
        if let Err(e) = self.session_end_audit().session_ended(&record).await {
            tracing::error!(
                user_id = %record.user_id,
                error = %e,
                ending = record.reason.as_str(),
                "the record of a session the service ended could not be written"
            );
        }
    }

    /// Register `session` for `user_id` under `key`, and say whether the
    /// registry holds it: the one place the service registers a session.
    ///
    /// Behind a session layer the entry is pending
    /// ([`SessionRegistryHandle::register_pending`]): the finish has it stand
    /// once the session is stored. With no layer nothing stores the session
    /// later, and it stands at once.
    ///
    /// The entry is noted before the registry is asked, so when the call is
    /// dropped while it answers, the finish removes the entry that may have
    /// been made. The entry of another person whose session it was (one signed
    /// in on it in this request) ends here: the request holds the session's
    /// row by its claim, and whatever becomes of the login, that person's
    /// session does not go on. One the registry did not confirm is the finish's.
    pub(super) async fn register_entry(
        &self,
        reg: &dyn SessionRegistryHandle,
        session: &AuthSession,
        user_id: &UserId,
        key: SessionKey,
        admission: Admission,
    ) -> bool {
        let entry = (*user_id, key);
        let registry = self.inner.registry.clone();
        session
            .entries(|known| {
                known.note_registry(registry);
                known.note(entry);
            })
            .await;
        let registered = match session.settled_by().await {
            SettledBy::Service => reg.register(user_id, &key, admission).await,
            SettledBy::LayerRegistry | SettledBy::Finish => {
                reg.register_pending(user_id, &key, admission).await
            }
        };
        if !registered {
            return false;
        }
        session.entries(|known| known.confirm(&entry)).await;
        for other in session.entries_of_others(user_id).await {
            self.end_entry(
                reg,
                session,
                other,
                "ending the entry of a session another person signed in on",
            )
            .await;
        }
        true
    }

    /// End `entry` in the registry, and answer the key its session was under.
    /// One it does not confirm stays known to the session, whose finish asks
    /// again.
    pub(super) async fn end_entry(
        &self,
        reg: &dyn SessionRegistryHandle,
        session: &AuthSession,
        entry: Entry,
        during: &str,
    ) -> Option<SessionKey> {
        let ended = reg.invalidate_session(&entry.0, &entry.1).await;
        if let Ok(key) = &ended {
            session
                .entries(|known| {
                    known.drop_entry(&entry);
                    if let Some(key) = key {
                        known.ended_under(*key);
                    }
                })
                .await;
        }
        note_revocation(ended, during).flatten()
    }

    /// End a login that is refused once its session may be registered: its
    /// entries go now, and the session is a guest's. The entry of the row the
    /// request loaded goes with them while the request holds the row by its
    /// claim, so that nobody is let through on it until the response; without
    /// the claim another request may have moved it, and it is the finish's. For
    /// a session no layer stands behind it goes here too.
    pub(crate) async fn refuse_login(&self, user_id: &UserId, session: &AuthSession) {
        if let Some(reg) = &self.inner.registry {
            let mut entries = if session.holds_login_claim(self.inner.clock.now()).await {
                session.entries(|known| known.all()).await
            } else {
                session.entries(|known| known.made_here()).await
            };
            if session.settled_by().await == SettledBy::Service {
                entries.push((*user_id, session.registered_key().await));
            }
            entries.dedup();
            for entry in entries {
                self.end_entry(reg.as_ref(), session, entry, "refusing a login")
                    .await;
            }
        }
        session.clear_refused().await;
    }

    /// Leave a guest in place of a login that is refused before it registered
    /// anything. The finish ends the entry of the session it was tried on, once
    /// it retired that session's row; for a session no layer stands behind it
    /// ends here.
    pub(crate) async fn leave_guest(&self, session: &AuthSession) {
        self.name_registry(session).await;
        if let Some(reg) = &self.inner.registry
            && session.settled_by().await == SettledBy::Service
        {
            for entry in session.entries(|known| known.all()).await {
                self.end_entry(reg.as_ref(), session, entry, "leaving a guest")
                    .await;
            }
        }
        session.clear_refused().await;
    }

    /// Name this service's registry to a session that is about to change, for
    /// the finish to move or end its entry there when the layer was built
    /// without a registry.
    pub(crate) async fn name_registry(&self, session: &AuthSession) {
        let registry = self.inner.registry.clone();
        session.entries(|known| known.note_registry(registry)).await;
    }
}
