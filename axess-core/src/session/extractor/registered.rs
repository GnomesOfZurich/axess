//! What a handler and the authentication service know of the registry entry
//! behind a session: the key the registry holds it under, as far as this
//! request knows, and whether the session layer moves that entry when the
//! session's key rotates.
//!
//! A rotation within a request changes the key the response cookie names
//! at once, but the registry keeps holding the key the request arrived with
//! (or the one a login in this request registered) until the layer moves
//! the entry, after the row has moved. Whatever asks the registry about the
//! session during the request asks for the key it holds.

use super::ReadOnlySession;
use crate::authn::ids::{TenantId, UserId};
use crate::session::id::SessionKey;
use crate::session::layer::entries::EntryLedger;
use crate::session::layer::handle::{Claimed, SettledBy};
use crate::session::layer::lifecycle::Entry;
use crate::session::layer::{LayerSessionEnded, SessionEndReason};
use crate::session::store::SessionRegistryHandle;
use std::sync::Arc;

impl ReadOnlySession {
    /// The key the registry holds this session under, as far as this
    /// request knows: the key the request arrived with, or the one a login
    /// in this request registered, whatever was rotated since. What a
    /// cut-off of the other sessions keeps, and what a registry check of
    /// this request asks for.
    ///
    /// For a session nothing is known to be registered for (a guest, or a
    /// session another person signed in on in this request without a
    /// registration) it is [`session_key`](Self::session_key). Reading it
    /// marks the session as needed beyond this request, as `session_key`
    /// does.
    pub async fn registered_key(&self) -> SessionKey {
        let mut guard = self.handle().0.write().await;
        guard.needs_persist = true;
        guard.registered_key()
    }

    /// The key the registry holds the session of `user_id` under, when one is
    /// known.
    pub(crate) async fn held_for(&self, user_id: &UserId) -> Option<SessionKey> {
        self.handle().0.read().await.held_for(user_id)
    }

    /// Change what the request knows of its registry entries.
    pub(crate) async fn entries<T>(&self, change: impl FnOnce(&mut EntryLedger) -> T) -> T {
        change(&mut self.handle().0.write().await.entries)
    }

    /// The tenant of who is signed in, also while the session is in a step-up.
    pub(crate) async fn signed_in_tenant(&self) -> Option<TenantId> {
        let guard = self.handle().0.read().await;
        let signed_in = guard.data.auth_state.signed_in()?;
        Some(*signed_in.tenant_id)
    }

    /// Who is signed in, also while the session is in a step-up.
    pub(crate) async fn signed_in_user(&self) -> Option<UserId> {
        let guard = self.handle().0.read().await;
        let signed_in = guard.data.auth_state.signed_in()?;
        Some(*signed_in.user_id)
    }

    /// The entries this request knows of that are other people's, now that
    /// `user` is signed in ([`EntryLedger::of_others`]).
    pub(crate) async fn entries_of_others(&self, user: &UserId) -> Vec<Entry> {
        let guard = self.handle().0.read().await;
        guard.entries.of_others(user, &guard.data)
    }

    /// Whether this request holds the stored row by its claim at `now`, so that
    /// no other request may move or end the session's entries.
    pub(crate) async fn holds_login_claim(&self, now: axess_clock::Timestamp) -> bool {
        let guard = self.handle().0.read().await;
        guard.login_claim.is_some_and(|claim| claim.holds_at(now))
    }

    /// Who moves and removes the entries of this session.
    pub(crate) async fn settled_by(&self) -> SettledBy {
        self.handle().0.read().await.settled_by
    }

    /// Leave the session to another request that carries it, in place of
    /// ending it with [`clear`](super::AuthSession::clear)
    /// ([`SessionInner::let_go`](crate::session::layer::handle::SessionInner::let_go)).
    pub(crate) async fn let_go(&self) {
        self.handle().0.write().await.let_go();
    }

    /// Whether another request finishes a login on the session this one
    /// loaded.
    pub(crate) async fn login_claimed_by_another(&self, now: axess_clock::Timestamp) -> bool {
        let guard = self.handle().0.read().await;
        guard.claim_of_another(&guard.data, now).is_some()
    }

    /// Claim the session for the login this request finishes
    /// ([`SessionInner::claim_login`](crate::session::layer::handle::SessionInner::claim_login)).
    pub(crate) async fn claim_login(&self, now: axess_clock::Timestamp) -> Claimed {
        self.handle().0.write().await.claim_login(now).await
    }

    /// End the session through the layer: the handle becomes a guest's at
    /// once (as [`clear`](Self::clear) makes it), and the stored session is
    /// ended by the finish with its record. Returns the record when no
    /// stored row and no layer stand behind this handle, for the caller to
    /// hand to its own sink. A layer without a registry removes the
    /// session's entries from `registry`, the caller's.
    pub(crate) async fn end_through_layer(
        &self,
        reason: SessionEndReason,
        registry: Option<Arc<dyn SessionRegistryHandle>>,
    ) -> Option<LayerSessionEnded> {
        let mut guard = self.handle().0.write().await;
        guard.end_through_layer(reason, registry)
    }
}
