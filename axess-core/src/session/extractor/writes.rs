//! The writes of [`AuthSession`]: what a handler inside CSRF, or of routes
//! that opted out of it by name, may change in the request's session.

use super::{AuthSession, ReadOnlySession, SessionMissing};
use crate::authn::factor::FactorStep;
use crate::authn::ids::{TenantId, UserId};
use crate::session::{
    data::{AdvanceOutcome, SessionData, WorkflowState},
    layer::SessionHandle,
};
use axess_clock::Timestamp;
use axum::http::request::Parts;
use std::sync::Arc;

impl AuthSession {
    /// The session of `handle`, read and written.
    pub(crate) fn from_handle(handle: SessionHandle) -> Self {
        Self(ReadOnlySession(handle))
    }

    /// The session the stack's session layer left on the request, for
    /// axess's own readers that run where the state type is not the
    /// stack's (the gates, the audit context, the principal extractors).
    pub(crate) fn from_carrier(parts: &Parts) -> Result<Self, SessionMissing> {
        parts
            .extensions
            .get::<SessionHandle>()
            .cloned()
            .map(Self::from_handle)
            .ok_or(SessionMissing)
    }

    /// Mark the authenticated session as `admin`'s impersonation begun at
    /// `since`. Returns `false`, changing nothing, when the session is not
    /// authenticated.
    pub(crate) async fn set_impersonator(&self, admin: UserId, since: Timestamp) -> bool {
        let mut guard = self.handle().0.write().await;
        let marked = guard.data.auth_state.set_impersonator(admin, since);
        if marked {
            guard.modified = true;
        }
        marked
    }

    /// Keep `at` as the login time of the authenticated session (see
    /// `AuthState::keep_signed_in_at`). Returns `false`, changing nothing,
    /// when the session is not authenticated.
    pub(crate) async fn keep_signed_in_at(&self, at: Timestamp) -> bool {
        let mut guard = self.handle().0.write().await;
        let kept = guard.data.auth_state.keep_signed_in_at(at);
        if kept {
            guard.modified = true;
        }
        kept
    }

    /// Mark the session as fully authenticated.
    ///
    /// Cycles the session id at once, so a handler that then calls
    /// `session.session_key().await` (e.g. to register against a
    /// `SessionRegistry`) reads the key of the id the cookie carries on the
    /// next request.
    ///
    /// Clears the custom data the session held before the login, so state an
    /// anonymous visitor could plant does not ride into the authenticated
    /// session. Only the key the login service owns for the flow in flight
    /// survives; the keys an application registered with
    /// `AuthnServiceBuilder::with_preserved_custom_keys` survive when the
    /// transition goes through the authentication service.
    pub(crate) async fn set_authenticated(
        &self,
        user_id: UserId,
        tenant_id: TenantId,
        authn_time: Timestamp,
    ) {
        self.set_authenticated_keeping(user_id, tenant_id, authn_time, None, &[])
            .await;
    }

    /// [`set_authenticated`](Self::set_authenticated) that records `proof`,
    /// what the transition itself verified (a federated login), and carries
    /// the custom keys in `preserved` across the transition.
    pub(crate) async fn set_authenticated_keeping(
        &self,
        user_id: UserId,
        tenant_id: TenantId,
        authn_time: Timestamp,
        proof: Option<crate::authn::assurance::FactorAssurance>,
        preserved: &[String],
    ) {
        let mut guard = self.handle().0.write().await;
        // Pure state mutation lives on AuthState. Direct
        // authenticated transition (impersonation, OAuth callback, etc.)
        // (no specific factor sequence to record).
        guard
            .data
            .auth_state
            .set_authenticated_with(user_id, tenant_id, authn_time, proof);
        crate::session::data::retain_across_login(&mut guard.data.custom, preserved);
        // Bind the session fingerprint immediately so it's set before the
        // response leaves the server (prevents hijack-before-binding window).
        if guard.data.fingerprint.is_none()
            && let Some(fp) = guard.pending_fingerprint.take()
        {
            guard.data.fingerprint = Some(fp);
        }
        guard.modified = true;
        guard.rotate_id();
    }

    /// Begin a multi-factor authentication flow.
    ///
    /// Sets the state to [`AuthState::Authenticating`](crate::session::AuthState::Authenticating) with the method's steps in order.
    pub(crate) async fn begin_authenticating(
        &self,
        user_id: UserId,
        tenant_id: TenantId,
        method_name: Arc<str>,
        steps: Vec<FactorStep>,
    ) {
        let mut guard = self.handle().0.write().await;
        // Pure state mutation lives on AuthState.
        guard
            .data
            .auth_state
            .begin_authenticating(user_id, tenant_id, method_name, steps);
        // A ceremony an abandoned step-up chose is not this login's, and
        // neither is a factor an abandoned login picked.
        if let Some(custom) = guard.data.custom.as_object_mut() {
            custom.remove(crate::session::data::STEP_UP_CEREMONY_KEY);
            custom.remove(crate::session::data::CHOSEN_FACTOR_KEY);
        }
        // The id the visitor arrived with may have been planted: the partial
        // login lives under a fresh one.
        guard.rotate_id();
        // Bind fingerprint early; during Authenticating state; so that
        // mid-MFA sessions are also protected against hijacking.
        if guard.data.fingerprint.is_none()
            && let Some(fp) = guard.pending_fingerprint.take()
        {
            guard.data.fingerprint = Some(fp);
        }
        guard.modified = true;
    }

    /// Advance a multi-factor flow by removing `proof.kind` from the
    /// remaining list and recording what it proved.
    ///
    /// If `remaining` becomes empty after removal, transitions to
    /// [`AuthState::Authenticated`](crate::session::AuthState::Authenticated) automatically.
    pub(crate) async fn advance_factor(
        &self,
        proof: crate::authn::assurance::FactorAssurance,
        preserved: &[String],
    ) {
        let mut guard = self.handle().0.write().await;
        // Pure state transition lives on AuthState; session-level
        // orchestration (fingerprint binding, id rotation, dirty flag) is
        // dispatched on the outcome.
        match guard.data.auth_state.advance_factor(proof) {
            AdvanceOutcome::Completed => {
                crate::session::data::retain_across_login(&mut guard.data.custom, preserved);
                // Bind fingerprint immediately on auth completion.
                if guard.data.fingerprint.is_none()
                    && let Some(fp) = guard.pending_fingerprint.take()
                {
                    guard.data.fingerprint = Some(fp);
                }
                // Cycle the id NOW so handler code that runs after
                // advance_factor (e.g. `complete_factor_step` →
                // `reg.register(user, sid)`) sees the post-rotation id.
                guard.rotate_id();
                guard.modified = true;
            }
            AdvanceOutcome::StillAuthenticating => {
                guard.modified = true;
            }
            AdvanceOutcome::NotApplicable => {
                // No-op if not in Authenticating state.
            }
        }
    }

    /// Record a failed attempt at the given time (for UI display / rate-limit feedback).
    ///
    /// Pass `clock.now()`, not a read of the system clock, so simulation
    /// tests control the timestamp.
    ///
    /// **This does not enforce lockout**; lockout is based on the DB counter
    /// returned by `IdentityStore::record_failed_attempt` alone.
    ///
    /// The count and the time are kept in memory for the *current* response
    /// to show; the session is not marked modified. A save per wrong
    /// password would make the store's load grow with brute-force traffic.
    /// For an "attempts remaining" count across requests, read the
    /// counter through `IdentityAuthnLog::failed_attempts` or
    /// `record_failed_attempt`'s return value, not session state.
    pub(crate) async fn record_attempt_at(&self, now: Timestamp) {
        let mut guard = self.handle().0.write().await;
        // Pure state mutation lives on AuthState.
        // Intentionally do NOT set `guard.modified = true`.
        guard.data.auth_state.record_attempt_at(now);
    }

    /// Enter the identifying state (user has typed their username).
    ///
    /// Binds the session fingerprint here, so a session is protected
    /// against cross-device replay before MFA too.
    pub async fn set_identifying(&self, user_id: UserId, tenant_id: TenantId) {
        let mut guard = self.handle().0.write().await;
        // Pure state mutation lives on AuthState.
        guard.data.auth_state.set_identifying(user_id, tenant_id);
        // A planted session id must not carry the login that begins here.
        guard.rotate_id();
        // Bind fingerprint as early as possible (during Identifying state)
        // so a stolen session cookie cannot be replayed from a different device.
        if guard.data.fingerprint.is_none()
            && let Some(fp) = guard.pending_fingerprint.take()
        {
            guard.data.fingerprint = Some(fp);
        }
        guard.modified = true;
    }

    /// Transition to a pending workflow state.
    pub async fn set_pending_workflow(
        &self,
        user_id: UserId,
        tenant_id: TenantId,
        workflow: WorkflowState,
    ) {
        let mut guard = self.handle().0.write().await;
        // Pure state mutation lives on AuthState.
        guard
            .data
            .auth_state
            .set_pending_workflow(user_id, tenant_id, workflow);
        // A planted session id must not carry the workflow that begins here.
        guard.rotate_id();
        // Bind the fingerprint, as the other partial-login setters do, so the
        // pending-workflow cookie cannot be replayed from another client.
        if guard.data.fingerprint.is_none()
            && let Some(fp) = guard.pending_fingerprint.take()
        {
            guard.data.fingerprint = Some(fp);
        }
        guard.modified = true;
    }

    /// Clear the session (logout). Resets state to `Guest`, marks it as
    /// modified and cycles the session id, so the identifier that carried the
    /// authenticated session is retired with it and cannot be replayed or
    /// fixed by an attacker who knew it.
    pub async fn clear(&self) {
        let mut guard = self.handle().0.write().await;
        guard.data = SessionData::default();
        guard.modified = true;
        guard.rotate_id();
    }

    /// Cycle the session ID immediately.
    ///
    /// Mints a new id, swaps it in, and stashes the old id for the layer to
    /// `store.cycle` on the way out. A second call in the same request
    /// mints another id, and the response still makes one move in the
    /// store, from the id the request arrived with to the last one minted.
    ///
    /// Call at any **privilege boundary**: any change to the session's
    /// authentication context, scope, or subject identity.
    /// The library cycles the id itself at every state transition of the
    /// session (the start of a login, each completed factor chain, which
    /// is how a login and a step-up through `verify_factor` end, a
    /// workflow step, `clear`), at the OAuth callback finish, and when an
    /// impersonation begins and ends. Every other boundary listed below
    /// is the app's call. Canonical list (OWASP ASVS V3, OWASP Session
    /// Management Cheat Sheet, NIST SP 800-63B AAL transitions):
    ///
    /// - MFA factor added (TOTP, WebAuthn, recovery codes, …)
    /// - MFA factor removed or disabled (AAL drops)
    /// - Password / primary-credential change
    /// - Step-up to a higher assurance level by a path of your own
    /// - Account-recovery flow completion
    /// - Role grant / revoke or scope change
    /// - Tenant switch in a multi-tenant deployment
    ///
    /// Do *not* call on routine writes (profile edit, factor config
    /// tuning, theme change); rotating churns the cookie and the
    /// store without any security benefit.
    ///
    /// On credential changes (password change, recovery completion)
    /// consider also revoking sibling sessions via
    /// [`RequestAuthnService::invalidate_other_sessions`](crate::authn::RequestAuthnService::invalidate_other_sessions),
    /// which keeps the caller's session, or
    /// [`SessionRegistry::invalidate_user`](crate::session::store::SessionRegistry::invalidate_user),
    /// which ends it with the rest; either is a strictly
    /// stronger statement than rotation and cuts off other devices
    /// still holding a stale credential-derived cookie.
    ///
    /// See `docs/sessions/lifecycle.md` for the rationale, and for why the
    /// library cannot make this call for you.
    pub async fn regenerate(&self) {
        let mut guard = self.handle().0.write().await;
        guard.rotate_id();
        guard.modified = true;
    }

    /// Wipe the entire custom JSON bag in one shot. Used at privilege
    /// boundaries (e.g., admin impersonation) where the previous session's
    /// app-controlled custom data must not leak into the assumed identity:
    /// pre-seeded OAuth ceremony state in `custom` could otherwise be used
    /// to hijack a subsequent OAuth flow under the new principal.
    pub async fn clear_custom(&self) {
        let mut guard = self.handle().0.write().await;
        guard.data.custom = serde_json::Value::Object(serde_json::Map::new());
        guard.modified = true;
    }

    /// Remove a key from the custom JSON bag. Returns `true` if a key was
    /// removed. Use this rather than `set_custom(k, Value::Null)` so the
    /// JSON object stays compact; repeated nulled-out keys would otherwise
    /// monotonically grow until the size cap clears the whole bag.
    pub async fn remove_custom(&self, key: &str) -> bool {
        let mut guard = self.handle().0.write().await;
        let removed = guard
            .data
            .custom
            .as_object_mut()
            .is_some_and(|obj| obj.remove(key).is_some());
        if removed {
            guard.modified = true;
        }
        removed
    }

    /// Run `f` against a mutable borrow of the custom-bag JSON
    /// object under a single write-lock acquisition. Returns the value
    /// produced by `f`. Marks the session modified if `f` mutated the bag
    /// (the bag is compared with a copy taken before `f` ran).
    ///
    /// Use this in place of a series of `remove_custom`/`set_custom`
    /// calls when several edits must appear atomic to a concurrent
    /// reader: a parallel `set_custom` between two `remove_custom` calls
    /// can put back a key the first one removed.
    ///
    /// `f` runs while the write lock is held; do not `await` inside it
    /// on something that needs the same lock.
    ///
    /// Unlike [`set_custom`](Self::set_custom), the edit is not held to
    /// `max_custom_bytes` here: a bag that `f` leaves past the cap is
    /// cleared whole when the session is written.
    pub async fn mutate_custom<F, T>(&self, f: F) -> T
    where
        F: FnOnce(&mut serde_json::Map<String, serde_json::Value>) -> T,
    {
        let mut guard = self.handle().0.write().await;
        let (result, before) = edit_custom(&mut guard.data.custom, f);
        if guard.data.custom != before {
            guard.modified = true;
        }
        result
    }

    /// [`mutate_custom`](Self::mutate_custom) held to `max_custom_bytes`,
    /// as [`set_custom`](Self::set_custom) is: when the bag `f` leaves
    /// would pass the cap, the bag is put back as it was and the answer is
    /// `None`. So keys that belong together are in the session whole or not
    /// at all, and never cleared with the rest of the bag at the write.
    #[cfg(feature = "oauth")]
    pub(crate) async fn mutate_custom_within_cap<F, T>(&self, f: F) -> Option<T>
    where
        F: FnOnce(&mut serde_json::Map<String, serde_json::Value>) -> T,
    {
        let mut guard = self.handle().0.write().await;
        let (result, before) = edit_custom(&mut guard.data.custom, f);
        let limit = guard.max_custom_bytes;
        let size = crate::session::data::json_byte_len(&guard.data.custom);
        if limit > 0 && size > limit {
            guard.data.custom = before;
            tracing::warn!(
                size,
                max = limit,
                "a custom-data edit was rejected; it would exceed max_custom_bytes"
            );
            return None;
        }
        if guard.data.custom != before {
            guard.modified = true;
        }
        Some(result)
    }

    /// Atomically read **and remove** a key from the custom JSON bag.
    ///
    /// Returns the removed value, or `None` if the key was absent. Of any
    /// number of requests, in this process or on other nodes, that hold the
    /// same stored session, exactly one gets the value: the removal is first
    /// written to the session store as a compare-and-swap on the session's
    /// revision, and a request that loses it gets `None`. Use this in
    /// preference to `get_custom(k).await` followed by `remove_custom(k)`
    /// for any one-shot ceremony state (FIDO2 `auth_state`, OAuth PKCE
    /// verifier, password-reset token, etc.).
    ///
    /// A store that cannot answer, or a session that was ended meanwhile,
    /// also gives `None`: the ceremony has to be started again, it never
    /// runs twice. Every write of a stored session is a compare-and-swap on
    /// its revision, so an unrelated request that loaded the session before
    /// the value was taken does not put it back when it saves: its write
    /// finds the row changed and merges its own changes onto the stored row,
    /// in which the value is gone.
    pub async fn take_custom(&self, key: &str) -> Option<serde_json::Value> {
        self.handle().0.write().await.consume_custom(key).await
    }

    /// Require that the session be stored as this request leaves it.
    ///
    /// When the session layer cannot store it so (the store fails the
    /// write, concurrent requests keep writing the session, the session was
    /// ended while the request ran, or the custom data passes
    /// `max_custom_bytes` and is cleared), the response is a 500 in place
    /// of the handler's, logged at `error`. A request that arrived without a
    /// session stores one.
    ///
    /// For a handler whose response is only good with the session behind
    /// it, such as a redirect whose return reads what the handler put in
    /// the session: the OAuth begin marks its write so. A session built
    /// without a session layer (a test's) is stored by nobody, and the mark
    /// changes nothing there.
    pub async fn must_persist(&self) {
        self.handle().require_persisted().await;
    }

    /// Store a value in the custom JSON bag.
    ///
    /// Returns `false` if the write would exceed the configured
    /// `max_custom_bytes` limit; the value is not stored in that case.
    pub async fn set_custom(&self, key: impl Into<String>, value: serde_json::Value) -> bool {
        let mut guard = self.handle().0.write().await;
        guard.set_custom_value(key.into(), value)
    }
}

/// Run `f` against `custom` as an object (a bag stored as another JSON type
/// is replaced by an empty object first), and answer what `f` returned with
/// the bag as it was before `f` ran. The two are compared by value, not by
/// serialized length: a nonce rotated to one of the same length, or an OAuth
/// state swapped for another, changes nothing in the length and everything
/// in the bag.
fn edit_custom<F, T>(custom: &mut serde_json::Value, f: F) -> (T, serde_json::Value)
where
    F: FnOnce(&mut serde_json::Map<String, serde_json::Value>) -> T,
{
    if !custom.is_object() {
        *custom = serde_json::Value::Object(serde_json::Map::new());
    }
    let before = custom.clone();
    let obj = custom
        .as_object_mut()
        .expect("custom forced to object above");
    (f(obj), before)
}
