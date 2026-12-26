//! The writes of [`AuthSession`]: what a handler inside CSRF, or of routes
//! that opted out of it by name, may change in the request's session.

use super::{AuthSession, ReadOnlySession, SessionMissing};
use crate::authn::factor::FactorStep;
use crate::authn::ids::{TenantId, UserId};
use crate::session::{
    UncheckedSession,
    data::{AdvanceOutcome, WorkflowState},
    id::SessionKey,
    layer::{SessionHandle, SessionInner, handle::SignIn},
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
    /// the custom keys in `preserved` across the transition. The caller says
    /// when the login is recorded ([`sign_in_recorded`](Self::sign_in_recorded)).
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
        guard.sign_in = SignIn::Unrecorded;
        crate::session::data::retain_across_login(&mut guard.data.custom, preserved);
        // Bind the session fingerprint immediately so it's set before the
        // response leaves the server (prevents hijack-before-binding window).
        guard.bind_fingerprint();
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
        // Nothing an abandoned login or step-up left for its step is this
        // login's: not the challenge it issued, the factor it picked nor the
        // ceremony it chose.
        crate::session::data::drop_step_state(&mut guard.data.custom);
        // The id the visitor arrived with may have been planted: the partial
        // login lives under a fresh one.
        guard.rotate_id();
        // Bind fingerprint early; during Authenticating state; so that
        // mid-MFA sessions are also protected against hijacking.
        guard.bind_fingerprint();
        guard.modified = true;
    }

    /// Advance a multi-factor flow by removing `proof.kind` from the
    /// remaining list and recording what it proved.
    ///
    /// If `remaining` becomes empty after removal, transitions to
    /// [`AuthState::Authenticated`](crate::session::AuthState::Authenticated) automatically,
    /// and the caller says when the login is recorded
    /// ([`sign_in_recorded`](Self::sign_in_recorded)).
    /// A completed login clears the custom data but the keys in `preserved`;
    /// a completed step-up, of a session that was signed in all along,
    /// keeps it.
    pub(crate) async fn advance_factor(
        &self,
        proof: crate::authn::assurance::FactorAssurance,
        preserved: &[String],
    ) {
        let mut guard = self.handle().0.write().await;
        // Pure state transition lives on AuthState; session-level
        // orchestration (fingerprint binding, id rotation, dirty flag) is
        // dispatched on the outcome.
        let stepping_up = guard.data.auth_state.signed_in().is_some();
        match guard.data.auth_state.advance_factor(proof) {
            AdvanceOutcome::Completed => {
                guard.sign_in = SignIn::Unrecorded;
                let custom = &mut guard.data.custom;
                if stepping_up {
                    // The session was signed in when the step-up began, so
                    // what it holds is the same person's, not a visitor's.
                    crate::session::data::drop_step_state(custom);
                } else {
                    crate::session::data::retain_across_login(custom, preserved);
                }
                // Bind fingerprint immediately on auth completion.
                guard.bind_fingerprint();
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
        guard.bind_fingerprint();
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
        guard.bind_fingerprint();
        guard.modified = true;
    }

    /// Clear the session (logout). Resets state to `Guest`, marks it as
    /// modified and cycles the session id, so the identifier that carried the
    /// authenticated session is retired with it and cannot be replayed or
    /// fixed by an attacker who knew it.
    ///
    /// On a session that could not be checked
    /// ([`ReadOnlySession::is_unverified`]) it takes the cookie from the
    /// browser and ends nothing at the server, and it cannot say so: a
    /// sign-out calls
    /// [`logout`](crate::authn::service::RequestAuthnService::logout), whose
    /// error does. Neither can it on a request without the proof of its
    /// session's device key ([`ReadOnlySession::missing_key_proof`]): the
    /// browser is given a guest's cookie in place of the session's, which
    /// stays at the server.
    ///
    /// The session it ends is the one the request arrived with. Where another
    /// request rotated it meanwhile, its registry entry ends, which refuses it
    /// under its new key too. That takes an entry the registry held under the
    /// key the request came with, so a session another request moved stays
    /// signed in in two cases:
    ///
    /// - The request came with a guest or with a login in progress, and another
    ///   request finished the login meanwhile.
    /// - The registry does not hold the session, which is let through unlisted
    ///   under
    ///   [`UnknownLiveness::Accept`](crate::session::UnknownLiveness::Accept).
    ///
    /// After a login that was refused because another request of the same
    /// session finishes it, or because the session store did not answer when it
    /// was claimed, there is nothing to clear: this does nothing.
    pub async fn clear(&self) {
        self.give_up_unverified().await;
        self.reset().await;
    }

    /// Take the cookie of a session that could not be checked from the
    /// browser, and answer that session; `None`, and nothing done, for every
    /// other one.
    pub(crate) async fn give_up_unverified(&self) -> Option<UncheckedSession> {
        let unverified = self.handle().0.read().await.unverified;
        if unverified.is_some() {
            self.handle().drop_client_cookie();
        }
        unverified
    }

    /// [`clear`](Self::clear) for a sign-out that has already dealt with a
    /// session that could not be checked, or found that there is none: that
    /// session is not given up here.
    pub(crate) async fn reset(&self) {
        let mut guard = self.handle().0.write().await;
        if guard.has_none() {
            return;
        }
        guard.become_guest();
        guard.entries.sign_out();
    }

    /// Say that the audit row of the sign-in this request made is about to be
    /// written, under `key`: from here until
    /// [`sign_in_recorded`](Self::sign_in_recorded) a login whose future is
    /// dropped leaves a guest, and the record of an ending for the row that may
    /// have been written.
    pub(crate) async fn sign_in_recording(&self, key: SessionKey) {
        self.handle().0.write().await.sign_in = SignIn::Recording(key);
    }

    /// Say that the audit row of the sign-in this request made is written,
    /// under `key`: the session is stored as signed in from here on. Until
    /// then a login whose future is dropped, by a timeout of the handler's own,
    /// leaves a guest, as one whose row the store refuses does.
    pub(crate) async fn sign_in_recorded(&self, key: SessionKey) {
        self.handle().0.write().await.sign_in = SignIn::Recorded(key);
    }

    /// Whether [`set_custom`](Self::set_custom) would store `value` under
    /// `key`. Changes nothing.
    pub(crate) async fn has_room_for(&self, key: &str, value: &serde_json::Value) -> bool {
        self.handle().0.read().await.has_room_for(key, value)
    }

    /// Leave a guest in place of a login that was refused. Unlike
    /// [`clear`](Self::clear) it is no sign-out: a session that another
    /// request moved or holds goes on.
    pub(crate) async fn clear_refused(&self) {
        let mut guard = self.handle().0.write().await;
        if !guard.has_none() {
            guard.become_guest();
        }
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
    ///
    /// The library's record of the tenant provider the session logged in
    /// through stays: it goes with the login, at the next one and at
    /// [`clear`](Self::clear).
    pub async fn clear_custom(&self) {
        let mut guard = self.handle().0.write().await;
        crate::session::data::keeping_records(&mut guard.data.custom, |custom| {
            *custom = serde_json::Value::Object(serde_json::Map::new());
        });
        guard.modified = true;
    }

    /// Remove a key from the custom JSON bag. Returns `true` if a key was
    /// removed. Use this rather than `set_custom(k, Value::Null)` so the
    /// JSON object stays compact; repeated nulled-out keys would otherwise
    /// monotonically grow until the size cap refuses the next edit.
    ///
    /// Answers `false` for a key under which the library keeps a record of the
    /// login ([`set_custom`](Self::set_custom) names them), and leaves it.
    pub async fn remove_custom(&self, key: &str) -> bool {
        if refuses_kept_record(key) {
            return false;
        }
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
    /// The bag `f` sees leaves out the library's record of the tenant
    /// provider the session logged in through, which stays whatever `f`
    /// clears and takes none of the room. What `f` writes under a key of the
    /// library's own records ([`set_custom`](Self::set_custom) names them) is
    /// dropped.
    ///
    /// # What it accepts is stored
    ///
    /// The edit is held to the limits [`set_custom`](Self::set_custom) is
    /// held to, as one: `None` when the bag `f` leaves could not be stored
    /// (it would pass `max_custom_bytes`, or not fit in the session store's
    /// row), and the bag is then as it was before the call. What `f`
    /// returned is dropped with it, so a value `f` took out of the bag is
    /// handed on only when it is gone from it. An edit of a bag stored under
    /// a higher limit is accepted when it brings the bag within the present
    /// one; [`remove_custom`](Self::remove_custom),
    /// [`take_custom`](Self::take_custom) and
    /// [`clear_custom`](Self::clear_custom) are never refused for room.
    #[must_use = "`None` says the edit was refused and the session is as it was"]
    pub async fn mutate_custom<F, T>(&self, f: F) -> Option<T>
    where
        F: FnOnce(&mut serde_json::Map<String, serde_json::Value>) -> T,
    {
        self.handle().0.write().await.edit_custom(f)
    }

    /// [`mutate_custom`](Self::mutate_custom) without its refusal, for an
    /// edit that must happen whatever the bag's size: one that removes keys
    /// of the library's own, or puts back what the bag held before.
    #[cfg(feature = "oauth")]
    pub(crate) async fn prune_custom<F, T>(&self, f: F) -> T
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

    /// Record which tenant's provider the login that just signed the session
    /// in came through, in place of any earlier record, whatever room the
    /// custom data has: a session without the record reads as one of the
    /// global registration.
    #[cfg(feature = "oauth")]
    pub(crate) async fn set_login_tenant(&self, record: serde_json::Value) {
        let mut guard = self.handle().0.write().await;
        crate::session::data::set_login_tenant(&mut guard.data.custom, record);
        guard.modified = true;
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
    ///
    /// Gives `None` for a key under which the library keeps a record of the
    /// login ([`set_custom`](Self::set_custom) names them), and leaves it.
    pub async fn take_custom(&self, key: &str) -> Option<serde_json::Value> {
        if refuses_kept_record(key) {
            return None;
        }
        self.handle().0.write().await.consume_custom(key).await
    }

    /// Require that the session be stored as this request leaves it.
    ///
    /// When the session layer cannot store it so (the store fails the
    /// write, concurrent requests keep writing the session, the session was
    /// ended or given a new id by another request while this one ran, or the
    /// custom data it set does not fit beside what a concurrent request
    /// stored), the response is a 500 in place of the handler's, logged at
    /// `error`. A request whose session could not be checked
    /// ([`ReadOnlySession::is_unverified`]) stores nothing, and is answered
    /// 503 with a `Retry-After`. A request that arrived without a
    /// session stores one.
    ///
    /// Only what the request writes is checked. A request that changes nothing
    /// in a stored session writes nothing, and does not learn that the session
    /// was ended meanwhile; nor does one that keeps the session's id learn
    /// that the session registry revoked it. The next request does.
    ///
    /// For a handler whose response is only good with the session behind
    /// it, such as a redirect whose return reads what the handler put in
    /// the session: the OAuth begin marks its write so. A session built
    /// without a session layer (a test's) is stored by nobody, and the mark
    /// changes nothing there.
    pub async fn must_persist(&self) {
        self.handle().require_persisted().await;
    }

    /// Clear custom data past the cap, which an earlier configuration
    /// stored, as every write of the session clears it: for a flow that has
    /// to put a record of its own into the session.
    pub(crate) async fn clear_custom_past_cap(&self) {
        let mut guard = self.handle().0.write().await;
        let limits = guard.custom_limits;
        if limits.clear_past_cap(&mut guard.data.custom) {
            guard.modified = true;
        }
    }

    /// Whether the session holds any custom data.
    pub(crate) async fn has_custom(&self) -> bool {
        match &self.handle().0.read().await.data.custom {
            serde_json::Value::Null => false,
            serde_json::Value::Object(map) => !map.is_empty(),
            _ => true,
        }
    }

    /// Store a value in the custom JSON bag.
    ///
    /// Returns `false`, with the session as it was, when the session could
    /// not be stored with the value: the custom data would pass
    /// `max_custom_bytes`, not fit in the session store's row, or nest
    /// deeper than a stored row is read. A `true` is stored with the
    /// response, unless the store fails, the session is ended meanwhile, or
    /// concurrent requests filled the session first; a handler whose answer
    /// depends on it calls [`must_persist`](Self::must_persist).
    ///
    /// Up to 1,022 levels of nesting are accepted. A build without
    /// optimization reads a value nested past some 400 levels only on a
    /// thread with more than the 2 MiB of stack that is the usual default.
    ///
    /// Two keys hold records the library keeps for the login itself, and are
    /// refused: `axess.login.claim`, and with the `oauth` feature
    /// `axess.oauth.login_tenant`. The other names that begin with `axess.`
    /// hold the state of ceremonies under way; keep the application's own data
    /// under other names.
    #[must_use = "`false` says the value was refused and the session is as it was"]
    pub async fn set_custom(&self, key: impl Into<String>, value: serde_json::Value) -> bool {
        let key = key.into();
        if refuses_kept_record(&key) {
            return false;
        }
        let mut guard = self.handle().0.write().await;
        guard.set_custom_value(key, value)
    }
}

/// Whether an edit by `key` is refused, since the library keeps a record of
/// the login under it.
fn refuses_kept_record(key: &str) -> bool {
    let kept = crate::session::data::is_kept_record(key);
    if kept {
        tracing::warn!(
            key,
            "a custom-data edit was refused; the library keeps a record of its own under this key"
        );
    }
    kept
}

impl SessionInner {
    /// [`AuthSession::mutate_custom`] for a caller that already holds the
    /// session's write lock, so the edit lands in the same critical section
    /// as a state change it belongs with.
    pub(crate) fn edit_custom<F, T>(&mut self, f: F) -> Option<T>
    where
        F: FnOnce(&mut serde_json::Map<String, serde_json::Value>) -> T,
    {
        let (result, before) = edit_custom(&mut self.data.custom, f);
        if self.data.custom == before {
            return Some(result);
        }
        if let Some(past) = self.custom_limits.refusal(&self.data) {
            self.data.custom = before;
            tracing::warn!(
                measure = past.measure,
                size = past.size,
                max = past.max,
                "a custom-data edit was rejected; the session could not be stored with it"
            );
            return None;
        }
        self.modified = true;
        Some(result)
    }
}

/// Run `f` against `custom` as an object (a bag stored as another JSON type
/// is replaced by an empty object first), and answer what `f` returned with
/// the bag as it was before `f` ran. The two are compared by value, not by
/// serialized length: a nonce rotated to one of the same length, or an OAuth
/// state swapped for another, changes nothing in the length and everything
/// in the bag. The library's own records are out of the reach of `f`
/// ([`keeping_records`](crate::session::data::keeping_records)).
fn edit_custom<F, T>(custom: &mut serde_json::Value, f: F) -> (T, serde_json::Value)
where
    F: FnOnce(&mut serde_json::Map<String, serde_json::Value>) -> T,
{
    if !custom.is_object() {
        *custom = serde_json::Value::Object(serde_json::Map::new());
    }
    let before = custom.clone();
    let result = crate::session::data::keeping_records(custom, |custom| {
        let obj = custom
            .as_object_mut()
            .expect("custom forced to object above");
        f(obj)
    });
    (result, before)
}
