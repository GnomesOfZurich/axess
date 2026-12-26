//! The session extractors: [`AuthSession`], which reads and writes the
//! request's session, and [`ReadOnlySession`], which only reads it.
//!
//! Both are extractors of the stack: `AuthSession` of the routes CSRF has
//! checked or that opted out of CSRF by name (`Guarded`, `SessionOnly`), and
//! `ReadOnlySession` of every level inside the session, the guarded slot's
//! gates (`BeforeCsrf`) among them. Changes are flushed to the session store
//! by the session layer after the handler returns.

use crate::authn::factor::FactorStep;
use crate::authn::ids::{TenantId, UserId};
use crate::session::{
    data::{AuthState, Impersonation, SessionData},
    id::SessionKey,
    layer::SessionHandle,
};
use crate::stack::{InSession, SessionState, StackState};
use axess_clock::Timestamp;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;

/// The request's session, read and written: an extractor of the routes
/// inside the session that CSRF has checked, or that opted out of CSRF by
/// name.
///
/// ```text
/// async fn my_handler(session: AuthSession) -> impl IntoResponse { ... }
/// ```
///
/// Its reads are [`ReadOnlySession`]'s, which it dereferences to, so a
/// helper that takes `&ReadOnlySession` takes `&session`. Changes are
/// committed to the store automatically when the response is sent. A gate
/// in the guarded assembly's slot runs before CSRF and cannot take it: a
/// write there would be one CSRF never saw.
///
/// A handler cannot mark a session authenticated: the transition out of the
/// anonymous state belongs to [`AuthnService`](crate::authn::service::AuthnService),
/// which checks the account, the tenant and the registry first. The method
/// that does it is crate-private.
///
/// ```compile_fail,E0624
/// use axess_core::authn::ids::{TenantId, UserId};
/// use axess_core::session::extractor::AuthSession;
///
/// async fn handler(
///     session: AuthSession,
///     user: UserId,
///     tenant: TenantId,
///     now: axess_clock::Timestamp,
/// ) {
///     session.set_authenticated(user, tenant, now).await;
/// }
/// ```
#[derive(Clone)]
pub struct AuthSession(pub(crate) ReadOnlySession);

/// The request's session, read only: an extractor of every level inside
/// the session, the guarded slot's gates included, which run before CSRF
/// has checked a cross-site write.
///
/// It has the reads of the session and none of its writes. Two reads mark
/// a fresh guest to be stored, so that the key they answer names a row:
/// [`session_key`](Self::session_key) and
/// [`registered_key`](Self::registered_key); the mark changes nothing for a
/// stored session.
#[derive(Clone)]
pub struct ReadOnlySession(pub(crate) SessionHandle);

impl std::ops::Deref for AuthSession {
    type Target = ReadOnlySession;

    fn deref(&self) -> &ReadOnlySession {
        &self.0
    }
}

/// Identity bundle returned by [`ReadOnlySession::snapshot`]. All
/// fields are read under a single `RwLock::read()` acquisition.
#[derive(Clone, Debug)]
pub struct AuthSnapshot {
    /// Identifier of the authenticated user.
    pub user_id: UserId,
    /// Tenant the user belongs to.
    pub tenant_id: TenantId,
    /// The key of the session: the name its store row, its registry entry
    /// and its audit records carry. The session's id, the value its cookie
    /// carries, is held by the session layer alone.
    pub session_key: SessionKey,
    /// When the person last proved presence: the login, or the latest
    /// step-up. What recency checks read.
    pub authn_time: Timestamp,
    /// When the login that created the session completed: what the
    /// absolute age cap counts from. A step-up does not move it.
    pub signed_in_at: Timestamp,
    /// The administrator acting in the user's name, and since when; `None`
    /// for the user's own session. See [`ReadOnlySession::impersonation`].
    pub impersonation: Option<Impersonation>,
    /// How long, from when the snapshot was taken, until the session layer
    /// ends the session at an age cap
    /// ([`SessionConfig::max_authenticated_age`](crate::session::SessionConfig::max_authenticated_age),
    /// [`Sessions::with_max_impersonation_age`](crate::session::Sessions::with_max_impersonation_age)):
    /// what a connection that outlives the request is held to. `None` when no
    /// cap applies. An idle session may end sooner, and so may one that is
    /// revoked.
    pub remaining: Option<std::time::Duration>,
}

impl ReadOnlySession {
    /// The handle of the request's session.
    pub(crate) fn handle(&self) -> &SessionHandle {
        &self.0
    }

    /// Return the user ID of an authenticated session, `None` for every other
    /// state.
    ///
    /// A session in the middle of a login (identified, awaiting a factor, or
    /// blocked on a workflow) answers `None`, so the value is safe to use as
    /// an authorization principal. The login pipeline reads the user of a
    /// partly logged-in session with
    /// [`pending_user_id`](Self::pending_user_id).
    ///
    /// **Prefer [`snapshot`](Self::snapshot)** when the handler needs more
    /// than one identity field; a single `snapshot().await` acquires the
    /// read lock once and returns `user_id` + `tenant_id` + `session_key` +
    /// `authn_time` together.
    #[doc(hidden)]
    pub async fn user_id(&self) -> Option<UserId> {
        let guard = self.handle().0.read().await;
        match &guard.data.auth_state {
            AuthState::Authenticated { user_id, .. } => Some(*user_id),
            _ => None,
        }
    }

    /// Return the tenant ID of an authenticated session, `None` for every
    /// other state. See [`user_id`](Self::user_id).
    #[doc(hidden)]
    pub async fn tenant_id(&self) -> Option<TenantId> {
        let guard = self.handle().0.read().await;
        match &guard.data.auth_state {
            AuthState::Authenticated { tenant_id, .. } => Some(*tenant_id),
            _ => None,
        }
    }

    /// Return the user ID the session is in the middle of logging in as, if
    /// any (identified, authenticating, pending a workflow or authenticated).
    ///
    /// The value is a claim until the login completes: use it for audit
    /// attribution and for driving the login pipeline, never as an
    /// authorization principal.
    pub async fn pending_user_id(&self) -> Option<UserId> {
        self.0
            .0
            .read()
            .await
            .data
            .auth_state
            .pending_user_id()
            .cloned()
    }

    /// Return the tenant ID of the login in flight, if any. See
    /// [`pending_user_id`](Self::pending_user_id).
    pub async fn pending_tenant_id(&self) -> Option<TenantId> {
        self.handle()
            .0
            .read()
            .await
            .data
            .auth_state
            .tenant_id()
            .cloned()
    }

    /// Return `true` if the session is fully authenticated.
    pub async fn is_authenticated(&self) -> bool {
        self.handle()
            .0
            .read()
            .await
            .data
            .auth_state
            .is_authenticated()
    }

    /// Whether this request may belong to a session that could not be
    /// checked: it brought a session cookie, and the session store, the
    /// session registry (under
    /// [`UnknownLiveness::Reject`](crate::session::UnknownLiveness::Reject))
    /// or a store behind its device key's proof did not answer. It then runs
    /// as a guest's, with the client's session as it was: nothing of this
    /// request's session is stored and no session cookie is set, whatever the
    /// handler writes to it. The calls of the service that begin or complete a
    /// sign-in refuse it
    /// ([`AuthnError::SessionUnverified`](crate::authn::AuthnError::SessionUnverified)); a
    /// handler that must not lose a write of its own calls
    /// [`must_persist`](AuthSession::must_persist) and is answered 503 in
    /// place of its response.
    ///
    /// The gates answer such a request 503 with a `Retry-After`, where they
    /// refuse a guest as not signed in. A handler that decides on
    /// [`snapshot`](Self::snapshot) or
    /// [`is_authenticated`](Self::is_authenticated) itself asks this before
    /// it tells a person that they are signed out:
    /// [`SessionUnverified`](crate::authn::SessionUnverified) is the answer
    /// the gates give.
    pub async fn is_unverified(&self) -> bool {
        self.handle().is_unverified().await
    }

    /// Refuse a request whose session could not be checked: what every call
    /// that begins or completes something on the session asks first.
    pub(crate) async fn require_checked(&self) -> Result<(), crate::authn::SessionUnverified> {
        if self.is_unverified().await {
            return Err(crate::authn::SessionUnverified);
        }
        Ok(())
    }

    /// The administrator who is impersonating the user this session is
    /// authenticated as, also while it waits for the factor of a step-up, or
    /// `None` for an ordinary session.
    ///
    /// Set by `begin_impersonation` as part of the authenticated state, so
    /// it survives anything done to the custom data and ends only with the
    /// state (`end_impersonation`, logout, a new login). The library refuses
    /// refresh token issuance and passkey enrolment or deletion for such a
    /// session unless the service was built with
    /// `with_impersonated_credential_changes_allowed`, and every audit row a
    /// request under impersonation writes names the administrator as
    /// actor. Check it before anything else an administrator should not do
    /// in a user's name, a TOTP enrolment or new recovery codes among them:
    /// those are written through the `FactorStore`, where no session is
    /// asked. The session's authentication time and its login
    /// time are the administrator's, not a fresh login's, and so is its
    /// device: the browser is the administrator's, and nothing about it is
    /// recorded for the user. [`impersonation`](Self::impersonation) also
    /// says since when.
    pub async fn impersonator(&self) -> Option<UserId> {
        self.impersonation().await.map(|i| i.admin)
    }

    /// The impersonating administrator and when the impersonation began, or
    /// `None` for an ordinary session. See [`impersonator`](Self::impersonator).
    pub async fn impersonation(&self) -> Option<Impersonation> {
        self.handle().0.read().await.data.auth_state.impersonation()
    }

    /// What each factor of the authenticated session proved, and when: the
    /// most recent proof of each kind. Empty for a session that is not
    /// authenticated, one that verified no factor (impersonation, signup) and
    /// one stored before the record existed. Build the Cedar `assurance`
    /// attribute from it with
    #[cfg_attr(
        feature = "authz",
        doc = "[`AssuranceContext::from_session`](crate::authz::assurance::AssuranceContext::from_session)."
    )]
    #[cfg_attr(not(feature = "authz"), doc = "`AssuranceContext::from_session`.")]
    pub async fn assurance(&self) -> Vec<crate::authn::assurance::FactorAssurance> {
        self.handle()
            .0
            .read()
            .await
            .data
            .auth_state
            .assurance()
            .to_vec()
    }

    /// Clone the current authentication state enum. The ids in it are
    /// `Copy` and the method name is an `Arc<str>`; a login in flight also
    /// clones its lists of remaining and completed factors.
    pub async fn auth_state(&self) -> AuthState {
        self.handle().0.read().await.data.auth_state.clone()
    }

    /// Destructure an [`AuthState::Authenticating`] session into its
    /// `(user_id, tenant_id, remaining_factors)` triple. Returns `None`
    /// for any other [`AuthState`] variant (Guest / Identifying /
    /// Authenticated / PendingWorkflow).
    ///
    /// Service-side callers in the multi-factor pipeline (`begin_login`,
    /// `prepare_factor`, `verify_factor`) all need this triple to make
    /// progress and treat any other state as the canonical
    /// [`AuthnError::NoFlow`](crate::authn::error::AuthnError::NoFlow),
    /// typically `session.authenticating_state().await.ok_or(AuthnError::NoFlow)?`.
    /// This destructuring was lifted out of `AuthnService` because it
    /// has no service dependency; it belongs alongside the other
    /// session-state accessors here.
    ///
    /// Single-acquisition: the read lock is taken once and the entire
    /// triple is built under it, matching [`snapshot`](Self::snapshot)'s
    /// shape rather than the older "`auth_state().await` then match"
    /// pattern that incurred two lock acquisitions and an extra
    /// `AuthState::clone`.
    pub async fn authenticating_state(&self) -> Option<(UserId, TenantId, Vec<FactorStep>)> {
        let guard = self.handle().0.read().await;
        match &guard.data.auth_state {
            AuthState::Authenticating {
                user_id,
                tenant_id,
                remaining,
                ..
            } => Some((*user_id, *tenant_id, remaining.clone())),
            _ => None,
        }
    }

    /// The key this session is stored, registered and recorded under, and
    /// the one name of the session a handler can read: the session's id,
    /// the value its cookie carries, never leaves the session layer.
    ///
    /// Reading the key marks the session as needed beyond this request, so
    /// a cookieless request that keys something on it still gets a stored
    /// session and a cookie.
    pub async fn session_key(&self) -> SessionKey {
        let mut guard = self.handle().0.write().await;
        guard.needs_persist = true;
        *guard.session.key()
    }

    /// The key without the mark, for observers (the audit context) that
    /// record the session but key nothing durable on it: calling
    /// [`session_key`](Self::session_key) there would make every cookieless
    /// request that merely passes through them store a session.
    pub(crate) async fn peek_session_key(&self) -> SessionKey {
        *self.handle().0.read().await.session.key()
    }

    /// Return the resolved [`crate::authn::ids::DeviceId`] for this session, if the device
    /// subsystem populated it and it holds for the person at the session's
    /// browser. `None` when the `device` feature is disabled, when the
    /// resolver did not run for this request, when the request did not
    /// match a known device, and for the rest of a request in which another
    /// person signed in on a signed-in session: the device was resolved for
    /// the first person. [`data`](Self::data) shows the raw field.
    ///
    /// Single-acquisition read; cheap when the device subsystem is in
    /// use because `DeviceId` is a 16-byte `Copy` UUID newtype.
    pub async fn device_id(&self) -> Option<crate::authn::ids::DeviceId> {
        self.handle().0.read().await.device_in_force()
    }

    /// Whether this request runs as a session bound to a device key and
    /// proved that key: the session's
    /// [`key_binding`](crate::session::SessionData::key_binding) names the
    /// tenant, the device and the key, and the session layer verified a
    /// proof by exactly that key on this request (a proof cookie, or a
    /// request proof), whether or not the request also presented the
    /// device's token. Only a binding in force counts
    /// ([`SessionData::key_binding_in_force`]): `false` from the moment
    /// another person signs in or a new login begins on the session, in the
    /// same request. `false` for a session that is not bound, and for a
    /// bound one served without a proof, which happens only under
    /// [`KeyBindingPolicy::Off`](crate::device_key::KeyBindingPolicy). On
    /// the request that registers a key it is still `false`: the binding is
    /// made by that request, and proven from the next. What a Cedar policy
    /// reads through
    #[cfg_attr(
        feature = "authz",
        doc = "[`StandardRequestContext::with_key_bound`](crate::authz::StandardRequestContext::with_key_bound)."
    )]
    #[cfg_attr(
        not(feature = "authz"),
        doc = "`StandardRequestContext::with_key_bound`."
    )]
    pub async fn key_bound(&self) -> bool {
        let inner = self.handle().0.read().await;
        let data = &inner.data;
        data.key_binding_in_force().is_some() && data.key_proven
    }

    /// Set when the request presented the cookie of a session bound to a
    /// device key and no proof of the key, and so runs as a guest; `None`
    /// for every other request, and under
    /// [`KeyBindingPolicy::Off`](crate::device_key::KeyBindingPolicy).
    ///
    /// The session it named is untouched and is served again to a request
    /// that proves the key. An application asks this before it answers a
    /// guest with a login page: a browser that could not refresh its proof
    /// says why in
    /// [`refresh_skipped`](crate::device_key::MissingKeyProof::refresh_skipped)
    /// and needs a page that says to try again. Whoever copied the cookie
    /// can say the same, so serve such a request nothing a guest is not
    /// served.
    ///
    /// Write nothing to the session of such a request. A guest session that
    /// is written gets a cookie of its own, which takes the place of the
    /// bound session's in the browser and signs its user out. A sign-out on
    /// such a request ends nothing, and
    /// [`logout`](crate::authn::service::RequestAuthnService::logout) says so
    /// with
    /// [`AuthnError::BoundSessionNotEnded`](crate::authn::AuthnError::BoundSessionNotEnded).
    pub async fn missing_key_proof(&self) -> Option<crate::device_key::MissingKeyProof> {
        self.handle().0.read().await.missing_key_proof
    }

    /// Return a clone of the full session data: the row as the request
    /// holds it, before the judgements the readers above make. A key
    /// binding or a device that does not hold for the person at the browser
    /// still shows here until the row is written; ask
    /// [`key_bound`](Self::key_bound) and [`device_id`](Self::device_id).
    pub async fn data(&self) -> SessionData {
        (*self.handle().0.read().await.data).clone()
    }

    /// Invoke `f` against a borrow of the current [`AuthState`]
    /// without cloning. Use this when the caller only needs to read a
    /// few fields. Avoids the full `AuthState::clone()` that
    /// [`auth_state`](Self::auth_state) performs (which clones the method
    /// name, the factor lists and the workflow state). For `AuthState::Authenticated`
    /// in particular this halves the per-request lock-held work in
    /// authenticated handlers that just need the user id.
    ///
    /// The closure runs while the session read lock is held, so do not
    /// `await` inside it on something that needs the same lock.
    pub async fn with_auth_state<F, T>(&self, f: F) -> T
    where
        F: FnOnce(&AuthState) -> T,
    {
        let guard = self.handle().0.read().await;
        f(&guard.data.auth_state)
    }

    /// Invoke `f` against a borrow of the full [`SessionData`]
    /// without cloning. Useful when reading several fields together,
    /// where `data()` would copy more than necessary. Same lock-held
    /// caveat as [`with_auth_state`](Self::with_auth_state). The data is the
    /// raw row, as [`data`](Self::data) says.
    pub async fn with_data<F, T>(&self, f: F) -> T
    where
        F: FnOnce(&SessionData) -> T,
    {
        let guard = self.handle().0.read().await;
        f(&guard.data)
    }

    /// Read all the common identity fields under a *single*
    /// read-lock acquisition. The previous pattern of calling
    /// `is_authenticated()` then `user_id()` then `tenant_id()` then
    /// `session_key()` from a typical authenticated handler took four
    /// `RwLock` reads per request: most contention-free, but each is a
    /// cross-await synchronization point. `snapshot()` collapses them
    /// into one acquisition.
    ///
    /// Returns `None` when the session is not authenticated.
    pub async fn snapshot(&self) -> Option<AuthSnapshot> {
        let guard = self.handle().0.read().await;
        match &guard.data.auth_state {
            AuthState::Authenticated {
                user_id,
                tenant_id,
                authn_time,
                signed_in_at,
                impersonator,
                ..
            } => Some(AuthSnapshot {
                user_id: *user_id,
                tenant_id: *tenant_id,
                session_key: *guard.session.key(),
                authn_time: *authn_time,
                signed_in_at: *signed_in_at,
                impersonation: *impersonator,
                remaining: guard
                    .shared
                    .ages
                    .as_ref()
                    .and_then(|caps| caps.remaining(*signed_in_at, impersonator.as_ref())),
            }),
            _ => None,
        }
    }

    // ── State mutation helpers ─────────────────────────────────────────────────

    /// Return `(user_id, tenant_id)` if the session is fully authenticated, `None` otherwise.
    ///
    /// **Prefer [`snapshot`](Self::snapshot)**; it returns the full
    /// identity bundle (`user_id` + `tenant_id` + `session_key` +
    /// `authn_time`) under one lock acquisition. `authenticated_ids` is
    /// retained for the narrow case where the caller really only wants
    /// the pair.
    #[doc(hidden)]
    pub async fn authenticated_ids(&self) -> Option<(UserId, TenantId)> {
        let guard = self.handle().0.read().await;
        match &guard.data.auth_state {
            AuthState::Authenticated {
                user_id, tenant_id, ..
            } => Some((*user_id, *tenant_id)),
            _ => None,
        }
    }

    /// Read a value from the custom JSON bag.
    pub async fn get_custom(&self, key: &str) -> Option<serde_json::Value> {
        self.handle().0.read().await.data.custom.get(key).cloned()
    }
}

// ── Axum extractor impl ────────────────────────────────────────────────────────

/// Why a session extractor found no session: the request did not pass
/// through the session layer of the stack its state names, which a stack
/// never builds, or a layer rebuilt it without its extensions. Answered with
/// a 500 and logged.
#[derive(Debug)]
pub struct SessionMissing;

impl axum::response::IntoResponse for SessionMissing {
    fn into_response(self) -> axum::response::Response {
        tracing::error!(
            target: "axess::session",
            "a session reader found no session from the stack's session layer: the request was \
             not served inside a session assembly, or a layer rebuilt it without its \
             extensions; answering 500"
        );
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
        )
            .into_response()
    }
}

impl<S: SessionState> FromRequestParts<S> for AuthSession {
    type Rejection = SessionMissing;

    // The trait fixes the state parameter and this extractor reads none of
    // it, so it is taken as `_`.
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        AuthSession::from_carrier(parts)
    }
}

impl<S> FromRequestParts<S> for ReadOnlySession
where
    S: StackState<Level: InSession>,
{
    type Rejection = SessionMissing;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        AuthSession::from_carrier(parts).map(|session| session.0)
    }
}

#[cfg(feature = "device")]
mod device;
mod registered;
#[cfg(test)]
mod tests;
mod writes;
