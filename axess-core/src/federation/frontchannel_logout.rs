//! OIDC Front-Channel Logout.
//!
//! The IdP redirects the user's browser (via iframe or top-level redirect) to the
//! application's front-channel logout endpoint, passing `sid` and/or `iss` as
//! query parameters. The application invalidates the matching session and returns
//! a minimal response.
//!
//! # Security
//!
//! Front-channel logout has **no cryptographic binding** to the user's
//! original ID token. The `iss`/`sid` arrive as plain GET query parameters.
//! Structural defenses to layer:
//!
//! 1. **Known-issuer allowlist (this handler).** Requests for unknown
//!    issuers are rejected before any sid_map touch.
//! 2. **Session binding (the default).** Knowing an `(iss, sid)` pair is not
//!    proof of being the user it names. [`BoundFrontChannelLogoutHandler::new`]
//!    returns a [`BoundFrontChannelLogoutHandler`], whose route takes the
//!    caller's session and ends a session only when the request carries
//!    that very session's cookie. The price: a browser that does not send the
//!    session cookie on the IdP's iframe (third-party cookie blocking,
//!    `SameSite=Lax`) ends nothing, so use back-channel logout alongside.
//! 3. **`SameSite=Lax/Strict` session cookies (your axum layer).** These
//!    protect the bound route, which needs the cookie. They do **not**
//!    protect the unbound route
//!    ([`FrontChannelLogoutHandler::new_unbound`]): it reads no cookie, so a
//!    GET from anywhere, a plain `<img src>` included, carrying a leaked
//!    `?iss=…&sid=…` ends that session whatever the cookie's attributes.
//! 4. **Rate limiting (REQUIRED).** Even with (1)+(2), a leaked sid is
//!    a denial-of-session primitive. Gate the route with a
//!    [`RateLimiter`] keyed at minimum on the client address
//!    ([`RateLimiter::by_client_address`]); do this even on the prototype
//!    path. Recommended ceiling: 60 req / minute per client address.
//!
//! [`RateLimiter`]: crate::middleware::ratelimit::RateLimiter
//! [`RateLimiter::by_client_address`]: crate::middleware::ratelimit::RateLimiter::by_client_address
//!
//! # A logout before the login is complete
//!
//! A front-channel logout is not noted for a login that has no session yet, as
//! a back-channel one is
//! ([`note_logout`](crate::federation::sid_store::SidStore::note_logout)):
//! nothing says that the provider sent it, and a note would let anybody refuse
//! a person's login.
//!
//! # Setup
//!
//! ```
//! use axess_core::SessionRegistryAdapter;
//! use axess_core::federation::frontchannel_logout::{
//!     BoundFrontChannelLogoutHandler, FrontChannelLogoutHandler,
//! };
//! use axess_core::stack::{Guarded, Stacked};
//! use axum::{Router, routing::get};
//! use std::{collections::HashSet, sync::Arc};
//!
//! # #[cfg(not(feature = "testing"))]
//! # fn main() {}
//! # #[cfg(feature = "testing")]
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # use axess_core::{InMemoryBackend, MemorySessionRegistry, authn::AuthnService};
//! # use axum::{body::Body, http::{Request, StatusCode}};
//! # use tower::ServiceExt;
//! # let registry = MemorySessionRegistry::new();
//! # let authn = AuthnService::builder_from_backend(InMemoryBackend::new())
//! #     .with_registry(registry.clone())
//! #     .build();
//! // The registry the service was built with, and the issuers of its providers.
//! let registry = Arc::new(SessionRegistryAdapter(registry));
//! let known_issuers = HashSet::from(["https://idp.example.com".to_string()]);
//!
//! // Bound to the caller's own session, on a route inside the sessions:
//! let bound = BoundFrontChannelLogoutHandler::new(
//!     authn.sid_map(),
//!     registry.clone(),
//!     known_issuers.clone(),
//! );
//! let routes: Router<Stacked<Guarded>> =
//!     Router::new().route("/auth/frontchannel-logout", bound.method_router());
//!
//! // The named opt-out: no session check, so anyone who holds an `(iss, sid)`
//! // pair can end that session. Behind a rate limit only.
//! let unbound = FrontChannelLogoutHandler::new_unbound(authn.sid_map(), registry, known_issuers);
//! let open: Router = Router::new()
//!     .route(
//!         "/auth/frontchannel-logout",
//!         get(FrontChannelLogoutHandler::handle_frontchannel_logout),
//!     )
//!     .with_state(unbound);
//! # assert!(routes.has_routes());
//! # for (iss, status) in [("idp.example.com", StatusCode::OK), ("other.example.com", StatusCode::BAD_REQUEST)] {
//! #     let uri = format!("/auth/frontchannel-logout?sid=s-1&iss=https://{iss}");
//! #     let answer = open.clone().oneshot(Request::get(uri).body(Body::empty())?).await?;
//! #     assert_eq!(answer.status(), status);
//! # }
//! # Ok(())
//! # }
//! ```
//!
//! [`method_router`](BoundFrontChannelLogoutHandler::method_router) shows whose
//! session the bound route ends.
//!
//! # Differences from back-channel logout
//!
//! - **GET** request with query parameters (no JWT, no signature verification).
//! - Typically loaded in a hidden iframe by the IdP's logout page.
//! - The response is an HTML page for the iframe, sent with
//!   `Cache-Control: no-store` so that the next logout is asked for again.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use std::collections::HashSet;
use std::sync::Arc;

use super::backchannel_logout::SidKey;
use super::log_field::loggable;
use super::sid_map::SidMap;
use super::sid_store::SidStore;
use crate::session::extractor::ReadOnlySession;
use crate::session::id::SessionKey;
use crate::session::store::{SessionRevoker, note_revocation};

/// Query parameters for the OIDC front-channel logout endpoint.
#[derive(Deserialize)]
pub struct FrontChannelLogoutParams {
    /// OIDC session ID: identifies which session to invalidate.
    pub sid: Option<String>,
    /// Issuer that initiated the logout (for validation / logging).
    pub iss: Option<String>,
}

/// Axum handler for OIDC Front-Channel Logout.
///
/// Mount as a `GET` route at e.g. `/auth/frontchannel-logout`.
///
/// # Security
///
/// The handler validates that the `iss` parameter matches a registered OAuth
/// provider before processing the logout. Requests without `iss` or with an
/// unknown issuer are rejected with 400 Bad Request. This prevents
/// unauthenticated logout attacks from unknown origins.
///
/// # Limitations
///
/// Per the OIDC spec, front-channel logout is a GET loaded in an iframe.
/// Browsers do not send `Origin` headers on iframe navigations, so origin
/// validation is not possible. The `iss` + `sid` validation is the
/// spec-compliant defense. For stronger guarantees, prefer back-channel
/// logout (signed JWT with JWKS verification).
#[derive(Clone)]
pub struct FrontChannelLogoutHandler {
    /// Shared `sid` → `(user_id, session_id)` map.
    sid_map: Arc<dyn SidStore>,
    /// Session registry for invalidating sessions.
    registry: Arc<dyn SessionRevoker>,
    /// Known issuer URLs: only these can trigger logout.
    known_issuers: Arc<HashSet<String>>,
}

/// A [`FrontChannelLogoutHandler`] that ends a session only when it is the
/// request's own, made by [`BoundFrontChannelLogoutHandler::new`].
///
/// Its only route, [`method_router`](Self::method_router), takes the
/// caller's session, so it is routed only on a router of a level inside the
/// session; there is no route through which the session check could be
/// skipped.
#[derive(Clone)]
pub struct BoundFrontChannelLogoutHandler {
    handler: FrontChannelLogoutHandler,
}

/// Longest `iss` or `sid` the handler reads, in bytes. A real `sid` is a
/// UUID or a short opaque string; a longer one is refused before it is
/// looked up or logged.
const MAX_PARAM_BYTES: usize = 256;

impl BoundFrontChannelLogoutHandler {
    /// Create a front-channel logout handler bound to the caller's session:
    /// it ends the session a `sid` maps to only when that is the request's
    /// own. Route [`method_router`](Self::method_router) inside the
    /// sessions.
    ///
    /// `known_issuers` should contain the issuer URLs of all registered OAuth
    /// providers. Requests from unknown issuers are rejected.
    #[must_use]
    pub fn new(
        sid_map: SidMap,
        registry: Arc<dyn SessionRevoker>,
        known_issuers: HashSet<String>,
    ) -> Self {
        Self {
            handler: FrontChannelLogoutHandler::new_unbound(sid_map, registry, known_issuers),
        }
    }

    /// Read the `sid` mappings from `store`; see
    /// [`FrontChannelLogoutHandler::with_sid_store`].
    #[must_use]
    pub fn with_sid_store(mut self, store: Arc<dyn SidStore>) -> Self {
        self.handler = self.handler.with_sid_store(store);
        self
    }
}

impl FrontChannelLogoutHandler {
    /// Create a front-channel logout handler that checks nothing about the
    /// request's session: anyone who holds an `(iss, sid)` pair, and an `iss`
    /// and `sid` appear in URLs, history and referrers, ends that session.
    /// `SameSite` does not help, since the route reads no cookie.
    ///
    /// Use it only where the IdP's iframe cannot carry the session cookie
    /// and a forged logout is an accepted cost, behind a rate limit; prefer
    /// [`BoundFrontChannelLogoutHandler::new`], or back-channel logout.
    pub fn new_unbound(
        sid_map: SidMap,
        registry: Arc<dyn SessionRevoker>,
        known_issuers: HashSet<String>,
    ) -> Self {
        Self {
            sid_map: Arc::new(sid_map),
            registry,
            known_issuers: Arc::new(known_issuers),
        }
    }

    /// Read the `sid` mappings from `store` instead of the [`SidMap`] the
    /// constructor took (pass
    /// [`AuthnService::sid_store`](crate::authn::service::AuthnService::sid_store)).
    #[must_use]
    pub fn with_sid_store(mut self, store: Arc<dyn SidStore>) -> Self {
        self.sid_map = store;
        self
    }

    /// The `iss` and `sid` of a request, when both are present and within
    /// [`MAX_PARAM_BYTES`] and the issuer is one this handler knows.
    fn accepted_params<'p>(
        &self,
        params: &'p FrontChannelLogoutParams,
    ) -> Result<(&'p str, &'p str), StatusCode> {
        let Some(iss) = params.iss.as_deref() else {
            tracing::warn!("front-channel logout: missing iss parameter; rejecting");
            return Err(StatusCode::BAD_REQUEST);
        };
        let Some(sid) = params.sid.as_deref() else {
            tracing::warn!("front-channel logout: missing sid parameter; rejecting");
            return Err(StatusCode::BAD_REQUEST);
        };
        if iss.len() > MAX_PARAM_BYTES || sid.len() > MAX_PARAM_BYTES {
            tracing::debug!("front-channel logout: oversized iss or sid; rejecting");
            return Err(StatusCode::BAD_REQUEST);
        }
        if !self.known_issuers.contains(iss) {
            // Debug, not warn: the issuer is whatever the caller sent, on an
            // endpoint anyone can reach.
            tracing::debug!(
                iss = %loggable(iss),
                "front-channel logout: unknown issuer; rejecting"
            );
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok((iss, sid))
    }

    /// End the session `(iss, sid)` maps to. When `caller` is `Some`, only if
    /// the mapped session is the caller's own.
    ///
    /// The mapping holds the key the login registered; a step-up or another
    /// rotation since has moved the session to a new key, so the registry
    /// is asked for the key the session is under now
    /// ([`SessionRevoker::current_key`]), and that key is what the caller's
    /// is compared with and what is ended. A session the registry holds
    /// under no key has ended already, and nothing is ended.
    ///
    /// The session is ended in the registry first; it leaves its subject's
    /// record only then. A revocation the registry could not carry out, or a
    /// registry that could not be asked, is logged and leaves the record for
    /// a later logout. The mapping stays either way until it ages out or a
    /// login takes the sid over, so that a back-channel token for the same
    /// session names a session that has ended rather than nothing, which
    /// would widen it to the subject. The answer is the same empty page
    /// either way.
    pub(super) async fn end_by_sid(&self, iss: &str, sid: &str, caller: Option<&SessionKey>) {
        let key: SidKey = (iss.to_string(), sid.to_string());
        let found = match self.sid_map.get(&key, None).await {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!(
                    iss = %loggable(iss),
                    error = %e,
                    "front-channel logout: the sid store could not be read"
                );
                return;
            }
        };
        let Some((user_id, stored, _)) = found else {
            tracing::debug!(
                iss = %loggable(iss),
                "front-channel logout: sid not found in sid map (session may already be invalidated)"
            );
            return;
        };
        let current = match self.registry.current_key(&user_id, &stored).await {
            Ok(Some(current)) => current,
            Ok(None) => {
                tracing::debug!(
                    iss = %loggable(iss),
                    "front-channel logout: the session this sid maps to has ended already"
                );
                self.forget_subject(iss, &user_id, &stored).await;
                return;
            }
            Err(e) => {
                tracing::warn!(
                    iss = %loggable(iss),
                    error = %e,
                    "front-channel logout: the registry could not be asked"
                );
                return;
            }
        };
        if caller.is_some_and(|caller| *caller != current) {
            tracing::debug!(
                iss = %loggable(iss),
                "front-channel logout: the request's session is not the one this sid maps to; \
                 ignoring"
            );
            return;
        }
        tracing::info!(
            user_id = %user_id,
            iss = %loggable(iss),
            "front-channel logout: invalidating session by OIDC sid"
        );
        let revoked = self.registry.invalidate_session(&user_id, &current).await;
        if revoked.is_ok() {
            self.forget_subject(iss, &user_id, &stored).await;
        }
        note_revocation(revoked, "front-channel logout");
    }

    /// Drop an ended session from its subject's record.
    async fn forget_subject(
        &self,
        iss: &str,
        user_id: &crate::authn::ids::UserId,
        session: &SessionKey,
    ) {
        if let Err(e) = self
            .sid_map
            .forget_subject_session(iss, user_id, session)
            .await
        {
            tracing::warn!(
                error = %e,
                "front-channel logout: the ended session stays on its subject's record"
            );
        }
    }

    /// The empty page an iframe renders.
    fn iframe_response() -> Response {
        (
            StatusCode::OK,
            [("cache-control", "no-store")],
            Html("<!DOCTYPE html><html><body></body></html>"),
        )
            .into_response()
    }

    /// `GET /auth/frontchannel-logout?sid=...&iss=...`
    ///
    /// Invalidates the session matching the given `sid`. Returns a minimal
    /// HTML response suitable for iframe embedding.
    pub async fn handle_frontchannel_logout(
        State(handler): State<FrontChannelLogoutHandler>,
        Query(params): Query<FrontChannelLogoutParams>,
    ) -> Response {
        handler.respond(&params, None).await
    }

    /// Check the parameters, end the session they name (only `caller`'s, when
    /// given), and answer with the iframe page or the refusal.
    async fn respond(
        &self,
        params: &FrontChannelLogoutParams,
        caller: Option<&SessionKey>,
    ) -> Response {
        let (iss, sid) = match self.accepted_params(params) {
            Ok(pair) => pair,
            Err(status) => return status.into_response(),
        };
        self.end_by_sid(iss, sid, caller).await;
        Self::iframe_response()
    }
}

impl BoundFrontChannelLogoutHandler {
    /// `GET /auth/frontchannel-logout?sid=...&iss=...` for a route inside the
    /// sessions: ends the session the `sid` maps to only when it is the
    /// request's own session. Route it on a router of a level inside the
    /// session (`.route(path, bound.method_router())`), where the request's
    /// session is read.
    ///
    /// Knowing a `sid` (it travels in browser history and referrers) is not
    /// proof of being the user it names. This route takes the caller's
    /// session from the cookie and ignores a `sid` that maps to anyone else's
    /// session, answering the same empty page either way, so the response
    /// does not say whether the `sid` exists.
    ///
    /// ```
    /// use axess_core::SessionRegistryAdapter;
    /// use axess_core::federation::frontchannel_logout::BoundFrontChannelLogoutHandler;
    /// use axess_core::stack::{SessionOnly, Stacked};
    /// use axum::Router;
    /// use std::{collections::HashSet, sync::Arc};
    ///
    /// # #[cfg(not(feature = "testing"))]
    /// # fn main() {}
    /// # #[cfg(feature = "testing")]
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use axess_core::authn::{AuditContext, AuthnService, RequestAudit};
    /// # use axess_core::testing::{fixtures::serve_session_only, test_signing_key};
    /// # use axess_core::{InMemoryBackend, MemorySessionRegistry, MemorySessionStore, session::AuthSession};
    /// # use axum::{body::Body, http::{HeaderValue, Request, header}, routing::get};
    /// # use tower::ServiceExt;
    /// # let backend = InMemoryBackend::new()
    /// #     .with_default_tenant("acme", "Acme Inc.")
    /// #     .with_user_password("alice", "acme", "Sample2+");
    /// # let registry = MemorySessionRegistry::new();
    /// # let authn = AuthnService::builder_from_backend(backend)
    /// #     .with_registry(registry.clone())
    /// #     .build();
    /// let bound = BoundFrontChannelLogoutHandler::new(
    ///     authn.sid_map(),
    ///     Arc::new(SessionRegistryAdapter(registry)),
    ///     HashSet::from(["https://idp.example.com".to_string()]),
    /// );
    /// let logout: Router<Stacked<SessionOnly>> =
    ///     Router::new().route("/auth/frontchannel-logout", bound.method_router());
    /// # // The session of a login, mapped to the IdP's as `complete_oauth_login` maps it.
    /// # let service = authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    /// # let sid_map = authn.sid_map();
    /// # let login = get(async move |session: AuthSession| {
    /// #     let login = service.login_with_password("alice", "acme", "Sample2+", &session).await;
    /// #     let (key, at) = (session.session_key().await, axess_clock::testing::MockClock::reference_time());
    /// #     let sid = ("https://idp.example.com".to_string(), "sid-of-alice".to_string());
    /// #     let user = session.user_id().await.unwrap_or_else(axess_core::authn::UserId::system);
    /// #     sid_map.insert(sid, "idp-alice", None, user, key, at);
    /// #     login.is_ok().to_string()
    /// # });
    /// # let whoami = get(async |session: AuthSession| session.is_authenticated().await.to_string());
    /// # let sessions = authn.sessions(MemorySessionStore::new(), test_signing_key(1))?;
    /// # let app = serve_session_only(logout.route("/login", login).route("/whoami", whoami), sessions);
    /// # let send = async |path: &str, cookie: &HeaderValue| {
    /// #     let request = Request::get(path).header(header::COOKIE, cookie).body(Body::empty());
    /// #     app.clone().oneshot(request.map_err(axum::Error::new)?).await.map_err(axum::Error::new)
    /// # };
    /// # let no_cookie = HeaderValue::from_static("");
    /// # let signed_in = send("/login", &no_cookie).await?;
    /// # let alice = signed_in.headers().get(header::SET_COOKIE).ok_or("a cookie")?.clone();
    /// # let alice_is_signed_in = async || {
    /// #     let answer = send("/whoami", &alice).await?;
    /// #     Ok::<_, axum::Error>(axum::body::to_bytes(answer.into_body(), 16).await? == "true")
    /// # };
    ///
    /// // `alice` signed in, and the IdP calls that session `sid-of-alice`.
    /// let path = "/auth/frontchannel-logout?iss=https://idp.example.com&sid=sid-of-alice";
    ///
    /// // A request without her cookie, from whoever learned the `sid`.
    /// assert!(send(path, &no_cookie).await?.status().is_success());
    /// assert!(alice_is_signed_in().await?);
    ///
    /// // One with it. The IdP's iframe sends it only where the session cookie
    /// // is `SameSite=None` and her browser allows third-party cookies.
    /// assert!(send(path, &alice).await?.status().is_success());
    /// assert!(!alice_is_signed_in().await?);
    /// # Ok(())
    /// # }
    /// ```
    pub fn method_router<S>(&self) -> axum::routing::MethodRouter<S>
    where
        S: crate::stack::StackState<Level: crate::stack::InSession>,
    {
        let bound = self.clone();
        axum::routing::get(
            move |session: ReadOnlySession, Query(params): Query<FrontChannelLogoutParams>| {
                let bound = bound.clone();
                async move { bound.handle(&session, &params).await }
            },
        )
    }

    /// The answer for `session` and `params`.
    async fn handle(
        &self,
        session: &ReadOnlySession,
        params: &FrontChannelLogoutParams,
    ) -> Response {
        // The key the registry holds the request's session under, which is
        // what the registry answers for the key the sid store holds.
        let caller = session.registered_key().await;
        self.handler.respond(params, Some(&caller)).await
    }
}

#[cfg(test)]
mod tests;
