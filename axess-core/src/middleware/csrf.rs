//! CSRF (Cross-Site Request Forgery) protection middleware.
//!
//! Implements the **signed double-submit cookie** pattern: the server issues
//! a token bound to the session's key via HMAC and the client must echo it back
//! on every state-changing request (POST/PUT/PATCH/DELETE) either as the
//! `X-CSRF-Token` header (AJAX) or the `_csrf` form field on
//! `application/x-www-form-urlencoded` bodies (HTML forms). The cookie
//! itself is sent automatically by the browser, but cannot be read or
//! forged by cross-origin code thanks to the same-origin policy.
//!
//! `multipart/form-data` bodies (file uploads) are NOT scanned for the
//! form field: extracting one field would parse the whole upload. Use
//! the header path for multipart. Field name and buffer cap are
//! configurable via [`CsrfConfig::form_field_name`](crate::middleware::csrf::CsrfConfig::form_field_name)
//! and [`CsrfConfig::form_body_limit`](crate::middleware::csrf::CsrfConfig::form_body_limit)
//! (default 64 KiB); requests that exceed the cap fail closed.
//!
//! Optional Origin/Referer validation via
//! [`CsrfConfig::require_origin`](crate::middleware::csrf::CsrfConfig::require_origin)
//! adds a second gate: state-changing requests must present an
//! `Origin` (or `Referer`-derived) matching one of the configured
//! allowed origins. Both the token check and the Origin check must
//! pass. Off by default: enabling it rejects bearer-token clients
//! (native mobile, server-to-server) that hit the same routes without
//! an `Origin` header.
//!
//! A WebSocket upgrade (a `GET` with `Upgrade: websocket`, which the token
//! check never sees) gets its own `Origin` gate, since a cross-site page can
//! open a socket with the user's cookies: with an allow-list configured it
//! must present an allowed `Origin`; without one it must come from the
//! request's own `Host` under the scheme the deployment serves (`https`
//! while `secure` is on). Either way it is refused with `403` otherwise.
//! An upgrade with no `Origin` is not a browser's and passes the host rule.
//! [`CsrfConfig::websocket_origin_check`](crate::middleware::csrf::CsrfConfig::websocket_origin_check)
//! turns the host rule off.
//!
//! The token is `HMAC(signing_key, "axess.csrf.v2" || 0x00 || nonce ||
//! session_key)`, where the label keeps the tag apart from any other HMAC
//! under the same key and `session_key` is the 32 bytes of the session's key
//! (the digest of its id that names it in the store; the id itself never
//! leaves the session layer), so it is bound to
//! the session that was current when it was minted: a token minted under one
//! session fails validation once the request carries a different session (e.g.
//! after the session is regenerated on login). A token stolen from
//! one session therefore cannot be replayed against another. Tokens are
//! constant-time verified against the cookie.
//!
//! # Where it runs
//!
//! CSRF is a step of the stack's guarded assembly, inside the session layer,
//! so it always sees the session the token is bound to:
//!
//! ```rust
//! # #[cfg(not(feature = "testing"))]
//! # fn main() {}
//! # #[cfg(feature = "testing")]
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # use axess_core::middleware::csrf::CsrfConfig;
//! # use axess_core::principal::SessionPrincipals;
//! # use axess_core::stack::{AuthStack, Guarded, Stacked};
//! # use axess_core::testing::{fixtures::TEST_PEER, test_edge, test_key, test_sessions};
//! # use axum::{Router, body::Body, http::{Request, StatusCode}, routing::post};
//! # use tower::ServiceExt;
//! # let (stack, csrf_key) = (AuthStack::new((), test_edge()), test_key(1));
//! # let sessions = test_sessions(axess_core::MemorySessionStore::new());
//! # let routes: Router<Stacked<Guarded>> = Router::new().route("/transfer", post(|| async {}));
//! let guarded = stack
//!     .guarded(routes)                      // Router<Stacked<Guarded, ..>>
//!     .csrf(CsrfConfig::new(csrf_key))      // inside the session layer
//!     // the session layer outside it
//!     .sessions(sessions, SessionPrincipals::session())?;
//! # let app = stack.edge(guarded).serve().into_test_router(TEST_PEER);
//! # let forged = Request::post("/transfer").body(Body::empty())?;
//! # assert_eq!(app.oneshot(forged).await?.status(), StatusCode::FORBIDDEN);
//! # Ok(())
//! # }
//! ```
//!
//! Its settings are checked there: a cookie setting no browser honours is
//! refused by `sessions(..)` with the setting named. A state-changing
//! request that reaches the CSRF step with no session is refused (403),
//! which a stack never builds.
//!
//! # Threat model
//!
//! - **Defends against:** CSRF on POST/PUT/PATCH/DELETE from cross-origin
//!   pages, including those served over the same eTLD+1 (where SameSite=Lax
//!   would not help).
//! - **Does NOT defend against:** XSS (an injected script can read the
//!   token), network MITM (use HTTPS + HSTS), or login CSRF (use a
//!   pre-session token strategy).
//!
//! # The token in a handler
//!
//! A handler of the guarded routes takes [`CsrfFormToken`] and injects it
//! into an HTML form, or hands it to a single-page app from an endpoint of
//! its own. Because the token is bound to the session's key, a client that
//! caches it across a session change (a login, which regenerates the
//! session) must take it again afterwards, or its first state-changing
//! request after the change is refused.
//!
//! **Rotating the session in the handler.** [`CsrfFormToken`] is bound to the
//! session's key as the request arrived. A handler that rotates the session
//! (a login) and then embeds a token in the page it renders takes
//! [`CsrfTokenIssuer`] and calls [`CsrfTokenIssuer::token`] *after*
//! rotating: it returns a token bound to the rotated key, and it is the very
//! token the stack sets as the response's cookie, so the embedded value and
//! the cookie always agree. Before any rotation `token()` returns the same
//! value as [`CsrfFormToken`].

use axess_rng::SecureRng;
use axum::{
    body::Body,
    http::{HeaderValue, Request, Response, StatusCode, header},
    response::IntoResponse,
};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tower::{Layer, Service};
use zeroize::Zeroize;

use crate::session::id::SessionKey;
use crate::session::layer::SessionHandle;

/// Default cookie name for the CSRF token when the cookie is `Secure`. The
/// `__Host-` prefix makes the browser refuse the cookie from any other host
/// or path, so a sibling subdomain cannot plant a CSRF cookie of its own.
pub const DEFAULT_CSRF_COOKIE: &str = "__Host-axess.csrf";

/// Cookie name used instead of [`DEFAULT_CSRF_COOKIE`] when the config does
/// not name a cookie and `Secure` is off: browsers drop a `__Host-` cookie
/// that is not `Secure`, so the unprefixed name is the one that still works.
pub const FALLBACK_CSRF_COOKIE: &str = "axess.csrf";

/// Default header name for the CSRF token on AJAX requests.
pub const DEFAULT_CSRF_HEADER: &str = "x-csrf-token";

/// Default form-field name for the CSRF token on HTML form submissions.
pub const DEFAULT_CSRF_FORM_FIELD: &str = "_csrf";

/// Default cap on buffered `application/x-www-form-urlencoded` bodies
/// during CSRF form-field extraction. Requests declaring a Content-Length
/// larger than this fail closed (413-shaped 403); requests without a
/// declared length are read up to this cap and then aborted.
pub const DEFAULT_CSRF_FORM_BODY_LIMIT: usize = 64 * 1024;

/// Number of random bytes in the token nonce. 32 bytes = 256 bits.
const TOKEN_NONCE_BYTES: usize = 32;

use crate::cookies::MAX_COOKIE_VALUE_BYTES;

/// Configuration of the stack's CSRF step, a guarded assembly's `csrf(..)`.
#[derive(Clone)]
pub struct CsrfConfig {
    /// Wiped when the last clone of the config drops.
    signing_key: Arc<TokenKey>,
    /// Source of every token nonce.
    rng: Arc<dyn SecureRng>,
    /// The name the adopter set; `None` takes the default that follows the
    /// `Secure` flag (see [`effective_cookie_name`](Self::effective_cookie_name)).
    cookie_name: Option<Arc<str>>,
    header_name: Arc<str>,
    form_field_name: Arc<str>,
    form_body_limit: usize,
    secure: bool,
    same_site: cookie::SameSite,
    path: Arc<str>,
    /// If populated, state-changing requests must present an `Origin`
    /// (or `Referer`-derived origin) matching one of these exact strings
    /// in addition to passing the token check.
    allowed_origins: Arc<[Arc<str>]>,
    /// Issue a token (and so store a session) on every request that arrives
    /// without one, whether or not a handler uses it.
    mint_on_every_request: bool,
    /// Without an allow-list, refuse a WebSocket upgrade whose `Origin` is
    /// not the request's own host and scheme.
    websocket_origin_check: bool,
    /// The request-guard sink, told of every refusal.
    metrics: Arc<dyn crate::metrics::RequestGuardMetrics>,
}

/// Whether [`CsrfConfig::require_origin`] should warn about entries it dropped.
///
/// True when *some* supplied origins canonicalized and some did not. The
/// all-failed case is an assert, not a warning, because it silently disables
/// the gate; a partial failure still leaves the gate armed, so it is
/// "suspicious but functional" and warns instead.
///
/// Lifted out of [`CsrfConfig::require_origin`] so the boolean guard is
/// observable in a unit test without depending on a tracing capture, matching
/// `should_warn_insecure_cookie` in `session::config`.
fn should_warn_dropped_origins(kept: usize, rejected: usize) -> bool {
    kept > 0 && rejected > 0
}

impl CsrfConfig {
    /// Create a new config with the given HMAC signing key. Use a key of its
    /// own: either an independent 32-byte secret, or a purpose-bound subkey
    /// of the session layer's master key (`Sessions::derive_subkey`,
    /// for example with the label `axess.v1.csrf`). Do not pass the session
    /// master itself, so a leak of one use does not hand over the other.
    /// There is no previous-key fallback: changing this key invalidates the
    /// tokens already rendered into open forms, and those pages reload.
    /// A key that is a single repeated byte is logged at `error`; use
    /// [`try_new`](Self::try_new) to refuse it.
    ///
    /// The key is copied into a buffer that is zeroed on drop, and the copy
    /// handed to this call is zeroed before it returns. The caller's own
    /// copy is the caller's to wipe.
    pub fn new(mut signing_key: [u8; 32]) -> Self {
        let config = Self::from_key(&signing_key);
        signing_key.zeroize();
        config
    }

    /// [`new`](Self::new) with the key read through a reference: the only
    /// copy this makes is the one in the configuration's own buffer, which
    /// is zeroed on drop.
    fn from_key(signing_key: &[u8; 32]) -> Self {
        crate::session::weak_key::warn_if_constant_key("CSRF signing key", signing_key);
        Self {
            signing_key: Arc::new(TokenKey::new(signing_key)),
            rng: Arc::new(axess_rng::SystemRng),
            cookie_name: None,
            header_name: DEFAULT_CSRF_HEADER.into(),
            form_field_name: DEFAULT_CSRF_FORM_FIELD.into(),
            form_body_limit: DEFAULT_CSRF_FORM_BODY_LIMIT,
            secure: true,
            same_site: cookie::SameSite::Lax,
            path: "/".into(),
            allowed_origins: Arc::from(Vec::new()),
            mint_on_every_request: false,
            websocket_origin_check: true,
            metrics: Arc::new(crate::metrics::NoopMetrics),
        }
    }

    /// Like [`new`](Self::new), refusing a signing key that is a single
    /// repeated byte.
    ///
    /// # Errors
    ///
    /// [`WeakKeyError`](crate::session::WeakKeyError) for such a key.
    pub fn try_new(mut signing_key: [u8; 32]) -> Result<Self, crate::session::WeakKeyError> {
        if crate::session::is_constant_key(&signing_key) {
            return Err(crate::session::WeakKeyError);
        }
        let config = Self::from_key(&signing_key);
        signing_key.zeroize();
        Ok(config)
    }

    /// Issue a CSRF token, and store a session to bind it to, on every
    /// request that arrives without a session cookie, even when no handler
    /// reads the token (default: `false`).
    ///
    /// By default a cookieless request stores a session and sets cookies
    /// only when a handler took the token, as [`CsrfFormToken`] or
    /// through [`CsrfTokenIssuer`]. That keeps bots, health checks and asset
    /// requests from writing a row each. Turn this on for a single-page app
    /// that reads the token cookie in JavaScript on its first load without
    /// any handler taking the token.
    ///
    /// The two device-key paths are left out: a token set there would cost a
    /// session bound to a device key its cookie.
    pub fn mint_on_every_request(mut self, mint: bool) -> Self {
        self.mint_on_every_request = mint;
        self
    }

    /// Without an allow-list ([`require_origin`](Self::require_origin)),
    /// refuse a WebSocket upgrade whose `Origin` is not the request's own
    /// `Host` under the scheme the deployment serves (`https` while
    /// [`secure`](Self::secure) is on, `http` or `https` otherwise); on by
    /// default. A cross-site page can open a socket with the user's
    /// cookies, and the token check never sees an upgrade. An upgrade with
    /// no `Origin` at all is not a browser's and passes. Turn this off only
    /// for a deployment that terminates WebSockets on another host than the
    /// one the browser addresses, and then set an allow-list instead.
    pub fn websocket_origin_check(mut self, check: bool) -> Self {
        self.websocket_origin_check = check;
        self
    }

    /// Draw token nonces from `rng` (default: `SystemRng`), so a seeded RNG
    /// makes the issued tokens reproducible.
    pub fn rng(mut self, rng: impl SecureRng) -> Self {
        self.rng = Arc::new(rng);
        self
    }

    /// Override the cookie name (default [`DEFAULT_CSRF_COOKIE`], or
    /// [`FALLBACK_CSRF_COOKIE`] when `Secure` is off).
    pub fn cookie_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.cookie_name = Some(name.into());
        self
    }

    /// Override the request header name (default `X-CSRF-Token`).
    pub fn header_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.header_name = name.into();
        self
    }

    /// Override the form-field name used when the request is
    /// `application/x-www-form-urlencoded` and no header token is
    /// present (default `_csrf`).
    pub fn form_field_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.form_field_name = name.into();
        self
    }

    /// Cap on bytes buffered when scanning a form-urlencoded body for
    /// the token field. Requests larger than this fail closed rather
    /// than let a hostile client exhaust memory (default 64 KiB).
    pub fn form_body_limit(mut self, limit: usize) -> Self {
        self.form_body_limit = limit;
        self
    }

    /// Set the cookie `Secure` attribute (default: true). Set to `false`
    /// only in local development over HTTP. A default cookie name follows
    /// the flag: [`DEFAULT_CSRF_COOKIE`] when `Secure`, else
    /// [`FALLBACK_CSRF_COOKIE`], since browsers drop a `__Host-` cookie
    /// that is not `Secure`.
    pub fn secure(mut self, secure: bool) -> Self {
        if !secure {
            tracing::warn!(
                "CsrfConfig: Secure cookie flag disabled; the CSRF cookie will be \
                 sent over plain HTTP. Do not use in production."
            );
        }
        self.secure = secure;
        self
    }

    /// The cookie name in use: the one set with
    /// [`cookie_name`](Self::cookie_name), else [`DEFAULT_CSRF_COOKIE`] while
    /// `Secure` is on and [`FALLBACK_CSRF_COOKIE`] otherwise. Derived from
    /// the settings on every read, so the order of the setters never
    /// matters.
    pub(crate) fn effective_cookie_name(&self) -> &str {
        match &self.cookie_name {
            Some(name) => name,
            None if self.secure => DEFAULT_CSRF_COOKIE,
            None => FALLBACK_CSRF_COOKIE,
        }
    }

    /// Set the cookie `SameSite` attribute. Default `Lax`.
    pub fn same_site(mut self, same_site: cookie::SameSite) -> Self {
        self.same_site = same_site;
        self
    }

    /// Enable Origin/Referer validation as defence in depth.
    ///
    /// When configured, state-changing requests must present an `Origin`
    /// header (or, if `Origin` is absent, a `Referer` whose origin
    /// component) matches one of `origins`, in addition to passing the
    /// signed-double-submit token check. Both checks must pass.
    ///
    /// Off by default: adopters serving bearer-token clients (native
    /// mobile apps, server-to-server RPC) on the same routes would see
    /// legitimate `Origin`-less requests rejected. Enable only for
    /// browser-scoped routers.
    ///
    /// `origins` are matched against the browser's `Origin` / `Referer`
    /// after both sides are canonicalized via [`url::Url::origin`]
    /// (scheme + host case-folded, default port dropped). Adopters can
    /// therefore pass any RFC-6454-equivalent form of an origin. An entry
    /// must be an origin and nothing more: one that names a username or a
    /// password, a path other than `/`, a query or a fragment, even an empty
    /// one, is rejected as a malformed one is, not reduced to the origin it
    /// contains. Such an entry is not what it reduces to, and userinfo hides
    /// what that is: `https://app.example@evil.example` is the origin
    /// `https://evil.example`.
    /// Only `http` and `https` origins are allowed, on either side: a
    /// browser sends no other scheme, and an entry or a presented value
    /// with another, such as `ws`, `wss`, `ftp` or `blob`, is refused.
    /// Wildcard and regex matching are not supported: list each subdomain
    /// that may send requests.
    ///
    /// # Panics
    ///
    /// Panics if `origins` is empty, or yielded at least one input but
    /// every entry failed to canonicalize (missing scheme, a scheme other
    /// than `http` or `https`, unparseable URL, or more than an origin: a
    /// path, a query, a fragment or userinfo). Either would leave
    /// `allowed_origins` empty, which the request-time gate treats as
    /// "Origin check disabled": Origin validation would look on while it
    /// was off, and a call with an empty list would turn off a check an
    /// earlier call had turned on. `SessionConfigBuilder::build` fails fast
    /// on the same class of misconfiguration. A caller whose list may be
    /// empty decides before it calls.
    ///
    /// If only *some* entries fail to canonicalize, the surviving ones are
    /// kept and the failures are logged at `WARN`. The gate stays armed, so
    /// this is fail-closed rather than fail-open: but a dropped entry means
    /// browser traffic from that origin is rejected as though it had never
    /// been allow-listed, which is why it is not silent.
    pub fn require_origin(mut self, origins: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        let mut normalized: Vec<Arc<str>> = Vec::new();
        let mut supplied_any = false;
        let mut rejected: Vec<String> = Vec::new();
        for raw in origins {
            supplied_any = true;
            let raw = raw.as_ref();
            match Self::strict_origin(raw) {
                Some(n) => normalized.push(Arc::from(n)),
                None => rejected.push(raw.to_owned()),
            }
        }
        assert!(
            supplied_any,
            "CsrfConfig::require_origin: no origin was supplied. An empty list would \
             silently disable the Origin/Referer gate; leave the call out to run without it."
        );
        assert!(
            !normalized.is_empty(),
            "CsrfConfig::require_origin: all {} supplied origin(s) failed to canonicalize \
             (missing scheme, a scheme other than http or https, unparseable URL, or more \
             than an origin: a path, query, fragment or userinfo): {:?}. Leaving the list \
             empty would silently disable the Origin/Referer gate.",
            rejected.len(),
            rejected,
        );
        if should_warn_dropped_origins(normalized.len(), rejected.len()) {
            tracing::warn!(
                rejected = ?rejected,
                kept = normalized.len(),
                "CsrfConfig::require_origin: {} supplied origin(s) failed to \
                 canonicalize or were more than an origin, and were dropped. \
                 Requests from them will be rejected as if they were never \
                 allow-listed.",
                rejected.len(),
            );
        }
        self.allowed_origins = normalized.into();
        self
    }

    /// The origins the `Origin` / `Referer` check admits, canonicalized:
    /// what [`require_origin`](Self::require_origin) set. Empty means the
    /// check is off.
    #[must_use]
    pub fn allowed_origins(&self) -> &[Arc<str>] {
        &self.allowed_origins
    }

    /// Attach the metric sinks: the request-guard concern, `csrf_rejected`,
    /// with the [`CsrfRefusal`](crate::metrics::CsrfRefusal) that names why.
    pub fn with_metrics(mut self, metrics: crate::metrics::MetricSinks) -> Self {
        self.metrics = metrics.guard;
        self
    }

    /// The cookie setting no browser honours, named: what the stack's
    /// `sessions(..)` refuses a guarded assembly for. `None` when the
    /// settings stand.
    pub(crate) fn refused_settings(&self) -> Option<crate::stack::StackError> {
        guards::cookie_rules_refusal(
            self.effective_cookie_name(),
            self.secure,
            &self.path,
            self.same_site,
        )
        .map(crate::stack::StackError::CsrfSettings)
    }

    /// The tower layer the stack's CSRF step applies.
    pub(crate) fn into_layer(self) -> CsrfGuardLayer {
        CsrfGuardLayer { config: self }
    }
}

mod issuer;
pub(crate) use issuer::Issuer;
pub use issuer::{CsrfFormToken, CsrfMissing, CsrfTokenIssuer};

/// The layer the stack's CSRF step applies: a guarded assembly's
/// `csrf(..)`.
#[derive(Clone)]
pub(crate) struct CsrfGuardLayer {
    config: CsrfConfig,
}

impl<S> Layer<S> for CsrfGuardLayer {
    type Service = CsrfService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CsrfService {
            inner,
            config: self.config.clone(),
        }
    }
}

/// The service the CSRF step wraps the guarded routes in.
#[derive(Clone)]
pub(crate) struct CsrfService<S> {
    inner: S,
    config: CsrfConfig,
}

impl<S> Service<Request<Body>> for CsrfService<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        // The metrics sink travels in the configuration, one clone of it
        // per request.
        let config = self.config.clone();
        let mut inner = self.inner.clone();
        std::mem::swap(&mut inner, &mut self.inner);

        Box::pin(async move {
            let cookie_token = extract_cookie_token(&req, config.effective_cookie_name());

            // Read the current session key from the handle the session layer
            // injects. The token is HMAC-bound to this key, so the session
            // layer MUST wrap this middleware (see the module docs). Clone
            // the handle out first so the request borrow ends before we await
            // the read lock. Where the client's session could not be checked,
            // the key is the one that session has, not the one of the guest
            // the request runs under: the client keeps its cookies, so a form
            // rendered meanwhile is good once the store answers.
            let session_handle = req.extensions().get::<SessionHandle>().cloned();
            let ClientSession {
                key: session_key,
                unverified,
                in_bound_place,
            } = client_session(session_handle.as_ref()).await;

            if is_websocket_upgrade(&req) && !websocket_admitted(&req, &config) {
                return Ok(forbidden());
            }

            // Validate on state-changing methods. GET/HEAD/OPTIONS pass through
            // because they must be safe (idempotent, no side effects) per
            // RFC 9110 section 9.2.1; and CSRF only matters for unsafe verbs.
            // A request to a device-key path carries no token: it is
            // authenticated by a signature over a server challenge, and the
            // session layer marks it.
            let signed_key_request = is_signed_key_request(&req);
            let validated = is_state_changing(req.method()) && !signed_key_request;
            if validated {
                req = match validate_state_changing(
                    req,
                    &config,
                    (session_key, unverified),
                    cookie_token.as_deref(),
                )
                .await
                {
                    Ok(req) => req,
                    Err(refused) => return Ok(refused.answer(&config)),
                };
            }

            let EntryToken {
                provisional_mint,
                extension_token,
            } = entry_token(&config, cookie_token.as_deref(), session_key, validated);
            // A request the session layer could not tie to a stored session
            // runs under a guest that exists only in memory. Storing it for a
            // token nobody reads is storage amplification from unauthenticated
            // traffic, so the token's use decides.
            let fresh_session = req
                .extensions()
                .get::<crate::session::layer::FreshSession>()
                .is_some();
            let issuer = Issuer::new(
                config.signing_key.clone(),
                config.rng.clone(),
                session_handle.clone(),
                session_key,
                extension_token,
            );
            req.extensions_mut().insert(issuer.clone());

            let mut response = inner.call(req).await?;

            // Re-read the session's key after the handler runs. If the
            // handler regenerated (login-success, MFA add, tenant switch),
            // the cookie the client currently holds: even if it was
            // valid at request entry: no longer validates against the
            // new id. Left alone the client would 403 on every state-
            // changing request until the browser cookie expires. Deciding
            // the mint post-handler closes that gap: if the cookie the
            // client will present next no longer verifies against the
            // effective (post-handler) session key, mint a fresh one and
            // ship it as Set-Cookie on this response.
            let session_key_after = client_session(session_handle.as_ref()).await.key;
            // The answer to a request on a device-key path sets no token and
            // stores nothing for one, however the tokens are minted. A client
            // refreshes after its proof ran out, so that request is a guest
            // in its bound session's place, and the guest's cookie would
            // replace the session's by the answer that restores it.
            let mut token_to_set = match signed_key_request {
                true => None,
                false => replacement_token(
                    &config,
                    &issuer,
                    provisional_mint,
                    cookie_token.as_deref(),
                    session_key,
                    session_key_after,
                ),
            };
            // Nobody read the token and the session's key is the one the request
            // began with (a rotation stores its session regardless): leave
            // the guest unstored and the response without cookies. A guest in
            // the place of a bound session would take over that session's
            // cookie, so for it the issuer without a token counts as unread.
            // Where the client's session could not be checked, a token that
            // was read names that session, and its cookie stores nothing: a
            // client that had none can send the form once the store answers.
            let used = match in_bound_place {
                true => issuer.was_handed_out(),
                false => issuer.was_read(),
            };
            let guest_unread =
                fresh_session && !config.mint_on_every_request && session_key_after == session_key;
            if !used && (unverified || guest_unread) {
                token_to_set = None;
            }

            if token_to_set.is_some()
                && !unverified
                && let Some(handle) = &session_handle
            {
                // A token bound to the key needs the session stored and its
                // cookie set, or the next request cannot present it.
                handle.mark_needs_persist().await;
            }
            if let Some(new_token) = token_to_set {
                let cookie = build_cookie(&config, &new_token);
                if let Ok(hv) = HeaderValue::from_str(&cookie) {
                    response.headers_mut().append(header::SET_COOKIE, hv);
                    crate::session::layer::mark_cookie_response(response.headers_mut());
                }
            }

            Ok(response)
        })
    }
}

/// What the check asks of the session the request came with.
#[derive(Default)]
struct ClientSession {
    /// The key of the session the client's next request presents, `None`
    /// without a session on the request, or once the request has left its
    /// session to another one.
    key: Option<SessionKey>,
    /// Whether that session could not be checked.
    unverified: bool,
    /// Whether the request runs as a guest in the place of a session bound
    /// to a device key, whose proof it did not carry.
    in_bound_place: bool,
}

async fn client_session(handle: Option<&SessionHandle>) -> ClientSession {
    match handle {
        Some(handle) => {
            let inner = handle.0.read().await;
            ClientSession {
                key: (!inner.has_none()).then(|| inner.client_key()),
                unverified: inner.unverified.is_some(),
                in_bound_place: inner.missing_key_proof.is_some(),
            }
        }
        None => ClientSession::default(),
    }
}

/// Whether the session layer marked `req` as one to a device-key path.
#[cfg(feature = "device-keys")]
fn is_signed_key_request(req: &Request<Body>) -> bool {
    let marks = req.extensions();
    marks.get::<crate::device_key::SignedKeyRequest>().is_some()
}

/// Without device keys no request is one.
#[cfg(not(feature = "device-keys"))]
fn is_signed_key_request<B>(Request { .. }: &Request<B>) -> bool {
    false
}

/// Whether a WebSocket upgrade may pass; a refusal is counted and logged.
///
/// An upgrade (a GET, or a CONNECT over HTTP/2) is sent with cookies from any
/// origin, and no page can put the CSRF token on it. With an allow-list
/// configured it gets the same Origin gate; without one it may come from the
/// request's own host alone.
fn websocket_admitted(req: &Request<Body>, config: &CsrfConfig) -> bool {
    let admitted = if !config.allowed_origins.is_empty() {
        origin_matches_allowed(req, &config.allowed_origins)
    } else if config.websocket_origin_check {
        origin_is_own_host(req, config.secure)
    } else {
        true
    };
    if !admitted {
        config
            .metrics
            .csrf_rejected(crate::metrics::CsrfRefusal::WebSocketOrigin);
        tracing::warn!(
            route = %crate::logged_route::logged_route(req.extensions()),
            "csrf: WebSocket upgrade refused, Origin is not an allowed origin or the \
             request's own host"
        );
    }
    admitted
}

/// The response for a request the CSRF check refuses.
fn forbidden() -> Response<Body> {
    (StatusCode::FORBIDDEN, "CSRF validation failed").into_response()
}

pub(crate) mod guards;
// Shared with the session layer, which applies the same Origin rule to a
// WebSocket upgrade.
pub(crate) use guards::{is_websocket_upgrade, origin_is_own_host, origin_matches_allowed};
mod issued;
use issued::{EntryToken, build_cookie, entry_token, replacement_token};
mod presented;
#[cfg(any(test, feature = "testing"))]
pub(crate) mod presenter;
#[cfg(test)]
use presented::extract_presented_token;
use presented::{extract_cookie_token, is_state_changing, validate_state_changing};
mod token;
use token::{TokenKey, mint_token, validate_pair, validate_token};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod rotation_tests;

#[cfg(test)]
mod upgrade_tests;

#[cfg(test)]
mod route_log_tests;
