//! [`AuthGate`]: the gates axess decides itself, on the request's session.
//!
//! Each is a value, built by a function: [`AuthGate::authenticated`],
//! [`AuthGate::live`], [`AuthGate::partial`], [`AuthGate::predicate`] and,
//! under the `authz` feature, the authorization gate `require_authz!`
//! builds. Each reads the session, so it attaches only at a level inside
//! the session, and its kind is in its type: [`gate_kind::Authenticating`]
//! for a gate that admits only a signed-in principal,
//! [`gate_kind::Screening`] for one that admits what its test admits.
//!
//! A gate is one hand-written service around the service it guards,
//! generic over that service alone, which runs one non-generic decision
//! over the gate's own state, behind one `Arc`.

use std::convert::Infallible;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use tower::Service;

use super::gate::{InnerService, IntoGate, RouterWide};
use super::{EdgeProfile, InSession, sealed};
use crate::authn::{SessionUnverified, SessionValidator};
use crate::session::extractor::{AuthSession, AuthSnapshot, ReadOnlySession};
use crate::session::gate::LoginPage;

/// What a gate proves of the requests it admits: the second parameter of
/// [`AuthGate`]. Neither has a value code outside axess can write.
pub mod gate_kind {
    /// The gate admits only a signed-in session, whose principal it read:
    /// [`AuthGate::authenticated`](super::AuthGate::authenticated),
    /// [`AuthGate::live`](super::AuthGate::live) and the authorization gate.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Authenticating(pub(crate) super::super::Private);

    /// The gate admits what its test admits, which may be no signed-in
    /// principal: [`AuthGate::partial`](super::AuthGate::partial) and
    /// [`AuthGate::predicate`](super::AuthGate::predicate).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Screening(pub(crate) super::super::Private);
}

/// The future a predicate gate's test answers with.
pub type CheckFuture<'a> = Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

/// A predicate gate's test: a function of the session, read only.
type Predicate = dyn for<'a> Fn(&'a ReadOnlySession) -> CheckFuture<'a> + Send + Sync;

/// A gate axess decides on the request's session: admitted, the request goes
/// on to what the gate wraps; refused, it is answered here.
///
/// Where a gate would refuse a request and the session the request brought
/// could not be checked ([`ReadOnlySession::is_unverified`]), or the validator
/// or a provider of the gate did not get an answer, it answers 503 with a
/// `Retry-After` in place of its refusal. No session is ended for it. Such a
/// request reaches a gate as a guest's, and only
/// [`predicate`](AuthGate::predicate) admits a guest: where its test does.
///
/// `PATH` says whether the gate reads a path parameter: only an
/// authorization gate whose resource is a placeholder does, and it attaches
/// through `route_gate!`, which checks the placeholder against the route.
/// `K` is what the gate proves ([`gate_kind`]).
///
#[cfg_attr(all(feature = "testing", feature = "memory"), doc = "```")]
#[cfg_attr(not(all(feature = "testing", feature = "memory")), doc = "```ignore")]
/// use axess_core::stack::prelude::*;
/// use axess_core::stack::{AuthGate, AuthStack, Guarded, Stacked};
/// use axum::{Router, routing::get};
/// # use axess_core::testing::{test_csrf, test_edge, test_sessions};
/// # use axess_core::{MemorySessionStore, principal::SessionPrincipals};
/// # use axum::{body::Body, http::Request};
/// # use tower::ServiceExt;
///
/// async fn dashboard() -> &'static str {
///     "signed in"
/// }
/// # #[tokio::main]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
///
/// let routes: Router<Stacked<Guarded>> = Router::new()
///     .route("/dashboard", get(dashboard))
///     .gate_routes(AuthGate::authenticated().redirect_to("/login", "next"));
/// # let stack = AuthStack::new((), test_edge());
/// # let routes = stack
/// #     .guarded(routes)
/// #     .csrf(test_csrf())
/// #     .sessions(test_sessions(MemorySessionStore::new()), SessionPrincipals::session())?;
/// # let app = stack.edge(routes).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
/// # let answer = app.oneshot(Request::get("/dashboard").body(Body::empty())?).await?;
/// # assert_eq!(answer.status(), 307);
/// # assert_eq!(answer.headers()["location"], "/login?next=%2Fdashboard");
/// # Ok(())
/// # }
/// ```
///
/// A gate is not a tower layer: it attaches with `.gate(..)` or
/// `.gate_routes(..)` on a stacked router or method router, with `.gate(..)`
/// on one method's handler, or in a session assembly's slot, at a level
/// inside the session.
pub struct AuthGate<const PATH: bool = false, K = gate_kind::Authenticating> {
    spec: Arc<Spec>,
    kind: PhantomData<fn() -> K>,
}

impl<const PATH: bool, K> Clone for AuthGate<PATH, K> {
    fn clone(&self) -> Self {
        Self {
            spec: Arc::clone(&self.spec),
            kind: PhantomData,
        }
    }
}

impl<const PATH: bool, K> std::fmt::Debug for AuthGate<PATH, K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut gate = f.debug_struct("AuthGate");
        match &self.spec.check {
            Check::Authenticated => gate.field("check", &"authenticated"),
            Check::Live(_) => gate.field("check", &"live"),
            Check::Partial => gate.field("check", &"partial"),
            Check::Predicate(_) => gate.field("check", &"predicate"),
            #[cfg(feature = "authz")]
            Check::Authz(spec) => {
                let (action, resource) = spec.describe();
                gate.field("action", &action).field("resource", &resource)
            }
        };
        gate.finish_non_exhaustive()
    }
}

/// What one gate site decides with: its test and its answer to a request
/// the test refuses.
#[derive(Clone)]
struct Spec {
    check: Check,
    refusal: Refusal,
}

/// A gate's test.
#[derive(Clone)]
enum Check {
    Authenticated,
    Live(SessionValidator),
    Partial,
    Predicate(Arc<Predicate>),
    #[cfg(feature = "authz")]
    Authz(Arc<crate::authz::gate::AuthzSpec>),
}

/// A gate's answer to a request its test refuses as not signed in.
#[derive(Clone)]
enum Refusal {
    /// 401 Unauthorized.
    Unauthorized,
    /// A redirect to the login page, the request's URI in its parameter.
    Redirect(Arc<LoginPage>),
    /// The answer a predicate gate was given.
    Answer(Arc<dyn Fn() -> Response + Send + Sync>),
}

impl Refusal {
    /// The response to the refused request whose head is `parts`.
    fn answer(&self, parts: &Parts) -> Response {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED.into_response(),
            Self::Redirect(login) => login.redirect(parts),
            Self::Answer(answer) => answer(),
        }
    }
}

/// The gate of `check`, answering `refusal` to a request it refuses.
fn gate_of<K>(check: Check, refusal: Refusal) -> AuthGate<false, K> {
    AuthGate {
        spec: Arc::new(Spec { check, refusal }),
        kind: PhantomData,
    }
}

impl AuthGate {
    /// Admits a signed-in session (`AuthState::Authenticated`), and answers
    /// any other 401: a guest, a login part-way through, a step-up not
    /// completed. It reads the session record alone, so a session the
    /// registry ended still passes behind sessions built without a registry;
    /// [`live`](Self::live) asks the registry too.
    pub fn authenticated() -> AuthGate<false, gate_kind::Authenticating> {
        gate_of(Check::Authenticated, Refusal::Unauthorized)
    }

    /// Admits a signed-in session that `validator` finds live: held by the
    /// registry, and of the tenant the identity store confirms, when the
    /// service has them. A signed-in session that fails the check is ended
    /// through the session layer's ending protocol, with its record, as
    /// [`SessionValidator::enforce`] ends it, and the request is answered
    /// 401. The one write it makes ends a session that no longer
    /// authenticates anyone, so it stands in the guarded slot, before CSRF,
    /// as well as inside it.
    ///
    /// # Example
    ///
    /// Behind sessions built without a registry, this gate is what refuses a
    /// session that was ended elsewhere:
    ///
    /// ```
    /// use axess_core::stack::{AuthGate, RouterGates, SessionOnly, Stacked};
    /// use axum::{Router, routing::get};
    ///
    /// # #[cfg(not(feature = "testing"))]
    /// # fn main() {}
    /// # #[cfg(feature = "testing")]
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use axess_core::authn::{Actor, AuditContext, AuthnService, RequestAudit};
    /// # use axess_core::session::{AuthSession, UnrecordedSessionEnds};
    /// # use axess_core::testing::{fixtures::serve_session_only, test_signing_key};
    /// # use axess_core::{InMemoryBackend, MemorySessionRegistry, MemorySessionStore, Sessions};
    /// # use axum::{body::Body, http::{Request, StatusCode, header}};
    /// # use tower::ServiceExt;
    /// # let backend = InMemoryBackend::new()
    /// #     .with_default_tenant("acme", "Acme Inc.")
    /// #     .with_user_password("alice", "acme", "Sample2+");
    /// # let authn = AuthnService::builder_from_backend(backend)
    /// #     .with_registry(MemorySessionRegistry::new())
    /// #     .build();
    /// let account: Router<Stacked<SessionOnly>> = Router::new()
    ///     .route("/account", get(|| async { "your account" }))
    ///     .gate_routes(AuthGate::live(authn.session_validator()));
    /// # let service = authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    /// # let sign_in = service.clone();
    /// # let login = get(async move |session: AuthSession| {
    /// #     let login = sign_in.login_with_password("alice", "acme", "Sample2+", &session).await;
    /// #     let user = session.user_id().await.map(|user| user.to_string());
    /// #     login.map(|_| user.unwrap_or_default())
    /// # });
    /// # let sessions = Sessions::without_registry_insecure(
    /// #     MemorySessionStore::new(), test_signing_key(1), UnrecordedSessionEnds::insecure(),
    /// # );
    /// # let app = serve_session_only(account.route("/login", login), sessions);
    /// # let signed_in = app.clone().oneshot(Request::get("/login").body(Body::empty())?).await?;
    /// # let cookie = signed_in.headers().get(header::SET_COOKIE).ok_or("a cookie")?.clone();
    /// # let alice = axum::body::to_bytes(signed_in.into_body(), 64).await?;
    /// # let alice = std::str::from_utf8(&alice)?.parse()?;
    /// # let account = || Request::get("/account").header(header::COOKIE, &cookie).body(Body::empty());
    /// # assert_eq!(app.clone().oneshot(account()?).await?.status(), StatusCode::OK);
    /// # service.invalidate_user_sessions(&alice, Actor::System).await?;
    /// # assert_eq!(app.oneshot(account()?).await?.status(), StatusCode::UNAUTHORIZED);
    /// # Ok(())
    /// # }
    /// ```
    pub fn live(validator: SessionValidator) -> AuthGate<false, gate_kind::Authenticating> {
        gate_of(Check::Live(validator), Refusal::Unauthorized)
    }

    /// Admits a session part-way through a login (`AuthState::Authenticating`:
    /// a factor is still owed), and answers any other 401. It guards the
    /// pages of the second factor, which a caller reaches only after the
    /// first.
    pub fn partial() -> AuthGate<false, gate_kind::Screening> {
        gate_of(Check::Partial, Refusal::Unauthorized)
    }

    /// Admits what `test` answers `true` for, and answers `refusal` to the
    /// rest. The test is given the session read only, so it cannot write
    /// it, wherever the gate stands:
    ///
    #[cfg_attr(all(feature = "testing", feature = "memory"), doc = "```")]
    #[cfg_attr(not(all(feature = "testing", feature = "memory")), doc = "```ignore")]
    /// use axess_core::stack::prelude::*;
    /// use axess_core::stack::{AuthGate, AuthStack, Guarded, Stacked};
    /// use axum::{Router, http::StatusCode, routing::get};
    /// # use axess_core::testing::{test_csrf, test_edge, test_sessions};
    /// # use axess_core::{AuthSession, MemorySessionStore, principal::SessionPrincipals};
    /// # use axum::{body::Body, http::Request};
    /// # use tower::ServiceExt;
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///
    /// let beta = AuthGate::predicate(
    ///     |session| Box::pin(async move { session.get_custom("beta").await.is_some() }),
    ///     StatusCode::FORBIDDEN,
    /// );
    /// let routes: Router<Stacked<Guarded>> = Router::new()
    ///     .route("/preview", get(|| async { "a preview" }))
    ///     .gate_routes(beta);
    /// # let join = get(async |session: AuthSession| {
    /// #     session.set_custom("beta", true.into()).await.to_string()
    /// # });
    /// # let routes = routes.route("/join", join);
    /// # let stack = AuthStack::new((), test_edge());
    /// # let routes = stack
    /// #     .guarded(routes)
    /// #     .csrf(test_csrf())
    /// #     .sessions(test_sessions(MemorySessionStore::new()), SessionPrincipals::session())?;
    /// # let app = stack.edge(routes).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
    /// # let answer = app.clone().oneshot(Request::get("/preview").body(Body::empty())?).await?;
    /// # assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    /// # let joined = app.clone().oneshot(Request::get("/join").body(Body::empty())?).await?;
    /// # let set = joined.headers().get_all("set-cookie").iter();
    /// # let cookies: Vec<_> = set.filter_map(|c| c.to_str().ok()?.split(';').next()).collect();
    /// # let preview = Request::get("/preview").header("cookie", cookies.join("; "));
    /// # assert_eq!(app.oneshot(preview.body(Body::empty())?).await?.status(), StatusCode::OK);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// It proves no signed-in principal: a test may admit a guest. A session
    /// that could not be checked is given to the test as an empty guest, so a
    /// test that is true where something is absent (no `suspended` mark, say)
    /// admits it during an outage of the session store. Ask for what must be
    /// there, or ask [`ReadOnlySession::is_unverified`] in the test as well.
    pub fn predicate<F, R>(test: F, refusal: R) -> AuthGate<false, gate_kind::Screening>
    where
        F: for<'a> Fn(&'a ReadOnlySession) -> CheckFuture<'a> + Send + Sync + 'static,
        R: IntoResponse + Clone + Send + Sync + 'static,
    {
        gate_of(
            Check::Predicate(Arc::new(test)),
            Refusal::Answer(Arc::new(move || refusal.clone().into_response())),
        )
    }
}

impl<const PATH: bool, K> AuthGate<PATH, K> {
    /// The gate, answering a request it refuses as not signed in with
    /// `307 Temporary Redirect` to `login_url`, the path and query the
    /// request asked for in the query parameter `param` (as axum's
    /// `OriginalUri` reads them), in place of its 401 or the answer a
    /// predicate was given. An authorization gate keeps its 403 for a
    /// signed-in caller the policies deny. Where `login_url` names `param`
    /// itself, the page the request asked for takes its place. A fragment
    /// (`/login#form`) stays at the end.
    ///
    /// The value begins with exactly one slash and names no host, so it
    /// resolves on this application's origin whatever the request asked for.
    /// Anyone can link to the login page with a value of their own, though:
    /// the login handler checks the parameter before it follows it.
    ///
    /// # Panics
    ///
    /// Panics if `login_url` is neither a path (`/login`) nor a URL with its
    /// scheme and host: no browser can be sent to it. `//id.example.org/login`
    /// is neither, as a browser reads it as another host.
    #[must_use]
    #[track_caller]
    pub fn redirect_to(self, login_url: impl Into<String>, param: &'static str) -> Self {
        let login_url: String = login_url.into();
        let mut spec = Arc::unwrap_or_clone(self.spec);
        let Some(login) = LoginPage::new(&login_url, param) else {
            panic!(
                "AuthGate::redirect_to: {login_url:?} is neither a path nor a URL with its \
                 scheme and host"
            );
        };
        spec.refusal = Refusal::Redirect(Arc::new(login));
        Self {
            spec: Arc::new(spec),
            kind: PhantomData,
        }
    }
}

impl<const PATH: bool> AuthGate<PATH, gate_kind::Authenticating> {
    /// `limiter` inside this gate: it runs only for the requests the gate
    /// admits, which are signed in, and keys on the session the gate
    /// admitted, so a user-, tenant- or header-keyed limiter there has no
    /// anonymous caller. Only a gate that proves a signed-in principal has it:
    /// `authenticated()`, `live(v)` and the authorization gate.
    ///
    #[cfg_attr(all(feature = "testing", feature = "memory"), doc = "```")]
    #[cfg_attr(not(all(feature = "testing", feature = "memory")), doc = "```ignore")]
    /// use axess_core::middleware::ratelimit::{RateLimitConfig, RateLimiter};
    /// use axess_core::stack::prelude::*;
    /// use axess_core::stack::{AuthGate, AuthStack, Guarded, Stacked};
    /// use axum::{Router, routing::get};
    /// use std::time::Duration;
    /// # use axess_core::testing::{test_csrf, test_edge, test_sessions};
    /// # use axess_core::{MemorySessionStore, principal::SessionPrincipals};
    /// # use axum::{body::Body, http::Request};
    /// # use tower::ServiceExt;
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///
    /// let once = RateLimitConfig::builder().max_requests(1).window(Duration::from_secs(60)).build();
    /// let routes: Router<Stacked<Guarded>> = Router::new()
    ///     .route("/reports", get(|| async { "a report" }))
    ///     .gate_routes(AuthGate::authenticated().then(RateLimiter::by_user(once)));
    /// # let stack = AuthStack::new((), test_edge());
    /// # let routes = stack
    /// #     .guarded(routes)
    /// #     .csrf(test_csrf())
    /// #     .sessions(test_sessions(MemorySessionStore::new()), SessionPrincipals::session())?;
    /// # let app = stack.edge(routes).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
    ///
    /// // An anonymous caller is refused by the gate and never counted.
    /// for _ in 0..3 {
    ///     let asked = Request::get("/reports").body(Body::empty())?;
    ///     assert_eq!(app.clone().oneshot(asked).await?.status(), 401);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn then<Key: crate::middleware::ratelimit::limit_key::InsideGate>(
        self,
        limiter: crate::middleware::ratelimit::RateLimiter<Key>,
    ) -> crate::middleware::ratelimit::Then<Self, crate::middleware::ratelimit::RateLimiter<Key>>
    {
        crate::middleware::ratelimit::Then::new(self, limiter)
    }

    /// The gate's decision, for the limiter `then` puts inside it.
    pub(crate) fn signed_in(&self) -> SignedInGate {
        SignedInGate(Arc::clone(&self.spec))
    }
}

/// An authenticating gate's decision, held by the limiter inside it.
#[derive(Clone)]
pub(crate) struct SignedInGate(Arc<Spec>);

/// What an authenticating gate admitted: the head back, and the session
/// and the snapshot it read, which the limiter inside it keys on.
pub(crate) struct SignedIn {
    pub(crate) parts: Parts,
    pub(crate) session: AuthSession,
    pub(crate) snapshot: AuthSnapshot,
}

impl SignedInGate {
    /// The gate's decision on the request whose head is `parts`: what it
    /// admitted, or its answer.
    pub(crate) async fn admit(&self, parts: Parts) -> Result<SignedIn, Refused> {
        match decide(&self.0, parts).await? {
            Admitted {
                parts,
                signed_in: Some((session, snapshot)),
            } => Ok(SignedIn {
                parts,
                session,
                snapshot,
            }),
            // An authenticating gate admits only a session whose snapshot
            // it read; a request it admits without one is refused, as a
            // guest is.
            Admitted {
                parts,
                signed_in: None,
            } => Err(Box::new(self.0.refusal.answer(&parts))),
        }
    }
}

#[cfg(feature = "authz")]
impl<const PATH: bool> AuthGate<PATH, gate_kind::Authenticating> {
    /// The authorization gate of `spec`, which `AuthzGates::gate` builds.
    pub(crate) fn authz(spec: crate::authz::gate::AuthzSpec) -> Self {
        Self {
            spec: Arc::new(Spec {
                check: Check::Authz(Arc::new(spec)),
                refusal: Refusal::Unauthorized,
            }),
            kind: PhantomData,
        }
    }
}

/// A gate whose resource id is a path placeholder: an authorization gate of
/// `Type:{name}`. It attaches only through `route_gate!`, which checks the
/// placeholder against the route's path, or by name with
/// [`MethodGates::gate_unchecked_path`](super::MethodGates::gate_unchecked_path).
/// Sealed.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a gate whose resource is a path placeholder",
    note = "a gate whose resource id is a literal, and every other gate, attaches with `.gate(..)`"
)]
pub trait PathGate: sealed::PathGate {
    /// The resource template of the gate, which names its placeholder.
    #[doc(hidden)]
    fn path_template(&self, _: sealed::Token) -> &'static str;
}

impl<const PATH: bool, K> sealed::IntoGate for AuthGate<PATH, K> {}
impl<K> sealed::RouterWide for AuthGate<false, K> {}
impl<K> RouterWide for AuthGate<false, K> {}

// An `AuthGate<true>` is an authorization gate: `AuthzGates::gate` builds
// it, over a template whose id is a placeholder, and nothing else does.
#[cfg(feature = "authz")]
impl<K> sealed::PathGate for AuthGate<true, K> {}
#[cfg(feature = "authz")]
impl<K> PathGate for AuthGate<true, K> {
    fn path_template(&self, _: sealed::Token) -> &'static str {
        match &self.spec.check {
            Check::Authz(spec) => spec.describe().1,
            Check::Authenticated | Check::Live(_) | Check::Partial | Check::Predicate(_) => "",
        }
    }
}

// The marker of the impl is `()`: a gate function's is the tuple of its
// extractors, which is never empty.
impl<const PATH: bool, K, L, E> IntoGate<L, E, ()> for AuthGate<PATH, K>
where
    K: 'static,
    L: InSession,
    E: EdgeProfile,
{
    type Service<I: InnerService> = AuthGateService<I>;

    fn wrap<I: InnerService>(&self, inner: I, _: sealed::Token) -> Self::Service<I> {
        AuthGateService {
            inner,
            spec: Arc::clone(&self.spec),
        }
    }
}

/// One gate site around the service it guards.
#[derive(Clone)]
pub struct AuthGateService<I> {
    inner: I,
    spec: Arc<Spec>,
}

impl<I> std::fmt::Debug for AuthGateService<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthGateService").finish_non_exhaustive()
    }
}

/// The future an [`AuthGateService`] answers a request with.
type GateFuture = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

impl<I: InnerService> Service<Request> for AuthGateService<I> {
    type Response = Response;
    type Error = Infallible;
    type Future = GateFuture;

    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Result<(), Infallible>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request) -> Self::Future {
        // The service polled ready answers this request; a clone of it waits
        // for the next poll.
        let fresh = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, fresh);
        let spec = Arc::clone(&self.spec);
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            match decide(&spec, parts).await {
                Ok(Admitted { parts, .. }) => {
                    let Ok(response) = inner.call(Request::from_parts(parts, body)).await;
                    Ok(response.into_response())
                }
                Err(refused) => Ok(*refused),
            }
        })
    }
}

/// What a gate admitted: the head back, for the service the gate wraps,
/// with the session and the snapshot of the signed-in principal an
/// authenticating gate read.
struct Admitted {
    parts: Parts,
    signed_in: Option<(AuthSession, AuthSnapshot)>,
}

/// The answer that refuses a request, boxed so a decision stays small.
pub(crate) type Refused = Box<Response>;

/// The decision of one gate on one request: what it admitted, or its
/// answer. A request that reaches the gate without the session the stack's
/// session layer leaves on it is answered 500, with an error line.
async fn decide(spec: &Spec, parts: Parts) -> Result<Admitted, Refused> {
    let session = match AuthSession::from_carrier(&parts) {
        Ok(session) => session,
        Err(missing) => return Err(Box::new(missing.into_response())),
    };
    // The authorization gate reads the matched route's parameters, which
    // takes the head mutably.
    #[cfg(feature = "authz")]
    let mut parts = parts;
    let read: &ReadOnlySession = &session;
    // An authenticating gate reads the snapshot of the principal it admits,
    // which `snapshot()` answers for exactly the signed-in states, and keeps
    // it for a limiter inside it; a screening gate reads none.
    let (admitted, snapshot) = match &spec.check {
        Check::Authenticated => {
            let snapshot = read.snapshot().await;
            (snapshot.is_some(), snapshot)
        }
        Check::Live(validator) => match read.snapshot().await {
            Some(snapshot) => match validator.enforce_read_only(read).await {
                Ok(true) => (true, Some(snapshot)),
                Ok(false) => (false, None),
                Err(unverified) => return Err(Box::new(unverified.into_response())),
            },
            None => (false, None),
        },
        Check::Partial => (read.auth_state().await.is_authenticating(), None),
        Check::Predicate(test) => (test(read).await, None),
        #[cfg(feature = "authz")]
        Check::Authz(authz) => {
            use crate::authz::gate::AuthzRefused;
            match crate::authz::gate::decide(authz, &session, &mut parts).await {
                Ok(snapshot) => (true, Some(snapshot)),
                Err(AuthzRefused::NotSignedIn) => (false, None),
                Err(AuthzRefused::Policy(refusal)) => {
                    return Err(Box::new(refusal.into_response()));
                }
            }
        }
    };
    if admitted {
        Ok(Admitted {
            parts,
            signed_in: snapshot.map(|snapshot| (session, snapshot)),
        })
    } else if read.is_unverified().await {
        // What the gate judged is a guest standing in for a session nobody
        // could check, so its refusal would be of the wrong caller.
        Err(Box::new(SessionUnverified.into_response()))
    } else {
        Err(Box::new(spec.refusal.answer(&parts)))
    }
}

#[cfg(test)]
mod tests;
