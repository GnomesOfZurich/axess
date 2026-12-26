//! The per-account login limit: the identifier is the one the login
//! handler's own body value names, so no body is read twice.
//!
//! A login handler takes its body as [`LimitedLogin<B>`], `B` its own body
//! extractor (`Json<T>` or `Form<T>`, `T` naming its identifier through
//! [`LoginIdentified`]), and is routed with
//! [`limit_logins`](LoginHandlers::limit_logins). `LimitedLogin` runs `B`
//! once, counts the value's identifier against its account's bucket, and
//! hands the same value to the handler, or answers 429 before the handler
//! runs.

use std::borrow::Cow;
use std::convert::Infallible;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axess_identity::TenantId;
use axum::body::Body;
use axum::extract::{FromRef, FromRequest, FromRequestParts, MatchedPath, Request};
use axum::handler::Handler;
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt as _;

use super::RateLimitConfig;
use super::keys::{LoginKey, Target};
use super::limiter::{RateLimited, RateLimiter, Shared, limit_key};
use crate::request_target::{RequestHost, RouteParams};
use crate::stack::{App, EdgeProfile, Level, StackState, Stacked};

/// A login form, or a body extractor that yields one, that names the
/// identifier its login signs in and how its account store folds it. Both
/// items are required, so every impl states its fold. An extractor that
/// wraps another (a local newtype that maps a rejection) forwards both, as
/// `Form<T>` and `Json<T>` do.
///
/// ```rust
/// use std::borrow::Cow;
///
/// #[derive(serde::Deserialize)]
/// struct LoginForm {
///     username: String,
///     password: String,
/// }
///
/// impl axess_core::middleware::ratelimit::LoginIdentified for LoginForm {
///     fn login_identifier(&self) -> Option<Cow<'_, str>> {
///         Some(Cow::Borrowed(&self.username))
///     }
///     fn fold(normalised: String) -> String {
///         normalised
///     }
/// }
/// # let _ = |form: LoginForm| form.password;
/// ```
///
/// A map type has no impl: axess cannot know which key is the identifier.
/// Wrap the map in a type of your own with `#[serde(transparent)]`, which
/// deserialises as the map does, and read the field from it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not name the identifier its login signs in",
    note = "implement `axess::LoginIdentified` for the login form: return the field the handler logs in",
    note = "for a map type, wrap it in a type of your own with `#[serde(transparent)]` and read the field from the map"
)]
pub trait LoginIdentified {
    /// The identifier this login signs in, as the handler passes it to its
    /// login call: the field, borrowed, or a value the handler computes from
    /// its fields, owned. Never folded: axess normalises this answer first
    /// ([`normalise_identifier`](crate::validation::normalise_identifier):
    /// trimmed, NFKC, lower case, invisible format characters dropped), and
    /// a store that folds more folds in [`fold`](Self::fold), after that.
    /// `None` when the value names none.
    fn login_identifier(&self) -> Option<Cow<'_, str>>;

    /// The identifier the key is built from, given the one axess has
    /// normalised: `normalised` itself, unless the account store folds more
    /// than that normalisation (the dots in an address's local part, say),
    /// in which case it folds `normalised` as the store does. It has no
    /// `self`, so it never reads the raw text, and it runs after NFKC, so
    /// the compatibility forms NFKC maps to `.` or `@` are plain ones by
    /// then. An empty answer counts as no identifier. Required, with no
    /// default: a wrapper extractor writes `T::fold(normalised)`, and a form
    /// whose store folds nothing more writes `normalised`.
    fn fold(normalised: String) -> String;
}

impl<T: LoginIdentified> LoginIdentified for axum::Form<T> {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        self.0.login_identifier()
    }

    fn fold(normalised: String) -> String {
        T::fold(normalised)
    }
}

impl<T: LoginIdentified> LoginIdentified for axum::Json<T> {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        self.0.login_identifier()
    }

    fn fold(normalised: String) -> String {
        T::fold(normalised)
    }
}

/// A login's tenant, named from the request head and the route's
/// parameters, never from the body.
type TenantFn = dyn Fn(&LoginKeyRequest<'_>) -> Option<TenantId> + Send + Sync;

/// What a login limiter holds beside its buckets.
pub(super) struct LoginLimit {
    body_limit: usize,
    tenant: Option<Arc<TenantFn>>,
}

impl RateLimiter<limit_key::LoginIdentifier> {
    /// The per-account login limit: keyed on the identifier the login
    /// handler's own body value names ([`LimitedLogin`]), normalised and then
    /// folded by the form's [`LoginIdentified::fold`], one bucket per account
    /// across every address. The body is held to `body_limit` bytes,
    /// beneath any smaller `DefaultBodyLimit` the route sets. It attaches to
    /// a login handler with [`limit_logins`](LoginHandlers::limit_logins),
    /// never as a gate.
    ///
    /// A request whose body the handler's extractor refuses, or whose value
    /// names no identifier, is limited per client address, with one warning
    /// per route for each of the two causes. A body over any length limit
    /// beneath the wrapper, its own or an outer one, is answered 413 with
    /// axum's text, whatever the extractor is and whatever wraps the body;
    /// every other refusal is the extractor's own. A body whose
    /// `Content-Length` states more than `body_limit` is answered 413 before
    /// the extractor runs and draws on no bucket. The extractor reads in
    /// `from_request` all of the body it reads, as `Form` and `Json` do.
    ///
    /// A login limited per client address is told what is left of its
    /// bucket in `x-ratelimit-remaining`, whatever the handler or the
    /// extractor answers; one counted against its account's bucket, which
    /// every address naming the account draws on, is told nothing.
    pub fn by_login_identifier(config: RateLimitConfig, body_limit: usize) -> Self {
        Self::with_key(
            config,
            LoginLimit {
                body_limit,
                tenant: None,
            },
        )
    }

    /// [`by_login_identifier`](Self::by_login_identifier), with the login's
    /// identifier scoped to the tenant `tenant` names from the request head
    /// and the route's parameters, so one name in two tenants is two
    /// buckets. The function never receives the body: a tenant the caller
    /// writes there is the caller's to choose. A login whose tenant the
    /// function cannot name keys on the identifier alone, per account across
    /// tenants, never per address.
    pub fn by_login_identifier_in_tenant<F>(
        config: RateLimitConfig,
        body_limit: usize,
        tenant: F,
    ) -> Self
    where
        F: Fn(&LoginKeyRequest<'_>) -> Option<TenantId> + Send + Sync + 'static,
    {
        Self::with_key(
            config,
            LoginLimit {
                body_limit,
                tenant: Some(Arc::new(tenant)),
            },
        )
    }
}

/// The request head a login's tenant is read from. Only the login limit
/// builds one.
pub struct LoginKeyRequest<'a> {
    head: &'a Parts,
    params: &'a RouteParams,
}

impl std::fmt::Debug for LoginKeyRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginKeyRequest")
            .field("uri", &self.head.uri)
            .finish_non_exhaustive()
    }
}

impl<'a> LoginKeyRequest<'a> {
    /// The request head as the limit holds it: method, URI, headers and the
    /// extension map.
    pub fn head(&self) -> &'a Parts {
        self.head
    }

    /// The host the request names ([`RequestHost::of`]).
    pub fn host(&self) -> Option<RequestHost> {
        RequestHost::of(self.head)
    }

    /// One parameter of the route the request matched, as axum hands it to
    /// the handler's `Path`: in-segment parameters (`/org-{tenant}`) and a
    /// nest prefix's included, percent-decoded. `None` for a name the match
    /// does not hold, for a name it holds more than once (a route nested
    /// under a prefix that names the parameter alike, or one that names it
    /// twice), whose value a handler may read either way, for every name
    /// when any parameter of the match is not UTF-8 once decoded, and
    /// outside a matched route; in a nested router's own fallback, the
    /// prefix's parameters, as `Path` reads them.
    pub fn path_param(&self, name: &str) -> Option<&'a str> {
        self.params.get(name)
    }
}

/// The state a login handler's extractors run under: the router's state,
/// and the limiter `limit_logins` was given. Only `limit_logins` makes one.
pub struct LoginCtx<L, A, E> {
    stacked: Stacked<L, A, E>,
    limiter: RateLimiter<limit_key::LoginIdentifier>,
    call: Arc<LoginCall>,
}

impl<L, A: Clone, E> Clone for LoginCtx<L, A, E> {
    fn clone(&self) -> Self {
        Self {
            stacked: self.stacked.clone(),
            limiter: self.limiter.clone(),
            call: Arc::clone(&self.call),
        }
    }
}

/// What the extraction of one login request leaves for its wrapper: whether
/// a length limit tripped while the body was read, and what is left of the
/// caller's own bucket when the draw was on one.
#[derive(Default)]
struct LoginCall {
    tripped: AtomicBool,
    remaining: std::sync::OnceLock<u32>,
}

impl LoginCall {
    /// Keep what a draw left of the caller's own bucket, for the response.
    fn left(&self, remaining: Option<u32>) {
        if let Some(remaining) = remaining {
            // A request draws once, so the cell is empty.
            let _ = self.remaining.set(remaining);
        }
    }
}

impl<L, A, E> crate::stack::sealed::StackState for LoginCtx<L, A, E> {}
impl<L, A, E> StackState for LoginCtx<L, A, E>
where
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    type Level = L;
    type Edge = E;
}

impl<L, A, E, T> FromRequestParts<LoginCtx<L, A, E>> for App<T>
where
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
    T: FromRef<A>,
{
    type Rejection = Infallible;

    async fn from_request_parts(
        _: &mut Parts,
        state: &LoginCtx<L, A, E>,
    ) -> Result<Self, Self::Rejection> {
        Ok(App(T::from_ref(state.stacked.app())))
    }
}

/// The login handler's own body extractor `B`, counted against the bucket
/// of the identifier its value names before the handler runs. It extracts
/// only in a handler that [`limit_logins`](LoginHandlers::limit_logins)
/// wraps, and only as that handler's last argument.
///
/// `B` runs once, and the handler receives the value whose identifier was
/// counted. A body over any length limit beneath the wrapper is answered
/// 413 with axum's length-trip text, whatever `B` is, after a draw on the
/// caller's per-address bucket; one whose `Content-Length` states more than
/// the limiter's bound is answered 413 before `B` runs, drawing on no
/// bucket. Every other refusal is `B`'s own, after a draw on the caller's
/// per-address bucket. `B` reads in `from_request` all of the body it
/// reads, as `Form` and `Json` do. A draw on the caller's per-address
/// bucket puts what is left of it in the response's
/// `x-ratelimit-remaining`.
#[derive(Debug, Clone, Copy, Default)]
pub struct LimitedLogin<B: LoginIdentified>(pub B);

/// [`LimitedLogin`]'s refusal: the limiter's 429, the 413 of a length limit
/// that tripped beneath the wrapper while the body extractor read, or the
/// body extractor's own rejection, answered as that extractor answers it.
#[derive(Debug)]
pub enum LimitedLoginRejection<R> {
    /// Over the limit: 429 with `Retry-After`.
    Limited(RateLimited),
    /// A length limit tripped while the body was read: 413.
    TooLarge,
    /// The body extractor's own rejection.
    Body(R),
}

/// The body text axum gives a length trip.
pub(super) const LENGTH_TRIP_TEXT: &str =
    "Failed to buffer the request body: length limit exceeded";

impl<R: IntoResponse> IntoResponse for LimitedLoginRejection<R> {
    fn into_response(self) -> Response {
        match self {
            Self::Limited(limited) => limited.into_response(),
            Self::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                LENGTH_TRIP_TEXT,
            )
                .into_response(),
            Self::Body(rejection) => rejection.into_response(),
        }
    }
}

/// The most errors the trip walk steps through: an error whose `source()`
/// returns itself must not hold a request.
const TRIP_WALK_STEPS: usize = 32;

/// Whether a length limit tripped: the error itself, or any error its
/// `source()` chain reaches, within [`TRIP_WALK_STEPS`]. At each step the
/// error itself is tried first, then the error it carries, then its
/// `source()`. A wrapper that forwards `source()` to its carried error's
/// own `source()` skips the carried error, so the walk steps into such a
/// wrapper through what it carries: an `io::Error` through `get_ref()`, an
/// `Arc` of any error, and a `Box` or `Arc` of an `io::Error` or of the
/// length error itself.
pub(super) fn holds_length_limit(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut next = Some(error);
    for _ in 0..TRIP_WALK_STEPS {
        let Some(e) = next else {
            return false;
        };
        if e.downcast_ref::<http_body_util::LengthLimitError>()
            .is_some()
        {
            return true;
        }
        next = carried(e).or_else(|| e.source());
    }
    false
}

/// The error `e` carries, where `e` is a wrapper whose `source()` would
/// skip it.
fn carried<'a>(
    e: &'a (dyn std::error::Error + 'static),
) -> Option<&'a (dyn std::error::Error + 'static)> {
    use http_body_util::LengthLimitError;
    use std::error::Error;
    if let Some(io) = e.downcast_ref::<std::io::Error>() {
        return io
            .get_ref()
            .map(|carried| carried as &(dyn Error + 'static));
    }
    if let Some(shared) = e.downcast_ref::<Arc<dyn Error + Send + Sync>>() {
        return Some(&**shared as &(dyn Error + 'static));
    }
    if let Some(shared) = e.downcast_ref::<Arc<dyn Error + Send>>() {
        return Some(&**shared as &(dyn Error + 'static));
    }
    if let Some(shared) = e.downcast_ref::<Arc<dyn Error>>() {
        return Some(&**shared as &(dyn Error + 'static));
    }
    if let Some(io) = e.downcast_ref::<Box<std::io::Error>>() {
        return Some(&**io as &(dyn Error + 'static));
    }
    if let Some(io) = e.downcast_ref::<Arc<std::io::Error>>() {
        return Some(&**io as &(dyn Error + 'static));
    }
    if let Some(trip) = e.downcast_ref::<Box<LengthLimitError>>() {
        return Some(&**trip as &(dyn Error + 'static));
    }
    e.downcast_ref::<Arc<LengthLimitError>>()
        .map(|trip| &**trip as &(dyn Error + 'static))
}

/// `body` held to `limit` bytes, at the error depth the handler's
/// extractor reads without the wrapper, noting in `call` whether any
/// length limit beneath tripped.
fn held_body(body: Body, limit: usize, call: Arc<LoginCall>) -> Body {
    Body::new(
        http_body_util::Limited::new(body, limit)
            .map_err(move |error: axum::BoxError| {
                if holds_length_limit(&*error) {
                    call.tripped.store(true, Ordering::Release);
                }
                match error.downcast::<axum::Error>() {
                    // The inner body's error, as it was.
                    Ok(inner) => *inner,
                    // This bound's own trip, one layer.
                    Err(own) => axum::Error::new(own),
                }
            })
            .boxed_unsync(),
    )
}

/// Why a login was limited per client address.
#[derive(Debug, Clone, Copy)]
enum PerPeer {
    RefusedBody,
    NoIdentifier,
}

/// A draw on the caller's per-address bucket, with one warning per route
/// for each cause: what is left of the bucket, or the 429.
fn draw_per_peer(
    shared: &Shared<limit_key::LoginIdentifier>,
    route: Option<&MatchedPath>,
    address: Option<crate::client_address::Resolved>,
    cause: PerPeer,
) -> Result<Option<u32>, RateLimited> {
    let Some(address) = address else {
        // Every served request carries the edge's answer.
        tracing::error!(
            target: "axess::ratelimit",
            "a login reached its limit without the address the edge resolves; it was not \
             served through the stack's edge, or a layer rebuilt it without its extensions; \
             answering 429"
        );
        return Err(RateLimited::refused());
    };
    let route = route.map_or("-", MatchedPath::as_str);
    match cause {
        PerPeer::RefusedBody => {
            if shared.record.refused_body.first(route) {
                tracing::warn!(
                    target: "axess::ratelimit",
                    route,
                    "a login body its handler's extractor refused, or a length limit cut short; \
                     limited per client address"
                );
            }
        }
        PerPeer::NoIdentifier => {
            if shared.record.no_identifier.first(route) {
                tracing::warn!(
                    target: "axess::ratelimit",
                    route,
                    "a login value named no identifier; limited per client address. If the \
                     login handler served this request, its `LoginIdentified` impl does not \
                     return the identifier it logs in"
                );
            }
        }
    }
    shared.draw(&Target::address(address.ip, address.grouping, "anon:"))
}

impl<B, L, A, E> FromRequest<LoginCtx<L, A, E>> for LimitedLogin<B>
where
    B: FromRequest<LoginCtx<L, A, E>> + LoginIdentified,
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    type Rejection = LimitedLoginRejection<B::Rejection>;

    async fn from_request(
        req: Request,
        state: &LoginCtx<L, A, E>,
    ) -> Result<Self, Self::Rejection> {
        let shared = &state.limiter.shared;
        let limit = shared.key();
        let (mut parts, body) = req.into_parts();
        // Only a per-address draw reads the address and the route, and it
        // can only follow `B`, but `B` takes the head by value: both are
        // taken here, on every request, as one extension lookup each and
        // one reference count on the route's template.
        let address = crate::client_address::Resolved::of(&parts.extensions);
        let route = parts.extensions.get::<MatchedPath>().cloned();
        let tenant = match &limit.tenant {
            Some(tenant) => {
                let params = RouteParams::read(&mut parts).await;
                tenant(&LoginKeyRequest {
                    head: &parts,
                    params: &params,
                })
            }
            None => None,
        };
        let declared = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|text| text.parse::<u64>().ok());
        let bound = u64::try_from(limit.body_limit).unwrap_or(u64::MAX);
        // A body that states a length over the bound is refused before it
        // is read, as a length limit layer refuses it: it draws on no
        // bucket, since it costs nothing to refuse.
        if declared.is_some_and(|length| length > bound) {
            return Err(LimitedLoginRejection::TooLarge);
        }
        let call = &state.call;
        let body = held_body(body, limit.body_limit, Arc::clone(call));
        let extracted = B::from_request(Request::from_parts(parts, body), state).await;
        let per_peer = |cause| -> Result<(), LimitedLoginRejection<B::Rejection>> {
            draw_per_peer(shared, route.as_ref(), address, cause)
                .map(|remaining| call.left(remaining))
                .map_err(LimitedLoginRejection::Limited)
        };
        if call.tripped.load(Ordering::Acquire) {
            per_peer(PerPeer::RefusedBody)?;
            return Err(LimitedLoginRejection::TooLarge);
        }
        let value = match extracted {
            Ok(value) => value,
            Err(rejection) => {
                per_peer(PerPeer::RefusedBody)?;
                return Err(LimitedLoginRejection::Body(rejection));
            }
        };
        let key = value
            .login_identifier()
            .and_then(|identifier| LoginKey::folded(&identifier, B::fold, tenant));
        match key {
            Some(key) => {
                let remaining = shared
                    .draw(&key.target())
                    .map_err(LimitedLoginRejection::Limited)?;
                call.left(remaining);
            }
            None => per_peer(PerPeer::NoIdentifier)?,
        }
        Ok(LimitedLogin(value))
    }
}

/// `.limit_logins(limiter)` on a login handler whose last argument is
/// [`LimitedLogin<B>`]: the handler as one of its router's state, counting
/// each login against the bucket of the identifier its value names. In
/// `axess::prelude`.
///
/// Call it before any `.gate(..)`: a gated handler is a handler of the
/// router's state, and `limit_logins` wants one of the login state, so
/// every gate stands outside the limit. A handler that cannot take it is
/// most likely reported as "the method `limit_logins` exists ... but its
/// trait bounds were not satisfied" (E0599), or else as the unmet
/// `EndsInLimitedLogin` (E0277). The two causes are a last argument that is
/// not a bare `LimitedLogin<..>` (an `Option` or a `Result` of it is not
/// taken), and a handler already gated.
///
/// ```rust
/// use axess_core::middleware::ratelimit::{LoginHandlers, RateLimiter};
/// use axum::routing::post;
///
/// # use axess_core::middleware::ratelimit::{LimitedLogin, LoginIdentified, RateLimitConfig};
/// # use axess_core::stack::{Sessionless, Stacked};
/// # async fn login_handler<T: LoginIdentified>(LimitedLogin(_): LimitedLogin<axum::Json<T>>) {}
/// # fn route<T>(cfg: RateLimitConfig) -> axum::routing::MethodRouter<Stacked<Sessionless>>
/// # where
/// #     T: LoginIdentified + serde::de::DeserializeOwned + Send + 'static,
/// # {
/// # let login_handler = login_handler::<T>;
/// let per_login = RateLimiter::by_login_identifier(cfg, 16 * 1024);
/// let login = post(login_handler.limit_logins(per_login));
/// # login
/// # }
/// ```
#[diagnostic::on_unimplemented(
    message = "`limit_logins` wraps a login handler whose last argument is `LimitedLogin<..>`",
    note = "take the body as `LimitedLogin<Json<T>>` or `LimitedLogin<Form<T>>`, and call \
            `limit_logins` before `.gate(..)`"
)]
pub trait LoginHandlers<T, L, A, E>: Sized {
    /// The handler, its logins counted by `limiter`.
    fn limit_logins(
        self,
        limiter: RateLimiter<limit_key::LoginIdentifier>,
    ) -> impl Handler<T, Stacked<L, A, E>>;
}

impl<H, T, L, A, E> LoginHandlers<T, L, A, E> for H
where
    H: Handler<T, LoginCtx<L, A, E>>,
    T: sealed::EndsInLimitedLogin + 'static,
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    fn limit_logins(
        self,
        limiter: RateLimiter<limit_key::LoginIdentifier>,
    ) -> impl Handler<T, Stacked<L, A, E>> {
        LimitLogins {
            handler: self,
            limiter,
            seal: PhantomData,
        }
    }
}

/// What a wrapped login handler is a handler of: its extractors, the
/// level, the application state and the edge.
type HandlerOf<T, L, A, E> = PhantomData<fn() -> (T, L, A, E)>;

/// A login handler with its limiter, as a handler of the router's state.
struct LimitLogins<H, T, L, A, E> {
    handler: H,
    limiter: RateLimiter<limit_key::LoginIdentifier>,
    seal: HandlerOf<T, L, A, E>,
}

impl<H: Clone, T, L, A, E> Clone for LimitLogins<H, T, L, A, E> {
    fn clone(&self) -> Self {
        Self {
            handler: self.handler.clone(),
            limiter: self.limiter.clone(),
            seal: PhantomData,
        }
    }
}

impl<H, T, L, A, E> Handler<T, Stacked<L, A, E>> for LimitLogins<H, T, L, A, E>
where
    H: Handler<T, LoginCtx<L, A, E>>,
    T: 'static,
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    type Future = Pin<Box<dyn Future<Output = Response> + Send>>;

    fn call(self, req: Request, stacked: Stacked<L, A, E>) -> Self::Future {
        let call = Arc::new(LoginCall::default());
        let ctx = LoginCtx {
            stacked,
            limiter: self.limiter,
            call: Arc::clone(&call),
        };
        let answer = self.handler.call(req, ctx);
        Box::pin(async move {
            let mut response = answer.await;
            // What is left of the caller's own bucket, as every limiter
            // reports it: never the count of a bucket others draw on.
            if let Some(&remaining) = call.remaining.get() {
                response
                    .headers_mut()
                    .insert("x-ratelimit-remaining", HeaderValue::from(remaining));
            }
            response
        })
    }
}

pub(super) mod sealed {
    use super::{LimitedLogin, LoginIdentified};

    /// The argument tuples of a login handler: axum's `(M, T1, .., Tn,
    /// Tlast)` with `Tlast` a bare `LimitedLogin<B>`. Sealed.
    #[diagnostic::on_unimplemented(
        message = "the login handler's last argument is not `LimitedLogin<..>`",
        note = "take the body bare, as `LimitedLogin<Json<T>>` or `LimitedLogin<Form<T>>`: not in \
                an `Option` or a `Result`",
        note = "call `limit_logins` on the handler before `.gate(..)`"
    )]
    pub trait EndsInLimitedLogin {}

    macro_rules! ends_in_limited_login {
        ($($t:ident),*) => {
            impl<M, $($t,)* B: LoginIdentified> EndsInLimitedLogin for (M, $($t,)* LimitedLogin<B>,) {}
        };
    }

    ends_in_limited_login!();
    ends_in_limited_login!(T1);
    ends_in_limited_login!(T1, T2);
    ends_in_limited_login!(T1, T2, T3);
    ends_in_limited_login!(T1, T2, T3, T4);
    ends_in_limited_login!(T1, T2, T3, T4, T5);
    ends_in_limited_login!(T1, T2, T3, T4, T5, T6);
    ends_in_limited_login!(T1, T2, T3, T4, T5, T6, T7);
    ends_in_limited_login!(T1, T2, T3, T4, T5, T6, T7, T8);
    ends_in_limited_login!(T1, T2, T3, T4, T5, T6, T7, T8, T9);
    ends_in_limited_login!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10);
    ends_in_limited_login!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11);
    ends_in_limited_login!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12);
    ends_in_limited_login!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13);
    ends_in_limited_login!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14);
    ends_in_limited_login!(
        T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14, T15
    );
}
