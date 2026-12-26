//! The rate limiter as a gate: its key kind is its type, fixed by the
//! constructor that made it, so where it may attach is checked by the
//! compiler, and the code that names a request's bucket is the key's own.

use std::future::Future;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::{MatchedPath, Request};
use axum::http::request::Parts;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use tower::Service;
use zeroize::Zeroizing;

use super::RateLimitConfig;
use super::key_data::{Held, Holds, KeyData};
use super::keys::{self, Target};
use super::request_address::{address_target, peer_target, per_peer, resolved_address};
use super::store::{Acquire, BucketStore};
use crate::request_target::{RequestHost, RouteParams};
use crate::session::extractor::{AuthSession, ReadOnlySession};
#[cfg(feature = "bearer")]
use crate::stack::HasBearer;
#[cfg(feature = "service-secret")]
use crate::stack::HasServiceCaller;
use crate::stack::{EdgeProfile, HasWorkloadSteps, InSession, IpPeer, Level, OutsideSession, Peer};
use crate::stack::{InnerService, IntoGate, RouterWide};

/// What a limiter keys on, and so where it attaches: the marker types of
/// [`RateLimiter`]. Each is named for the value it keys on and has a
/// private field, so no code outside axess makes one, and each is a
/// zero-sized type that is `Clone` and `Copy`. What a key reads with (the
/// header's name, the custom key's function, the login limit's body bound
/// and tenant function) is held by the limiter its constructor made.
pub mod limit_key {
    use std::marker::PhantomData;

    use crate::stack::Private;

    /// The client address the stack's edge resolved:
    /// [`by_client_address`](super::RateLimiter::by_client_address).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ClientAddress(pub(crate) Private);
    /// The peer of the connection, its IP address:
    /// [`by_peer`](super::RateLimiter::by_peer).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Peer(pub(crate) Private);
    /// The signed-in user: [`by_user`](super::RateLimiter::by_user).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct User(pub(crate) Private);
    /// The signed-in user's tenant: [`by_tenant`](super::RateLimiter::by_tenant).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Tenant(pub(crate) Private);
    /// The identifier a login signs in:
    /// [`by_login_identifier`](super::RateLimiter::by_login_identifier).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LoginIdentifier(pub(crate) Private);
    /// The signed-in user and a header's slot:
    /// [`by_header`](super::RateLimiter::by_header).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Header(pub(crate) Private);
    /// A key of the application's own at level `L`:
    /// [`by_key`](super::RateLimiter::by_key).
    pub struct Custom<L>(pub(crate) PhantomData<fn() -> L>, pub(crate) Private);
    /// The internal caller a service secret names:
    /// `by_service_caller` (feature `service-secret`).
    #[cfg(feature = "service-secret")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ServiceSecretCaller(pub(crate) Private);
    /// The workload a bearer token names: `by_bearer_workload` (feature
    /// `bearer`).
    #[cfg(feature = "bearer")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BearerWorkload(pub(crate) Private);
    /// The workload principal the workload steps resolve:
    /// [`by_workload`](super::RateLimiter::by_workload).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct WorkloadPrincipal(pub(crate) Private);

    // By hand, so that no bound falls on the level `L`.
    impl<L> Clone for Custom<L> {
        fn clone(&self) -> Self {
            *self
        }
    }
    impl<L> Copy for Custom<L> {}
    impl<L> PartialEq for Custom<L> {
        fn eq(&self, _: &Self) -> bool {
            true
        }
    }
    impl<L> Eq for Custom<L> {}
    impl<L> std::fmt::Debug for Custom<L> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Custom")
        }
    }

    /// The keys a limiter may have inside a session gate's `then`: every
    /// session-side key but the login identifier's, whose limiter is no
    /// gate. Sealed.
    #[diagnostic::on_unimplemented(
        message = "`{Self}` is not a key a limiter may have inside a session gate",
        note = "`then` takes a limiter keyed on the client address, the peer, the user, the \
                tenant, a header, or a custom key of a level inside the session; a login limit \
                attaches with `limit_logins`"
    )]
    pub trait InsideGate: super::sealed::InsideGate {}
}

mod sealed {
    /// The seal of [`InsideGate`](super::limit_key::InsideGate).
    pub trait InsideGate {}
}

use limit_key::InsideGate;

impl sealed::InsideGate for limit_key::ClientAddress {}
impl InsideGate for limit_key::ClientAddress {}
impl sealed::InsideGate for limit_key::Peer {}
impl InsideGate for limit_key::Peer {}
impl sealed::InsideGate for limit_key::User {}
impl InsideGate for limit_key::User {}
impl sealed::InsideGate for limit_key::Tenant {}
impl InsideGate for limit_key::Tenant {}
impl sealed::InsideGate for limit_key::Header {}
impl InsideGate for limit_key::Header {}
impl<L: InSession> sealed::InsideGate for limit_key::Custom<L> {}
impl<L: InSession> InsideGate for limit_key::Custom<L> {}

/// A sliding-window rate limiter whose key kind is `K`, fixed by the
/// constructor that made it. It is a gate: it attaches with `.gate(..)` or
/// `.gate_routes(..)` where its key can be read, inside a session gate with
/// [`AuthGate::then`](crate::stack::AuthGate::then), or, for the login
/// limit, to a login handler with `limit_logins`.
///
/// A clone shares the original's buckets and its log record, so a limiter
/// cloned onto several routes gives one budget across them. Build one per
/// budget.
pub struct RateLimiter<K> {
    pub(super) shared: Arc<Shared<K>>,
}

impl<K> Clone for RateLimiter<K> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<K> std::fmt::Debug for RateLimiter<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("key", &std::any::type_name::<K>())
            .finish_non_exhaustive()
    }
}

/// The function of a custom key at level `L`.
pub(super) type CustomFn<L> = Arc<dyn Fn(&KeyRequest<'_, L>) -> Option<String> + Send + Sync>;

/// The state every clone of one limiter shares: its buckets, its
/// configuration, its log record and what its key reads with.
pub(super) struct Shared<K> {
    pub(super) store: BucketStore,
    retry_after: bool,
    /// Key for the debug-log fingerprints: random per limiter.
    log_key: Zeroizing<[u8; 32]>,
    metrics: Option<Arc<dyn crate::metrics::RequestGuardMetrics>>,
    pub(super) record: Record,
    key: Box<dyn Holds<K>>,
}

/// The routes, named by their matched template, for which a limiter has
/// logged each cause of a fallback: one line per route and cause.
#[derive(Default)]
pub(super) struct Record {
    /// A direct principal key met a caller with no principal (`error!`).
    pub(super) no_principal: RouteSet,
    /// A login body its handler's extractor refused, or a length limit cut
    /// short (`warn!`).
    pub(super) refused_body: RouteSet,
    /// A login value that named no identifier (`warn!`).
    pub(super) no_identifier: RouteSet,
    /// A sealed level's request whose check named no caller: a bearer
    /// request with no token, a workload request that resolves no workload
    /// (`warn!`).
    pub(super) no_caller: RouteSet,
}

/// A set of route templates, read without a lock.
#[derive(Default)]
pub(super) struct RouteSet(arc_swap::ArcSwap<std::collections::HashSet<Box<str>>>);

impl RouteSet {
    /// Whether `route` is new to the set; the call whose insert added it
    /// answers `true`, so exactly one caller logs for it.
    pub(super) fn first(&self, route: &str) -> bool {
        if self.0.load().contains(route) {
            return false;
        }
        let mut added = false;
        self.0.rcu(|routes| {
            if routes.contains(route) {
                added = false;
                Arc::clone(routes)
            } else {
                let mut grown = (**routes).clone();
                grown.insert(route.into());
                added = true;
                Arc::new(grown)
            }
        });
        added
    }
}

/// The route a request matched, as the log names it: its template, or `-`
/// outside a matched route.
pub(super) fn route_of(parts: &Parts) -> &str {
    parts
        .extensions
        .get::<MatchedPath>()
        .map_or("-", MatchedPath::as_str)
}

/// The limiter's answer to a request over its limit: 429, with
/// `Retry-After` unless the configuration turned it off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimited {
    retry_after: Option<u64>,
}

impl RateLimited {
    /// The 429 of a request refused without a bucket to read a wait from.
    pub(super) fn refused() -> Self {
        Self { retry_after: None }
    }
}

impl IntoResponse for RateLimited {
    fn into_response(self) -> Response {
        let mut response = StatusCode::TOO_MANY_REQUESTS.into_response();
        if let Some(secs) = self.retry_after
            && let Ok(value) = HeaderValue::from_str(&secs.to_string())
        {
            response.headers_mut().insert("retry-after", value);
        }
        response
    }
}

impl<K: KeyData> Shared<K> {
    /// What the key reads with.
    pub(super) fn key(&self) -> &K::Data {
        self.key.data()
    }
}

impl<K> Shared<K> {
    fn new(config: RateLimitConfig, key: Box<dyn Holds<K>>) -> Self {
        let mut log_key = Zeroizing::new([0u8; 32]);
        config.rng.fill_bytes(&mut *log_key);
        Self {
            store: BucketStore::new(config.max_requests, config.window, config.clock),
            retry_after: config.retry_after,
            log_key,
            metrics: config.metrics,
            record: Record::default(),
            key,
        }
    }

    /// Draw one token for `target`: the remaining count to report, when the
    /// bucket is the caller's own, or the 429.
    pub(super) fn draw(&self, target: &Target) -> Result<Option<u32>, RateLimited> {
        match self.store.try_acquire_target(target, self.store.now()) {
            Acquire::Allowed { remaining, shared } => {
                if let Some(metrics) = &self.metrics {
                    metrics.rate_limit_allowed();
                }
                // The count left in a bucket other callers draw on says how
                // many attempts they made, so only a caller's own bucket
                // reports it.
                Ok((!target.shared && !shared).then_some(remaining))
            }
            Acquire::Limited { retry_after_secs } | Acquire::Saturated { retry_after_secs } => {
                if let Some(metrics) = &self.metrics {
                    metrics.rate_limit_rejected();
                }
                tracing::debug!(
                    key_fingerprint = %keys::fingerprint(&*self.log_key, &target.key),
                    retry_after = retry_after_secs,
                    "rate limit exceeded"
                );
                Err(RateLimited {
                    retry_after: self.retry_after.then_some(retry_after_secs),
                })
            }
        }
    }

    /// The fingerprint this limiter logs for `key` (test hook).
    #[cfg(test)]
    pub(super) fn log_fingerprint(&self, key: &str) -> String {
        keys::fingerprint(&*self.log_key, key)
    }
}

impl<K> RateLimiter<K> {
    /// The limiter keyed on `K`, which its constructor chose, with what the
    /// key reads with.
    pub(super) fn with_key(config: RateLimitConfig, data: K::Data) -> Self
    where
        K: KeyData,
    {
        Self {
            shared: Arc::new(Shared::new(config, Box::new(Held(data)))),
        }
    }
}

impl RateLimiter<limit_key::ClientAddress> {
    /// Keyed on the client address the stack's edge resolved: one bucket
    /// per client, also behind a proxy the edge trusts. Attaches at any
    /// level, under any edge.
    pub fn by_client_address(config: RateLimitConfig) -> Self {
        Self::with_key(config, ())
    }
}

impl RateLimiter<limit_key::Peer> {
    /// Keyed on the IP address of the connection's peer: behind a proxy,
    /// one bucket for every client of the proxy. Attaches at any level,
    /// under an edge whose peer has an IP address.
    pub fn by_peer(config: RateLimitConfig) -> Self {
        Self::with_key(config, ())
    }
}

impl RateLimiter<limit_key::User> {
    /// Keyed on the signed-in user. Inside an authenticating gate
    /// ([`AuthGate::then`](crate::stack::AuthGate::then)) it keys on the
    /// session the gate admitted. Attached directly at a level inside the
    /// session, a caller with no signed-in principal is limited per client
    /// address, and an error is logged once per route: the type could not
    /// say that every caller there is signed in.
    pub fn by_user(config: RateLimitConfig) -> Self {
        Self::with_key(config, ())
    }
}

impl RateLimiter<limit_key::Tenant> {
    /// Keyed on the signed-in user's tenant: every user of one tenant draws
    /// on one bucket. Attaches as [`by_user`](RateLimiter::by_user) does.
    pub fn by_tenant(config: RateLimitConfig) -> Self {
        Self::with_key(config, ())
    }
}

impl RateLimiter<limit_key::Header> {
    /// Keyed on the signed-in user and one of 16 slots the header `name`'s
    /// value selects, with one further slot for a request without the header.
    /// Each slot has the whole limit, so one user who varies the header gets
    /// up to 17 times it and no more: add [`by_user`](RateLimiter::by_user)
    /// where the user as a whole needs a limit. Attached directly at a level inside
    /// the session, a caller with no signed-in principal is limited per
    /// client address, also behind a proxy the edge trusts, and an error is
    /// logged once per route, as [`by_user`](RateLimiter::by_user) does.
    /// Inside an authenticating gate there is no such caller.
    pub fn by_header(config: RateLimitConfig, name: HeaderName) -> Self {
        Self::with_key(config, name)
    }
}

impl<L: Level> RateLimiter<limit_key::Custom<L>> {
    /// Keyed on what `f` answers for the request at level `L`, under a kind
    /// of its own, so no answer shares a bucket with another key kind. A
    /// request `f` answers `None` for is limited per client address. `f` is
    /// synchronous and every read of the session is not, so it cannot key on
    /// what the session holds: use [`by_user`](RateLimiter::by_user) or
    /// [`by_tenant`](RateLimiter::by_tenant) for that.
    pub fn by_key<F>(config: RateLimitConfig, f: F) -> Self
    where
        F: Fn(&KeyRequest<'_, L>) -> Option<String> + Send + Sync + 'static,
    {
        let f: CustomFn<L> = Arc::new(f);
        Self::with_key(config, f)
    }
}

/// What a custom key's function reads: the request head, the resolved
/// client address, the host, the route's parameters and, at a level inside
/// the session, the session, read only; at a level outside it, the
/// request's extensions.
pub struct KeyRequest<'a, L> {
    head: &'a Parts,
    params: &'a RouteParams,
    address: IpAddr,
    session: Option<&'a ReadOnlySession>,
    level: PhantomData<fn() -> L>,
}

impl<L> std::fmt::Debug for KeyRequest<'_, L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRequest")
            .field("uri", &self.head.uri)
            .finish_non_exhaustive()
    }
}

impl<'a, L> KeyRequest<'a, L> {
    /// The request's method.
    pub fn method(&self) -> &'a axum::http::Method {
        &self.head.method
    }

    /// The request's URI.
    pub fn uri(&self) -> &'a axum::http::Uri {
        &self.head.uri
    }

    /// The request's headers.
    pub fn headers(&self) -> &'a axum::http::HeaderMap {
        &self.head.headers
    }

    /// The client address the stack's edge resolved.
    pub fn client_address(&self) -> IpAddr {
        self.address
    }

    /// The host the request names, through axess's one normalisation
    /// ([`RequestHost::of`]).
    pub fn host(&self) -> Option<RequestHost> {
        RequestHost::of(self.head)
    }

    /// One parameter of the route the request matched, as axum hands it to
    /// the handler's `Path`: in-segment parameters and a nest prefix's
    /// included, percent-decoded. `None` for a name the match does not
    /// hold, for a name it holds more than once (a route nested under a
    /// prefix that names the parameter alike, or one that names it twice),
    /// whose value a handler may read either way, for every name when any
    /// parameter of the match is not UTF-8, and outside a matched route.
    pub fn path_param(&self, name: &str) -> Option<&'a str> {
        self.params.get(name)
    }
}

impl<'a, L: InSession> KeyRequest<'a, L> {
    /// The request's session, read only. `Some` for every request a limiter
    /// at a level inside the session serves. Every read of it is
    /// asynchronous, so the synchronous key function cannot await one.
    pub fn session(&self) -> Option<&'a ReadOnlySession> {
        self.session
    }
}

impl<'a, L: OutsideSession> KeyRequest<'a, L> {
    /// The request's extensions, where a gate of the application's own may
    /// have put the caller it validated. A read there is dynamic: a gate
    /// left out, or placed inside the limiter, compiles, the function then
    /// answers `None`, and the request is limited per client address.
    pub fn extensions(&self) -> &'a axum::http::Extensions {
        &self.head.extensions
    }
}

/// A limiter keyed on `K`, attached directly around the service it guards,
/// at level `L` under an edge whose peer is `P`. Inside an authenticating
/// gate a limiter is part of the gate's service ([`Then`](super::Then)).
pub struct LimiterService<I, K, L, P> {
    inner: I,
    shared: Arc<Shared<K>>,
    seal: PhantomData<fn() -> (L, P)>,
}

impl<I: Clone, K, L, P> Clone for LimiterService<I, K, L, P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            shared: Arc::clone(&self.shared),
            seal: PhantomData,
        }
    }
}

impl<I, K, L, P> std::fmt::Debug for LimiterService<I, K, L, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LimiterService").finish_non_exhaustive()
    }
}

impl<K> RateLimiter<K> {
    /// The limiter attached directly around `inner`.
    pub(super) fn service<I, L, P>(&self, inner: I) -> LimiterService<I, K, L, P> {
        LimiterService {
            inner,
            shared: Arc::clone(&self.shared),
            seal: PhantomData,
        }
    }
}

/// The future a limiter answers a request with.
pub(super) type LimitFuture<Err> = Pin<Box<dyn Future<Output = Result<Response, Err>> + Send>>;

/// The answer to a request a limiter cannot key: the 500 of one built
/// outside the stack, boxed so the key functions' results stay small.
pub(super) type Refused = Box<Response>;

/// A request whose bucket is `target`: a draw on it, then `inner`'s answer
/// with the count left, or the 429.
pub(super) async fn answer<I, K>(
    shared: &Shared<K>,
    target: Result<Target, Refused>,
    mut inner: I,
    parts: Parts,
    body: Body,
) -> Result<Response, I::Error>
where
    I: Service<Request>,
    I::Response: IntoResponse,
{
    let target = match target {
        Ok(target) => target,
        Err(refused) => return Ok(*refused),
    };
    match shared.draw(&target) {
        Ok(remaining) => {
            let mut response = inner
                .call(Request::from_parts(parts, body))
                .await?
                .into_response();
            if let Some(remaining) = remaining
                && let Ok(value) = HeaderValue::from_str(&remaining.to_string())
            {
                response
                    .headers_mut()
                    .insert("x-ratelimit-remaining", value);
            }
            Ok(response)
        }
        Err(limited) => Ok(limited.into_response()),
    }
}

/// The `Service` of a limiter keyed on `$k`: `$key` names the bucket of
/// the request whose head is `$parts`, with the limiter's state in
/// `$shared`. The key's code is its own impl: no request chooses it.
macro_rules! keyed_service {
    ($k:ty, |$shared:pat_param, $parts:ident| $key:expr) => {
        impl<I, L, P> Service<Request> for LimiterService<I, $k, L, P>
        where
            I: Service<Request> + Clone + Send + 'static,
            I::Response: IntoResponse,
            I::Error: Send + 'static,
            I::Future: Send + 'static,
            L: Level,
            P: Peer,
        {
            type Response = Response;
            type Error = I::Error;
            type Future = LimitFuture<I::Error>;

            fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), I::Error>> {
                self.inner.poll_ready(cx)
            }

            fn call(&mut self, req: Request) -> Self::Future {
                // The service polled ready answers this request; a clone of
                // it waits for the next poll.
                let fresh = self.inner.clone();
                let inner = std::mem::replace(&mut self.inner, fresh);
                let shared = Arc::clone(&self.shared);
                Box::pin(async move {
                    let (mut head, body) = req.into_parts();
                    let target: Result<Target, Refused> = async {
                        let $shared: &Shared<$k> = &shared;
                        let $parts: &mut Parts = &mut head;
                        $key
                    }
                    .await;
                    answer(&shared, target, inner, head, body).await
                })
            }
        }
    };
}

keyed_service!(limit_key::ClientAddress, |_, parts| address_target(
    parts, "ip:"
));
keyed_service!(limit_key::Peer, |_, parts| peer_target::<P>(parts));
keyed_service!(limit_key::User, |shared, parts| {
    let session = session_of(parts)?;
    match session.snapshot().await {
        Some(snapshot) => Ok(keys::user_target(&snapshot.user_id)),
        None => nobody(shared, parts, &session).await,
    }
});
keyed_service!(limit_key::Tenant, |shared, parts| {
    let session = session_of(parts)?;
    match session.snapshot().await {
        Some(snapshot) => Ok(keys::tenant_target(&snapshot.tenant_id)),
        None => nobody(shared, parts, &session).await,
    }
});
keyed_service!(limit_key::Header, |shared, parts| {
    let session = session_of(parts)?;
    match session.snapshot().await {
        Some(snapshot) => Ok(keys::header_target(
            &snapshot.user_id,
            parts.headers.get(shared.key()),
        )),
        None => nobody(shared, parts, &session).await,
    }
});
keyed_service!(limit_key::Custom<L>, |shared, parts| {
    custom_target::<L>(shared.key(), parts, None).await
});
#[cfg(feature = "service-secret")]
keyed_service!(limit_key::ServiceSecretCaller, |_, parts| {
    super::sealed::service_caller_target(parts)
});
#[cfg(feature = "bearer")]
keyed_service!(limit_key::BearerWorkload, |shared, parts| {
    super::sealed::bearer_target(shared, parts)
});
keyed_service!(limit_key::WorkloadPrincipal, |shared, parts| {
    super::sealed::workload_target(shared, parts).await
});

/// The bucket of a custom key's request: what `f` answers for it, or its
/// client address when `f` answers `None`. At a level inside the session
/// `f` reads `session`, or the request's own when none is handed over.
pub(super) async fn custom_target<L: Level>(
    f: &CustomFn<L>,
    parts: &mut Parts,
    session: Option<&ReadOnlySession>,
) -> Result<Target, Refused> {
    let resolved = resolved_address(parts)?;
    let params = RouteParams::read(parts).await;
    let read;
    let session = match session {
        Some(session) => Some(session),
        None if crate::stack::in_session::<L>() => {
            read = session_of(parts)?;
            Some(&*read)
        }
        None => None,
    };
    let request = KeyRequest {
        head: parts,
        params: &params,
        address: resolved.ip,
        session,
        level: PhantomData,
    };
    match f(&request) {
        Some(key) => Ok(keys::custom_target(&key)),
        None => Ok(Target::address(resolved.ip, resolved.grouping, "anon:")),
    }
}

/// The bucket of a caller a user, tenant or header key finds no principal
/// for: a session that could not be checked is limited per client address and
/// says nothing of how the limiter is attached.
async fn nobody<K>(
    shared: &Shared<K>,
    parts: &Parts,
    session: &AuthSession,
) -> Result<Target, Refused> {
    if session.is_unverified().await {
        return per_peer(parts);
    }
    anonymous(shared, parts)
}

/// The bucket of a caller a directly attached user, tenant or header key
/// finds no principal for: its client address, with one error per route.
fn anonymous<K>(shared: &Shared<K>, parts: &Parts) -> Result<Target, Refused> {
    let route = route_of(parts);
    if shared.record.no_principal.first(route) {
        tracing::error!(
            target: "axess::ratelimit",
            route,
            "a user-, tenant- or header-keyed rate limiter met a caller with no signed-in \
             principal; limited per client address. Attach it inside an authenticating gate \
             with `.then(..)` to key every caller on its principal"
        );
    }
    per_peer(parts)
}

/// The session the stack's session layer left on the request, or the 500 a
/// request built outside the stack gets.
fn session_of(parts: &Parts) -> Result<AuthSession, Refused> {
    AuthSession::from_carrier(parts).map_err(|rejection| Box::new(rejection.into_response()))
}

// ── Attachment ───────────────────────────────────────────────────────────────

impl<K> crate::stack::sealed::IntoGate for RateLimiter<K> {}

macro_rules! router_wide {
    ($($k:ty),*) => {
        $(
            impl crate::stack::sealed::RouterWide for RateLimiter<$k> {}
            impl RouterWide for RateLimiter<$k> {}
        )*
    };
}

router_wide!(
    limit_key::ClientAddress,
    limit_key::Peer,
    limit_key::User,
    limit_key::Tenant,
    limit_key::Header
);
router_wide!(limit_key::WorkloadPrincipal);
#[cfg(feature = "service-secret")]
router_wide!(limit_key::ServiceSecretCaller);
#[cfg(feature = "bearer")]
router_wide!(limit_key::BearerWorkload);
impl<L> crate::stack::sealed::RouterWide for RateLimiter<limit_key::Custom<L>> {}
impl<L> RouterWide for RateLimiter<limit_key::Custom<L>> {}

macro_rules! direct_gate {
    ($k:ty, [$($bound:tt)*]) => {
        impl<L, E> IntoGate<L, E, ()> for RateLimiter<$k>
        where
            E: EdgeProfile,
            $($bound)*
        {
            type Service<I: InnerService> = LimiterService<I, $k, L, E::Peer>;

            fn wrap<I: InnerService>(
                &self,
                inner: I,
                _: crate::stack::sealed::Token,
            ) -> Self::Service<I> {
                self.service(inner)
            }
        }
    };
}

direct_gate!(limit_key::ClientAddress, [L: Level,]);
direct_gate!(limit_key::Peer, [L: Level, E::Peer: IpPeer,]);
direct_gate!(limit_key::User, [L: InSession,]);
direct_gate!(limit_key::Tenant, [L: InSession,]);
direct_gate!(limit_key::Header, [L: InSession,]);
direct_gate!(limit_key::Custom<L>, [L: Level,]);
#[cfg(feature = "service-secret")]
direct_gate!(limit_key::ServiceSecretCaller, [L: HasServiceCaller,]);
#[cfg(feature = "bearer")]
direct_gate!(limit_key::BearerWorkload, [L: HasBearer,]);
direct_gate!(limit_key::WorkloadPrincipal, [L: HasWorkloadSteps,]);
