//! The stack: what is outside a router, recorded in the router's state type.
//!
//! An axess router is a `Router<Stacked<L, A, E>>`. Its state names the
//! *level* `L` the routes stand at (what the layers outside them have
//! already established), the application's own state `A`, and the *edge*
//! `E` the stack is served through. Every axess extractor is bounded on
//! that state, so a handler that reads a value a layer writes compiles only
//! where that layer is outside it: a missing dependency is a compile error,
//! never a 500 at run time.
//!
//! ```rust,no_run
//! use axess_core::client_address::{ClientAddress, TrustedProxies};
//! use axess_core::stack::{AuthStack, Edge, Sessionless, Stacked};
//! use axum::{Router, routing::get};
//!
//! async fn hello(address: ClientAddress) -> String {
//!     format!("hello, {}", address.ip())
//! }
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let stack = AuthStack::new((), Edge::new(TrustedProxies::loopback_only()));
//! let routes: Router<Stacked<Sessionless>> = Router::new().route("/", get(hello));
//! let served = stack.edge(routes).serve();
//!
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
//! axum::serve(listener, served.into_make_service()).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # The edge
//!
//! [`Edge`] fixes where a request's client address comes from and which
//! request-scoped values the stack carries: request ids, the W3C trace
//! context and, under the `mtls` feature, the client's certificate chain.
//! [`AuthStack::edge`] takes the sessionless router and returns the
//! [`EdgeAssembly`], whose [`serve`](EdgeAssembly::serve) is the only way to
//! get something a server can run. Outer to inner, a served request meets:
//!
//! 1. the address layer, which resolves the client address (or refuses the
//!    request, on a listener whose connections carry no peer address);
//! 2. the edge slot: [`EdgeAssembly::gate`] and [`EdgeAssembly::layer`];
//! 3. the request id, on an edge built with `Edge::request_ids`
//!    ([`HasRequestIds`]);
//! 4. the trace context, on an edge built with `Edge::trace_context`
//!    ([`HasTraceContext`]);
//! 5. the routes.
//!
//! The address is outside everything else because the audit context, the
//! rate limiter, the device fingerprint and the login throttle all read it.
//! A tower layer that should see the request id and the trace context
//! (`TraceLayer`, a correlation layer) goes on the sessionless router before
//! [`AuthStack::edge`]; one that should run before the address is resolved
//! goes on [`Served::layer`].
//!
//! # Sessions
//!
//! A router of a level inside the session reaches the edge through a
//! session assembly, which applies the [`Sessions`](crate::session::Sessions)
//! and gives back a sessionless router:
//!
//! - [`AuthStack::guarded`] takes the routes of
//!   [`Guarded`], inside the session and CSRF. The
//!   [`GuardedAssembly`] takes its CSRF step,
//!   [`csrf`](crate::stack::GuardedAssembly::csrf), before anything else; then gates and
//!   layers in its slot, between the session and CSRF, typed at
//!   [`BeforeCsrf`], where the session is read only; then
//!   [`sessions`](crate::stack::GuardedAssembly::sessions).
//! - [`AuthStack::session_without_csrf`] takes the routes of
//!   [`SessionOnly`], inside the session with CSRF
//!   opted out by name. No default leads there.
//!
//! Either assembly mounts device keys (feature `device-keys`) with
//! `device_keys(keys, f)`: the two key routes among its routes, inside the
//! session, its slot and, on the guarded assembly, CSRF, with the rate
//! limiter `f` puts in front of them, or with no limit by name
//! (`device_keys_without_rate_limit`). Another assembly of the same router
//! over the same session store holds its sessions to the same keys with
//! `device_keys_without_routes(keys)`, as a router serves each path once.
//! An assembly held to keys takes only sessions given a device resolver.
//!
//! `AuthSession` is read where the session may be written
//! ([`SessionWritable`]); `ReadOnlySession` at every level inside the
//! session ([`InSession`]); the CSRF token only inside CSRF ([`InCsrf`]).
//! Outer to inner, a guarded request meets the address, the edge slot, the
//! request id, the trace context, the session, the guarded slot, CSRF and
//! the routes. A sessionless router merged with the one `sessions(..)`
//! returns stands outside the session and CSRF, as webhooks and assets do.
//! `sessions(..)` refuses a session or CSRF setting no browser honours with
//! [`StackError`], naming the setting.
//!
//! # Gates
//!
//! A gate is what a router runs before its handlers, typed by the level it
//! stands at: a function of yours, as axum's `from_fn` middleware is
//! ([`gate_fn`] and [`gate_fn_with_state`]), or one axess decides on the
//! session ([`AuthGate`]: `authenticated()`, `live(v)`, `partial()`,
//! `predicate(f, refusal)`, and the authorization gate `require_authz!`
//! builds). Each is attached with `.gate(..)` on a router, a method router
//! or one method's handler, or `.gate_routes(..)` on the routes alone
//! ([`RouterGates`], [`MethodGates`], [`HandlerGates`];
//! `use axess_core::stack::prelude::*;` brings the three in). A gate is not
//! a tower layer, so it cannot be attached anywhere its level is unknown.
//! An authorization gate whose resource id is a path placeholder
//! ([`PathGate`]) attaches through `route_gate!`, which checks the
//! placeholder against the route's path.
//!
//! # Machine callers
//!
//! Routes that a machine calls stand under a check that proves the caller,
//! at a level of their own, and the stack seals each into a sessionless
//! router:
#![cfg_attr(feature = "service-secret", doc = "[`AuthStack::service_secrets`]")]
#![cfg_attr(not(feature = "service-secret"), doc = "`AuthStack::service_secrets`")]
//! (a shared secret, feature
//! `service-secret`), `AuthStack::bearer_tokens` (a bearer token, feature
//! `bearer`) and [`AuthStack::workloads`] (a workload principal its
//! `WorkloadSteps` resolve). Each level
//! reads the caller its check proves, and only there:
//! `ServiceSecretCaller` under
//! [`ServiceSecret`](crate::stack::level::ServiceSecret), `BearerWorkload`
//! under [`Bearer`](crate::stack::level::Bearer), `AuthWorkloadPrincipal`
//! under [`Workload`](crate::stack::level::Workload); and a rate limiter
//! keyed on that caller attaches there alone.
//!
//! ## Fallbacks of merged routers
//!
//! Each check, and every router-wide `.gate(..)` on its routes or on the
//! router it returns, also covers the routes' fallback. Where neither router
//! of a `merge` sets a fallback, axum keeps the merged-in router's. So in
//! `public.merge(machine)`, a path no route matches meets the machine
//! routes' check and router-wide gates:
//!
//! - the service-secret check answers `401` once a secret is configured,
//!   and the bearer check answers `401` for a token it refuses, where the
//!   application would answer `404`;
//! - a router-wide limiter counts the request, an address limiter on the
//!   router `workloads(..)` returns included;
//! - a router-wide `by_workload` runs the workload steps, which record a
//!   JWT-SVID's `jti`.
//!
//! To avoid this, merge the other routes into the sealed router
//! (`machine.merge(public)`), give them a fallback of their own (a merge
//! keeps it on either side), or attach the gate with `.gate_routes(..)`,
//! which leaves the fallback out.

use std::marker::PhantomData;
use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use axum::response::IntoResponse;
use axum::routing::Route;
use axum::{Router, extract::Request};
use tower::{Layer, Service};

mod address;
mod assembly;
mod auth_gate;
#[cfg(feature = "bearer")]
mod bearer;
#[cfg(feature = "mtls")]
mod certificates;
mod checks;
mod edge;
pub(crate) mod gate;
mod gated_arm;
#[cfg(feature = "device-keys")]
mod keys;

#[cfg(feature = "device-keys")]
pub use assembly::WithKeys;
pub use assembly::{CsrfApplied, CsrfDue, GuardedAssembly, KeysNeed, NoKeys, SessionOnlyAssembly};
#[cfg(feature = "device-keys")]
pub use keys::{KeyRoutes, LimitedKeyRoutes};

pub use auth_gate::{AuthGate, CheckFuture, PathGate, gate_kind};
pub(crate) use auth_gate::{SignedIn, SignedInGate};
#[cfg(feature = "mtls")]
pub use edge::{Certificates, CertifiedPeer};
pub use edge::{
    Edge, EdgeProfile, HasCertificates, HasRequestIds, HasTraceContext, IpPeer, Peer, UnixPeer,
};
pub(crate) use gate::InnerService;
pub use gate::{
    GateFn, GateState, HandlerGates, IntoGate, MethodGates, RouterGates, RouterWide, gate_fn,
    gate_fn_with_state,
};
/// What `route_gate!` expands to; not part of the stable API.
#[doc(hidden)]
pub use gated_arm::{GatedArm, assert_placeholders_in_path, route_gated};

#[cfg(feature = "bearer")]
pub(crate) use bearer::carried_caller as bearer_caller;
#[cfg(feature = "mtls")]
pub use certificates::PeerCertificates;
#[cfg(feature = "mtls")]
pub(crate) use certificates::read as read_certificates;
/// The DER form of a certificate, the element of a chain a certificate
/// source answers (feature `mtls`).
#[cfg(feature = "mtls")]
pub use rustls_pki_types::CertificateDer;

/// The gate traits, brought into scope without names:
/// `use axess_core::stack::prelude::*;`.
pub mod prelude {
    pub use super::{HandlerGates as _, MethodGates as _, RouterGates as _};
    pub use crate::middleware::ratelimit::LoginHandlers as _;
}

/// What only axess can name: the seals of the stack's traits, and the
/// argument of their hidden methods.
pub(crate) mod sealed {
    /// The seal of [`Level`](super::Level).
    pub trait Level {
        /// Whether the level stands inside the session.
        const IN_SESSION: bool = false;
    }
    /// The seal of [`StackState`](super::StackState).
    pub trait StackState {}
    /// The seal of [`EdgeProfile`](super::EdgeProfile).
    pub trait EdgeProfile {}
    /// The seal of [`IntoGate`](super::IntoGate).
    pub trait IntoGate {}
    /// The seal of [`RouterWide`](super::RouterWide).
    pub trait RouterWide {}
    /// The seal of [`PathGate`](super::PathGate).
    pub trait PathGate {}
    /// The seal of [`KeysNeed`](super::KeysNeed).
    pub trait KeysNeed {}
    /// The argument tuples of axum's function handlers.
    pub trait HandlerArgs {}

    /// The argument of the stack traits' hidden methods. Code outside axess
    /// cannot name it or make one, so it cannot call them.
    #[derive(Debug, Clone, Copy)]
    pub struct Token(pub(crate) ());
}

/// The private field of every marker type, so that no code outside axess can
/// write a value of one. Markers are type parameters; axess itself never
/// needs a value either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Private;

/// The levels of the stack: what the layers outside a router have
/// established for its routes. Each is a type parameter of [`Stacked`]
/// only; none has a value code outside axess can write.
pub mod level {
    /// Under the edge alone: the client address, and the request ids, the
    /// trace context and the certificates the edge carries. No session.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Sessionless(pub(crate) super::Private);

    /// Inside the session and outside CSRF: the guarded assembly's slot,
    /// whose gates run before CSRF has checked a cross-site write. The
    /// session is read only here, and no route stands at this level.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BeforeCsrf(pub(crate) super::Private);

    /// Inside the session, with CSRF opted out by name: the routes of
    /// `session_without_csrf(..)`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SessionOnly(pub(crate) super::Private);

    /// Inside the session and CSRF: the routes of `guarded(..)`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Guarded(pub(crate) super::Private);

    /// Inside a service-secret check, under the edge alone: the routes of
    /// `service_secrets(..)`, whose check proves the internal caller that
    /// presented a configured secret. No session.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ServiceSecret(pub(crate) super::Private);

    /// Inside a bearer-token check, under the edge alone: the routes of
    /// `bearer_tokens(..)`, whose check verifies the bearer token a request
    /// presents, and passes on a request that presents none. No session.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Bearer(pub(crate) super::Private);

    /// Inside a workload check, under the edge alone: the routes of
    /// `workloads(..)`, whose principal the workload steps resolve. No
    /// session, so no person.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Workload(pub(crate) super::Private);
}

pub use level::{BeforeCsrf, Guarded, SessionOnly, Sessionless};

/// A level of the stack. Sealed: the levels are axess's.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a level of the axess stack",
    note = "the levels are the types of `axess::level`"
)]
pub trait Level: sealed::Level + Send + Sync + 'static {}

impl sealed::Level for Sessionless {}
impl Level for Sessionless {}
impl sealed::Level for BeforeCsrf {
    const IN_SESSION: bool = true;
}
impl Level for BeforeCsrf {}
impl sealed::Level for SessionOnly {
    const IN_SESSION: bool = true;
}
impl Level for SessionOnly {}
impl sealed::Level for Guarded {
    const IN_SESSION: bool = true;
}
impl Level for Guarded {}
impl sealed::Level for level::ServiceSecret {}
impl Level for level::ServiceSecret {}
impl sealed::Level for level::Bearer {}
impl Level for level::Bearer {}
impl sealed::Level for level::Workload {}
impl Level for level::Workload {}

/// Whether `L` stands inside the session, for an extractor of every level
/// that reads the session only where there is one.
pub(crate) const fn in_session<L: Level>() -> bool {
    <L as sealed::Level>::IN_SESSION
}

/// A level inside the session: [`BeforeCsrf`], [`SessionOnly`] and
/// [`Guarded`]. What `ReadOnlySession` reads at.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a level inside the session",
    note = "the session is read under the routes of `guarded(..)` or `session_without_csrf(..)`, \
            and in the guarded assembly's slot; a sessionless router has none"
)]
pub trait InSession: Level {}
impl InSession for BeforeCsrf {}
impl InSession for SessionOnly {}
impl InSession for Guarded {}

/// A level outside the session: [`Sessionless`], and the levels of the
/// machine callers' checks ([`ServiceSecret`](level::ServiceSecret),
/// [`Bearer`](level::Bearer), [`Workload`](level::Workload)). What a custom
/// rate-limit key reads the request's extensions at, where no session gives
/// the caller. Sealed.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a level outside the session",
    note = "a custom key reads the request's extensions only where no session gives the \
            caller; inside the session it reads the session"
)]
pub trait OutsideSession: Level {}
impl OutsideSession for Sessionless {}
impl OutsideSession for level::ServiceSecret {}
impl OutsideSession for level::Bearer {}
impl OutsideSession for level::Workload {}

/// The level of the service-secret check: [`ServiceSecret`](level::ServiceSecret).
/// What `ServiceSecretCaller` is read at, and a limiter keyed on it
/// attaches at. Sealed.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not the level of a service-secret check",
    note = "the caller a service secret names is read under the routes of \
            `service_secrets(..)`, whose check proved it"
)]
pub trait HasServiceCaller: Level {}
impl HasServiceCaller for level::ServiceSecret {}

/// The level of the bearer-token check: [`Bearer`](level::Bearer). What
/// `BearerWorkload` is read at, and a limiter keyed on it attaches at.
/// Sealed.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not the level of a bearer-token check",
    note = "the workload a bearer token names is read under the routes of `bearer_tokens(..)`, \
            whose check verified the token"
)]
pub trait HasBearer: Level {}
impl HasBearer for level::Bearer {}

/// The level of the workload check: [`Workload`](level::Workload), whose
/// principal only workload steps resolve. What a limiter keyed on the
/// workload attaches at. Sealed.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not the level of a workload check",
    note = "a limiter keyed on the workload attaches under the routes of `workloads(..)`; at a \
            level inside the session a principal may be a person, so key on it with `by_user`"
)]
pub trait HasWorkloadSteps: HasPrincipals {}
impl HasWorkloadSteps for level::Workload {}

/// A level inside the session where it may be written: CSRF has run
/// ([`Guarded`]) or was opted out of by name ([`SessionOnly`]). What
/// `AuthSession` reads at.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a level where the session may be written",
    note = "`AuthSession` is taken under the routes of `guarded(..)`, inside CSRF, or of \
            `session_without_csrf(..)`; a gate in the guarded assembly's slot runs before CSRF \
            and takes `ReadOnlySession`"
)]
pub trait SessionWritable: InSession {}
impl SessionWritable for SessionOnly {}
impl SessionWritable for Guarded {}

/// A level inside CSRF: [`Guarded`]. What the CSRF token and its issuer
/// are read at.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a level inside CSRF",
    note = "the CSRF token is read under the routes of `guarded(..)`, whose CSRF step issued it"
)]
pub trait InCsrf: SessionWritable {}
impl InCsrf for Guarded {}

/// A level with principal steps: the levels inside the session, whose
/// [`SessionPrincipals`](crate::principal::SessionPrincipals) a session
/// assembly holds, and the [`Workload`](level::Workload) level, whose
/// [`WorkloadSteps`](crate::principal::WorkloadSteps) `workloads(..)`
/// holds. What `AuthPrincipal` and `AuthWorkloadPrincipal` read at.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a level with principal steps",
    note = "a principal is read under the routes of a session assembly, which holds the \
            `SessionPrincipals` its `sessions(..)` was given, or of `workloads(..)`, which holds \
            its `WorkloadSteps`; a sessionless router has none"
)]
pub trait HasPrincipals: Level {}
impl HasPrincipals for BeforeCsrf {}
impl HasPrincipals for SessionOnly {}
impl HasPrincipals for Guarded {}
impl HasPrincipals for level::Workload {}

/// Principal steps that fit under the edge `Self`: steps that read what a
/// request presents fit under every edge, and steps that read the client
/// certificate chain only under an edge with a certificate source.
#[diagnostic::on_unimplemented(
    message = "the edge `{Self}` cannot hand these principal steps what they read",
    note = "a step made with `with_certificates` or `and_certificates` reads the client \
            certificate chain, which needs `peer_certificates()` or `supplied_certificates(..)` \
            on the edge"
)]
pub trait StepsFit<K>: EdgeProfile {}
impl<E: EdgeProfile> StepsFit<crate::principal::HeadersOnly> for E {}
impl<E: HasCertificates> StepsFit<crate::principal::NeedsCertificates> for E {}

/// The state of a router under the stack: its level `L`, the application's
/// own state `A`, and its edge `E`.
///
/// Only the stack builds one, so a router of this state is a router whose
/// outside the type records. A handler reads the application's state with
/// [`App<T>`]; axum's `State<T>` reads only what implements
/// `FromRef<Stacked<..>>`.
pub struct Stacked<L, A = (), E = Edge> {
    app: A,
    seal: PhantomData<fn() -> (L, E)>,
}

impl<L, A: Clone, E> Clone for Stacked<L, A, E> {
    fn clone(&self) -> Self {
        Self {
            app: self.app.clone(),
            seal: PhantomData,
        }
    }
}

impl<L, A, E> Stacked<L, A, E> {
    pub(crate) fn new(app: A) -> Self {
        Self {
            app,
            seal: PhantomData,
        }
    }

    pub(crate) fn app(&self) -> &A {
        &self.app
    }
}

impl<L, A, E> std::fmt::Debug for Stacked<L, A, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stacked").finish_non_exhaustive()
    }
}

/// A state the stack gives: [`Stacked`], or the state of a gate. Every
/// axess extractor is bounded on it, with a bound on its
/// [`Level`](Self::Level) or its [`Edge`](Self::Edge). Sealed.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a state the axess stack gives",
    note = "this extractor reads what an axess layer wrote, so it is taken under a router of \
            `Stacked<..>` state, or by a gate attached with `.gate(..)`"
)]
pub trait StackState: sealed::StackState + Clone + Send + Sync + 'static {
    /// The level the state's routes stand at.
    type Level: Level;
    /// The edge the state's routes are served through.
    type Edge: EdgeProfile;
}

impl<L, A, E> sealed::StackState for Stacked<L, A, E> {}
impl<L, A, E> StackState for Stacked<L, A, E>
where
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    type Level = L;
    type Edge = E;
}

/// A state whose level is one where the session may be written: the bound
/// of `AuthSession`, and of an extractor of the application's own that
/// takes one, written once as `S: SessionState`.
pub trait SessionState: StackState<Level: SessionWritable> {}
impl<S> SessionState for S where S: StackState<Level: SessionWritable> {}

/// The application's state under the stack, read through `FromRef`: the
/// extractor that replaces axum's `State<T>` in a handler of a stacked
/// router.
#[derive(Debug, Clone, Copy, Default)]
pub struct App<T>(pub T);

impl<L, A, E, T> FromRequestParts<Stacked<L, A, E>> for App<T>
where
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
    T: FromRef<A>,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        _: &mut Parts,
        state: &Stacked<L, A, E>,
    ) -> Result<Self, Self::Rejection> {
        Ok(App(T::from_ref(state.app())))
    }
}

/// A configuration the stack refused when it was built, with the setting
/// named. Each is refused once, at start-up, never on a request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StackError {
    /// [`Edge::unix`] was given a `TrustedProxies` built from an address
    /// set. A Unix socket's connections have no peer address, which an
    /// enumerated set never matches, so the edge would answer every request
    /// 400. Build the set with `TrustedProxies::private_transport()`.
    #[error(
        "Edge::unix needs TrustedProxies::private_transport(): a Unix socket's connections \
         have no peer address, which an address set never matches"
    )]
    UnixEdgeNeedsPrivateTransport,
    /// The session settings a browser would not honour, or a custom-data
    /// cap the session store's row cannot hold
    /// ([`SessionStore::max_row_bytes`](crate::session::store::SessionStore::max_row_bytes)),
    /// refused by a session assembly's `sessions(..)`: the message names the
    /// setting, and for the cap every number.
    #[error("{0}")]
    SessionSettings(String),
    /// The CSRF settings a browser would not honour, refused by a guarded
    /// assembly's `sessions(..)`: the message names the setting.
    #[error("{0}")]
    CsrfSettings(String),
}

/// The stack under construction: the application's state and the edge,
/// from which the assemblies are made.
pub struct AuthStack<A, E = Edge> {
    app: A,
    edge: Arc<E>,
}

impl<A: Clone, E> Clone for AuthStack<A, E> {
    fn clone(&self) -> Self {
        Self {
            app: self.app.clone(),
            edge: self.edge.clone(),
        }
    }
}

impl<A, E> std::fmt::Debug for AuthStack<A, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthStack").finish_non_exhaustive()
    }
}

impl<A, E> AuthStack<A, E>
where
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    /// A stack over the application's state `app`, served through `edge`.
    pub fn new(app: A, edge: E) -> Self {
        Self {
            app,
            edge: Arc::new(edge),
        }
    }

    /// The guarded routes: inside the session and CSRF. The assembly takes
    /// its CSRF step next, and ends with
    /// [`sessions`](GuardedAssembly::sessions).
    pub fn guarded(
        &self,
        routes: Router<Stacked<Guarded, A, E>>,
    ) -> GuardedAssembly<A, E, CsrfDue> {
        GuardedAssembly::new(routes, self.app.clone())
    }

    /// Routes inside the session that take writes without a CSRF check,
    /// named as such: no default leads here. The assembly ends with
    /// [`sessions`](SessionOnlyAssembly::sessions).
    pub fn session_without_csrf(
        &self,
        routes: Router<Stacked<SessionOnly, A, E>>,
    ) -> SessionOnlyAssembly<A, E> {
        SessionOnlyAssembly::new(routes, self.app.clone())
    }

    /// The edge over the sessionless router `routes`: the only way to get
    /// something that serves. The trace-context layer and then the
    /// request-id layer are applied here, when the edge has them, so a
    /// layer on `routes` sees both.
    pub fn edge(&self, routes: Router<Stacked<Sessionless, A, E>>) -> EdgeAssembly<A, E> {
        let routes = self.edge.apply_request_layers(routes, sealed::Token(()));
        EdgeAssembly {
            router: routes,
            app: self.app.clone(),
            edge: self.edge.clone(),
        }
    }
}

/// The edge over a sessionless router, with its slot: between the address
/// and the request id. [`serve`](Self::serve) ends it.
pub struct EdgeAssembly<A, E> {
    router: Router<Stacked<Sessionless, A, E>>,
    app: A,
    edge: Arc<E>,
}

impl<A, E> std::fmt::Debug for EdgeAssembly<A, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeAssembly").finish_non_exhaustive()
    }
}

impl<A, E> EdgeAssembly<A, E>
where
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    /// A gate in the edge slot, around every route and the fallback: after
    /// the client address is resolved, before a request id is minted. It
    /// is typed by the bare edge, so it reads the address (and, on an edge
    /// with certificates, the chain), and not the request id or the trace
    /// context, which are inside it.
    pub fn gate<G, M>(self, g: G) -> Self
    where
        G: IntoGate<Sessionless, E::Bare, M> + RouterWide,
        M: 'static,
    {
        Self {
            router: self.router.layer(gate::layer_of(g)),
            ..self
        }
    }

    /// A tower layer in the same slot.
    pub fn layer<Ly>(self, layer: Ly) -> Self
    where
        Ly: Layer<Route> + Clone + Send + Sync + 'static,
        Ly::Service: Service<Request> + Clone + Send + Sync + 'static,
        <Ly::Service as Service<Request>>::Response: IntoResponse + 'static,
        <Ly::Service as Service<Request>>::Error: Into<std::convert::Infallible> + 'static,
        <Ly::Service as Service<Request>>::Future: Send + 'static,
    {
        Self {
            router: self.router.layer(layer),
            ..self
        }
    }

    /// The address layer, outermost, and the stack's state: a router a
    /// server can run, served with the edge's peer type as its connect
    /// info.
    pub fn serve(self) -> Served<E::Peer> {
        let address = self.edge.address_layer(sealed::Token(()));
        let router = self
            .router
            .layer(address)
            .with_state(Stacked::<Sessionless, A, E>::new(self.app));
        Served {
            router,
            peer: PhantomData,
        }
    }
}

/// A served stack. It has no route method, no accessor and no `Service`
/// impl: a server runs it through [`into_make_service`](Self::into_make_service),
/// which always gives the address layer its connect info.
pub struct Served<P> {
    router: Router,
    peer: PhantomData<fn() -> P>,
}

impl<P> std::fmt::Debug for Served<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Served").finish_non_exhaustive()
    }
}

impl<P: Peer> Served<P> {
    /// A tower layer outside the address layer: it runs before the client
    /// address is resolved, and reads none of the stack's values.
    pub fn layer<Ly>(self, layer: Ly) -> Self
    where
        Ly: Layer<Route> + Clone + Send + Sync + 'static,
        Ly::Service: Service<Request> + Clone + Send + Sync + 'static,
        <Ly::Service as Service<Request>>::Response: IntoResponse + 'static,
        <Ly::Service as Service<Request>>::Error: Into<std::convert::Infallible> + 'static,
        <Ly::Service as Service<Request>>::Future: Send + 'static,
    {
        Self {
            router: self.router.layer(layer),
            peer: PhantomData,
        }
    }

    /// The make service a server runs, with `P` as its connect info:
    /// `axum::serve(listener, served.into_make_service())`. `axum::serve`
    /// checks that `P` implements axum's `Connected` for the listener.
    pub fn into_make_service(
        self,
    ) -> axum::extract::connect_info::IntoMakeServiceWithConnectInfo<Router, P> {
        self.router.into_make_service_with_connect_info::<P>()
    }

    /// The served router for a test, with `peer` as the connect info of
    /// every request that carries none of its own. A request that carries a
    /// `ConnectInfo<P>` keeps it, so a test can model several peers.
    #[cfg(any(test, feature = "testing"))]
    pub fn into_test_router(self, peer: P) -> Router {
        self.router.layer(tower::util::MapRequestLayer::new(
            move |mut request: Request| {
                if request
                    .extensions()
                    .get::<axum::extract::ConnectInfo<P>>()
                    .is_none()
                {
                    request
                        .extensions_mut()
                        .insert(axum::extract::ConnectInfo(peer.clone()));
                }
                request
            },
        ))
    }
}

#[cfg(test)]
mod tests;
