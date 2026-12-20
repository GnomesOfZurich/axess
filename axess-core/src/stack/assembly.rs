//! The session assemblies: the guarded routes, inside the session and CSRF,
//! and the routes that opt out of CSRF by name.
//!
//! Each holds its router privately and has no route, merge or nest method.
//! Every step applies its layer with `Router::layer`, so the fallback is
//! covered too, and [`sessions`](GuardedAssembly::sessions) ends the
//! assembly with the session layer and the routes' state, giving a
//! sessionless router the edge takes. Either assembly mounts the device-key
//! routes (`device_keys(..)`, feature `device-keys`) among its own, inside
//! everything it applies.

use std::marker::PhantomData;
#[cfg(feature = "device-keys")]
use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::response::IntoResponse;
use axum::routing::Route;
use tower::{Layer, Service};

use super::gate::{IntoGate, RouterWide, layer_of};
#[cfg(feature = "device-keys")]
use super::keys::{KeyRoutes, LimitedKeyRoutes, mounted};
use super::level::{BeforeCsrf, Guarded, SessionOnly, Sessionless};
use super::{EdgeProfile, Private, StackError, Stacked, StepsFit, sealed};
#[cfg(feature = "device-keys")]
use crate::device::store::DeviceStore;
#[cfg(feature = "device-keys")]
use crate::device_key::DeviceKeyService;
#[cfg(feature = "device-keys")]
use crate::device_key::erased::{ErasedDeviceKeys, HeldKeys};
use crate::middleware::csrf::CsrfConfig;
use crate::principal::SessionPrincipals;
use crate::session::Sessions;
use crate::session::store::SessionStore;

/// The CSRF step of a guarded assembly is still to come: a marker type
/// parameter of [`GuardedAssembly`] only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsrfDue(Private);

/// The CSRF step of a guarded assembly has been taken: a marker type
/// parameter of [`GuardedAssembly`] only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsrfApplied(Private);

/// The assembly holds its sessions to no device keys: a marker type
/// parameter of [`GuardedAssembly`] and [`SessionOnlyAssembly`] only. Its
/// `sessions(..)` takes any [`Sessions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoKeys(Private);

/// The assembly holds its sessions to device keys, whose routes it mounts
/// (`device_keys(..)`) or another assembly of its router mounts
/// (`device_keys_without_routes(..)`): a marker type parameter of
/// [`GuardedAssembly`] and [`SessionOnlyAssembly`] only. Its `sessions(..)`
/// takes only sessions given a device resolver.
#[cfg(feature = "device-keys")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithKeys(Private);

/// The sessions an assembly takes, by whether it holds them to device keys:
/// one that holds them to none takes any [`Sessions`], and one that holds
/// them to keys takes only `Sessions<_, Devices>`, given a device resolver,
/// since a key is registered on, and a session bound to, the device the
/// resolver proves. Sealed.
#[diagnostic::on_unimplemented(
    message = "an assembly held to device keys takes `Sessions` with a device resolver",
    note = "call `with_device_resolver(..)` on the `Sessions` given to `sessions(..)`: a key is \
            registered on, and a session bound to, the device the resolver proves"
)]
pub trait KeysNeed<D>: sealed::KeysNeed {}
impl sealed::KeysNeed for NoKeys {}
impl<D> KeysNeed<D> for NoKeys {}
#[cfg(feature = "device-keys")]
impl sealed::KeysNeed for WithKeys {}
#[cfg(feature = "device-keys")]
impl KeysNeed<crate::session::Devices> for WithKeys {}

/// The guarded routes on their way to a sessionless router:
/// [`AuthStack::guarded`](super::AuthStack::guarded), then
/// [`csrf`](Self::csrf), then the slot's gates and layers, then
/// [`sessions`](Self::sessions).
///
/// Outer to inner, a request meets the session layer, the slot's gates and
/// layers in the order they were added (the first added innermost), CSRF,
/// and the routes, the key routes `device_keys(..)` mounted among them. A
/// slot gate is typed at [`BeforeCsrf`](super::level::BeforeCsrf): it runs
/// before CSRF has checked a cross-site write, so it reads the session
/// through `ReadOnlySession` and cannot write it.
pub struct GuardedAssembly<A, E, C, K = NoKeys> {
    router: Router<Stacked<Guarded, A, E>>,
    app: A,
    /// The CSRF settings `csrf(..)` refused, which `sessions(..)` reports.
    refused: Option<StackError>,
    /// The key service `sessions(..)` holds the sessions to, and whether
    /// this assembly mounted its routes.
    #[cfg(feature = "device-keys")]
    keys: Option<HeldKeys>,
    step: PhantomData<fn() -> (C, K)>,
}

impl<A, E, C, K> std::fmt::Debug for GuardedAssembly<A, E, C, K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardedAssembly").finish_non_exhaustive()
    }
}

impl<A, E> GuardedAssembly<A, E, CsrfDue>
where
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    pub(super) fn new(router: Router<Stacked<Guarded, A, E>>, app: A) -> Self {
        Self {
            router,
            app,
            refused: None,
            #[cfg(feature = "device-keys")]
            keys: None,
            step: PhantomData,
        }
    }

    /// Device keys: the two key routes of `keys` mounted among the routes,
    /// with the rate limiter `key_routes` puts in front of them
    /// (`|routes| routes.gate(limiter)`), and the sessions held to `keys`.
    ///
    /// The step comes before [`csrf`](Self::csrf), so the key routes stand
    /// inside CSRF and every gate of the slot, as the other routes do. The
    /// browser posts to them itself, with no form token: the session layer
    /// marks a `POST` to either path, and CSRF lets a marked request
    /// through, since a signature over a challenge the server chose
    /// authenticates it. [`sessions`](GuardedAssembly::sessions) then takes
    /// only sessions given a device resolver
    /// ([`Sessions::with_device_resolver`]): a key is registered on, and a
    /// session bound to, the device the resolver proves. Under
    /// [`KeyBindingPolicy::Off`](crate::device_key::KeyBindingPolicy::Off)
    /// the layer holds no session to a key and marks no request. CSRF then
    /// refuses the `POST` without a token a browser sends to either path
    /// with 403, as it refuses one to any other route, and a request that
    /// passes CSRF finds the routes answering 404.
    #[cfg(feature = "device-keys")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device-keys")))]
    pub fn device_keys<D, F>(
        self,
        keys: DeviceKeyService<D>,
        key_routes: F,
    ) -> GuardedAssembly<A, E, CsrfDue, WithKeys>
    where
        D: DeviceStore,
        F: FnOnce(KeyRoutes<Guarded, A, E>) -> LimitedKeyRoutes<Guarded, A, E>,
    {
        let routes = key_routes(KeyRoutes::of(&keys)).into_router();
        self.mounting(Arc::new(keys), routes)
    }

    /// [`device_keys`](Self::device_keys) with no rate limit in front of
    /// the key routes, named as such: for a deployment that limits them
    /// before the edge (a proxy, a gateway). Without any limit, a caller
    /// with no credentials costs one device-row read per refresh attempt.
    #[cfg(feature = "device-keys")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device-keys")))]
    pub fn device_keys_without_rate_limit<D>(
        self,
        keys: DeviceKeyService<D>,
    ) -> GuardedAssembly<A, E, CsrfDue, WithKeys>
    where
        D: DeviceStore,
    {
        let routes = KeyRoutes::of(&keys).into_router();
        self.mounting(Arc::new(keys), routes)
    }

    /// The sessions held to `keys`, whose two routes another session
    /// assembly of the same router mounts, named as such: this one mounts
    /// none. A router serves each path once, so of its assemblies over one
    /// session store one mounts the key routes
    /// ([`device_keys`](Self::device_keys)) and every other holds its
    /// sessions to the same key service with this step. An assembly that
    /// holds none runs a bound session's request as a guest.
    ///
    /// The layer checks keys, binds sessions and offers keys as it does
    /// where the routes are mounted, and marks no request to the key paths,
    /// so CSRF lets none through without a token.
    /// [`sessions`](GuardedAssembly::sessions) takes only sessions given a
    /// device resolver, as after `device_keys(..)`.
    #[cfg(feature = "device-keys")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device-keys")))]
    pub fn device_keys_without_routes<D>(
        self,
        keys: DeviceKeyService<D>,
    ) -> GuardedAssembly<A, E, CsrfDue, WithKeys>
    where
        D: DeviceStore,
    {
        GuardedAssembly {
            router: self.router,
            app: self.app,
            refused: self.refused,
            keys: Some(HeldKeys {
                service: Arc::new(keys),
                routes_mounted: false,
            }),
            step: PhantomData,
        }
    }

    /// `routes` merged among the routes, and `keys` held for the sessions.
    #[cfg(feature = "device-keys")]
    fn mounting(
        self,
        keys: Arc<dyn ErasedDeviceKeys>,
        routes: Router<Stacked<Guarded, A, E>>,
    ) -> GuardedAssembly<A, E, CsrfDue, WithKeys> {
        GuardedAssembly {
            router: mounted(routes, self.router),
            app: self.app,
            refused: self.refused,
            keys: Some(HeldKeys {
                service: keys,
                routes_mounted: true,
            }),
            step: PhantomData,
        }
    }
}

impl<A, E, K> GuardedAssembly<A, E, CsrfDue, K>
where
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    /// CSRF around the routes and their fallback: the step every guarded
    /// assembly takes before its slot and its sessions. Settings no browser
    /// honours (a `__Host-` or `__Secure-` cookie without `Secure`, or a
    /// `__Host-` one off `/`, `SameSite=None` without `Secure`, a path that
    /// is not one) are refused by [`sessions`](GuardedAssembly::sessions),
    /// with the setting named.
    pub fn csrf(self, config: CsrfConfig) -> GuardedAssembly<A, E, CsrfApplied, K> {
        let refused = config.refused_settings();
        let router = self.router.layer(config.into_layer());
        GuardedAssembly {
            router,
            app: self.app,
            refused,
            #[cfg(feature = "device-keys")]
            keys: self.keys,
            step: PhantomData,
        }
    }

    /// [`csrf`](Self::csrf), and directly outside it a test presenter: on
    /// an unsafe request that carries no CSRF header, it mints a token for
    /// the session the request now runs under and presents it as a browser
    /// would, header and cookie; on every response, it removes the CSRF
    /// cookie, so the session cookie is a response's first `Set-Cookie`.
    ///
    /// CSRF still checks every request: one that carries a header of its own
    /// is passed on untouched, so a wrong token is refused, and a
    /// form-urlencoded body is left to present its field. The presenter
    /// writes nothing to the session and sends no request of its own. It
    /// presents a token to any caller that reaches the router, so it exists
    /// under the `testing` feature only.
    #[cfg(any(test, feature = "testing"))]
    pub fn csrf_with_test_presenter(
        self,
        config: CsrfConfig,
    ) -> GuardedAssembly<A, E, CsrfApplied, K> {
        let presenter = crate::middleware::csrf::presenter::PresenterLayer::new(&config);
        let applied = self.csrf(config);
        GuardedAssembly {
            router: applied.router.layer(presenter),
            ..applied
        }
    }
}

impl<A, E, K> GuardedAssembly<A, E, CsrfApplied, K>
where
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    /// A gate in the slot between the session and CSRF, around every route
    /// and the fallback. It is typed at
    /// [`BeforeCsrf`](super::level::BeforeCsrf), so it reads the session
    /// read-only.
    pub fn gate<G, M>(self, gate: G) -> Self
    where
        G: IntoGate<BeforeCsrf, E, M> + RouterWide,
        M: 'static,
    {
        Self {
            router: self.router.layer(layer_of(gate)),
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

    /// The session layer around the assembly, and the routes' state: a
    /// sessionless router, which the edge takes, or which merges with the
    /// application's sessionless routes first.
    ///
    /// `principals` are what the principal extractors of these routes
    /// resolve through: the session step, and the workload steps
    /// [`SessionPrincipals::session_and`] adds. Steps that read the client
    /// certificate chain need an edge with a certificate source.
    ///
    /// An assembly held to device keys (`device_keys(..)` or
    /// `device_keys_without_routes(..)`) takes only sessions given a device
    /// resolver ([`KeysNeed`]), and holds them to its key service.
    ///
    /// # Errors
    ///
    /// [`StackError`] for session or CSRF settings no browser honours, with
    /// the setting named. Nothing panics.
    pub fn sessions<St, D, Pk>(
        self,
        sessions: Sessions<St, D>,
        principals: SessionPrincipals<Pk>,
    ) -> Result<Router<Stacked<Sessionless, A, E>>, StackError>
    where
        St: SessionStore + Clone + Send + Sync + 'static,
        St::Error: Send + Sync + 'static,
        E: StepsFit<Pk>,
        K: KeysNeed<D>,
    {
        if let Some(refused) = self.refused {
            return Err(refused);
        }
        #[cfg(feature = "device-keys")]
        let sessions = sessions.holding_keys(self.keys);
        let layer = sessions.into_layer(principals.into_steps(
            #[cfg(feature = "mtls")]
            crate::principal::read_chain::<E::Peer>,
        ))?;
        Ok(self
            .router
            .layer(layer)
            .with_state(Stacked::<Guarded, A, E>::new(self.app)))
    }
}

/// The routes that opt out of CSRF by name, on their way to a sessionless
/// router: [`AuthStack::session_without_csrf`](super::AuthStack::session_without_csrf),
/// then the slot's gates and layers, then [`sessions`](Self::sessions).
///
/// No default leads here: its name is the record that these routes take
/// writes without a CSRF check (a bearer-token API under a session, routes
/// a signature authenticates). Outer to inner, a request meets the session
/// layer, the slot's gates and layers in the order they were added (the
/// first added innermost), and the routes, the key routes
/// `device_keys(..)` mounted among them; a slot gate stands at the routes'
/// own level, [`SessionOnly`](super::level::SessionOnly). The slot is
/// applied when [`sessions`](Self::sessions) ends the assembly, so it wraps
/// the key routes too, whichever step came first.
pub struct SessionOnlyAssembly<A, E, K = NoKeys> {
    router: Router<Stacked<SessionOnly, A, E>>,
    app: A,
    /// The slot's gates and layers, in the order they were added.
    slot: Vec<SlotStep<A, E>>,
    /// The key service `sessions(..)` holds the sessions to, and whether
    /// this assembly mounted its routes.
    #[cfg(feature = "device-keys")]
    keys: Option<HeldKeys>,
    held: PhantomData<fn() -> K>,
}

/// A gate or layer of the session-only slot, applied when the assembly
/// ends.
type SlotStep<A, E> = Box<
    dyn FnOnce(Router<Stacked<SessionOnly, A, E>>) -> Router<Stacked<SessionOnly, A, E>>
        + Send
        + Sync,
>;

impl<A, E, K> std::fmt::Debug for SessionOnlyAssembly<A, E, K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionOnlyAssembly")
            .finish_non_exhaustive()
    }
}

impl<A, E> SessionOnlyAssembly<A, E>
where
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    pub(super) fn new(router: Router<Stacked<SessionOnly, A, E>>, app: A) -> Self {
        Self {
            router,
            app,
            slot: Vec::new(),
            #[cfg(feature = "device-keys")]
            keys: None,
            held: PhantomData,
        }
    }

    /// Device keys: the two key routes of `keys` mounted among the routes,
    /// with the rate limiter `key_routes` puts in front of them
    /// (`|routes| routes.gate(limiter)`), and the sessions held to `keys`,
    /// as [`GuardedAssembly::device_keys`] does, without CSRF. The slot's
    /// gates and layers wrap the key routes whether they were added before
    /// this step or after it. [`sessions`](SessionOnlyAssembly::sessions)
    /// then takes only sessions given a device resolver
    /// ([`Sessions::with_device_resolver`]).
    #[cfg(feature = "device-keys")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device-keys")))]
    pub fn device_keys<D, F>(
        self,
        keys: DeviceKeyService<D>,
        key_routes: F,
    ) -> SessionOnlyAssembly<A, E, WithKeys>
    where
        D: DeviceStore,
        F: FnOnce(KeyRoutes<SessionOnly, A, E>) -> LimitedKeyRoutes<SessionOnly, A, E>,
    {
        let routes = key_routes(KeyRoutes::of(&keys)).into_router();
        self.mounting(Arc::new(keys), routes)
    }

    /// [`device_keys`](Self::device_keys) with no rate limit in front of
    /// the key routes, named as such: for a deployment that limits them
    /// before the edge (a proxy, a gateway). Without any limit, a caller
    /// with no credentials costs one device-row read per refresh attempt.
    #[cfg(feature = "device-keys")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device-keys")))]
    pub fn device_keys_without_rate_limit<D>(
        self,
        keys: DeviceKeyService<D>,
    ) -> SessionOnlyAssembly<A, E, WithKeys>
    where
        D: DeviceStore,
    {
        let routes = KeyRoutes::of(&keys).into_router();
        self.mounting(Arc::new(keys), routes)
    }

    /// The sessions held to `keys`, whose two routes another session
    /// assembly of the same router mounts, named as such, as
    /// [`GuardedAssembly::device_keys_without_routes`] does, without CSRF.
    /// [`sessions`](SessionOnlyAssembly::sessions) then takes only sessions
    /// given a device resolver.
    #[cfg(feature = "device-keys")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device-keys")))]
    pub fn device_keys_without_routes<D>(
        self,
        keys: DeviceKeyService<D>,
    ) -> SessionOnlyAssembly<A, E, WithKeys>
    where
        D: DeviceStore,
    {
        SessionOnlyAssembly {
            router: self.router,
            app: self.app,
            slot: self.slot,
            keys: Some(HeldKeys {
                service: Arc::new(keys),
                routes_mounted: false,
            }),
            held: PhantomData,
        }
    }

    /// `routes` merged among the routes, and `keys` held for the sessions.
    #[cfg(feature = "device-keys")]
    fn mounting(
        self,
        keys: Arc<dyn ErasedDeviceKeys>,
        routes: Router<Stacked<SessionOnly, A, E>>,
    ) -> SessionOnlyAssembly<A, E, WithKeys> {
        SessionOnlyAssembly {
            router: mounted(routes, self.router),
            app: self.app,
            slot: self.slot,
            keys: Some(HeldKeys {
                service: keys,
                routes_mounted: true,
            }),
            held: PhantomData,
        }
    }
}

impl<A, E, K> SessionOnlyAssembly<A, E, K>
where
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    /// A gate in the slot inside the session, around every route and the
    /// fallback, at the routes' own level.
    pub fn gate<G, M>(mut self, gate: G) -> Self
    where
        G: IntoGate<SessionOnly, E, M> + RouterWide,
        M: 'static,
    {
        let layer = layer_of::<G, SessionOnly, E, M>(gate);
        self.slot.push(Box::new(
            move |router: Router<Stacked<SessionOnly, A, E>>| router.layer(layer),
        ));
        self
    }

    /// A tower layer in the same slot.
    pub fn layer<Ly>(mut self, layer: Ly) -> Self
    where
        Ly: Layer<Route> + Clone + Send + Sync + 'static,
        Ly::Service: Service<Request> + Clone + Send + Sync + 'static,
        <Ly::Service as Service<Request>>::Response: IntoResponse + 'static,
        <Ly::Service as Service<Request>>::Error: Into<std::convert::Infallible> + 'static,
        <Ly::Service as Service<Request>>::Future: Send + 'static,
    {
        self.slot.push(Box::new(
            move |router: Router<Stacked<SessionOnly, A, E>>| router.layer(layer),
        ));
        self
    }

    /// The slot around the routes, then the session layer around the
    /// assembly, and the routes' state, as [`GuardedAssembly::sessions`].
    ///
    /// # Errors
    ///
    /// [`StackError`] for session settings no browser honours, with the
    /// setting named.
    pub fn sessions<St, D, Pk>(
        self,
        sessions: Sessions<St, D>,
        principals: SessionPrincipals<Pk>,
    ) -> Result<Router<Stacked<Sessionless, A, E>>, StackError>
    where
        St: SessionStore + Clone + Send + Sync + 'static,
        St::Error: Send + Sync + 'static,
        E: StepsFit<Pk>,
        K: KeysNeed<D>,
    {
        #[cfg(feature = "device-keys")]
        let sessions = sessions.holding_keys(self.keys);
        let layer = sessions.into_layer(principals.into_steps(
            #[cfg(feature = "mtls")]
            crate::principal::read_chain::<E::Peer>,
        ))?;
        let routes = self
            .slot
            .into_iter()
            .fold(self.router, |router, step| step(router));
        Ok(routes
            .layer(layer)
            .with_state(Stacked::<SessionOnly, A, E>::new(self.app)))
    }
}
