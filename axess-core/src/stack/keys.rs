//! The two device-key routes, as a session assembly's `device_keys(..)`
//! hands them to the function that puts a rate limiter in front of them.
//!
//! The routes take requests nothing has authenticated yet: a refresh needs
//! no session, and each costs a device-row read past any cache. So the
//! assembly takes them back only as [`LimitedKeyRoutes`], which nothing but
//! [`KeyRoutes::gate`] makes. Key routes with no limit of their own are
//! mounted by name, with the assemblies' `device_keys_without_rate_limit`.

use axum::Router;

use super::Stacked;
use super::{EdgeProfile, IntoGate, Level, RouterGates, RouterWide};
use crate::device::store::DeviceStore;
use crate::device_key::DeviceKeyService;
use crate::middleware::ratelimit::RateLimiter;

/// The registration and refresh routes of a key service, at the level `L` of
/// the session assembly that mounts them: what the function given to
/// `device_keys(..)` receives, and hands back with a rate limiter in front of
/// them through [`gate`](Self::gate).
pub struct KeyRoutes<L, A, E> {
    router: Router<Stacked<L, A, E>>,
}

/// The key routes with a rate limiter in front of them: what the function
/// given to `device_keys(..)` returns. Only [`KeyRoutes::gate`] makes one.
pub struct LimitedKeyRoutes<L, A, E> {
    router: Router<Stacked<L, A, E>>,
}

impl<L, A, E> std::fmt::Debug for KeyRoutes<L, A, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRoutes").finish_non_exhaustive()
    }
}

impl<L, A, E> std::fmt::Debug for LimitedKeyRoutes<L, A, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LimitedKeyRoutes").finish_non_exhaustive()
    }
}

impl<L, A, E> KeyRoutes<L, A, E>
where
    L: 'static,
    A: Clone + Send + Sync + 'static,
    E: 'static,
{
    /// The two routes on the paths `keys` is configured with.
    pub(super) fn of<D: DeviceStore>(keys: &DeviceKeyService<D>) -> Self {
        let config = keys.config();
        Self {
            router: crate::session::layer::device_keys::routes(
                config.registration_path(),
                config.refresh_path(),
            ),
        }
    }

    /// `limiter` in front of both key routes, inside the session layer and,
    /// on the guarded assembly, inside CSRF: the routes as the assembly takes
    /// them. A refresh carries no session, so key the limiter on the client
    /// address ([`RateLimiter::by_client_address`]). It counts the requests
    /// to these two routes alone, and no request the assembly's other routes
    /// or its fallback answer: give them a limiter of their own, since clones
    /// of one limiter share its buckets.
    pub fn gate<K>(self, limiter: RateLimiter<K>) -> LimitedKeyRoutes<L, A, E>
    where
        L: Level,
        E: EdgeProfile,
        RateLimiter<K>: IntoGate<L, E, ()> + RouterWide,
    {
        LimitedKeyRoutes {
            router: self.router.gate_routes(limiter),
        }
    }

    /// The routes with no limit of their own, for the mount that says so by
    /// name.
    pub(super) fn into_router(self) -> Router<Stacked<L, A, E>> {
        self.router
    }
}

/// `keys` mounted among `routes`: the router that holds both. The
/// application's routes are merged into the key routes rather than the
/// other way round, because a merge of two routers that both have the
/// default fallback keeps the fallback of the router merged in. So the
/// fallback stays the application's, with every layer and gate the
/// application put around it.
pub(super) fn mounted<L, A, E>(
    keys: Router<Stacked<L, A, E>>,
    routes: Router<Stacked<L, A, E>>,
) -> Router<Stacked<L, A, E>>
where
    L: 'static,
    A: Clone + Send + Sync + 'static,
    E: 'static,
{
    keys.merge(routes)
}

impl<L, A, E> LimitedKeyRoutes<L, A, E> {
    /// The routes the assembly mounts.
    pub(super) fn into_router(self) -> Router<Stacked<L, A, E>> {
        self.router
    }
}
