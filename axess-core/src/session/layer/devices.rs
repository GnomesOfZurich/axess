//! What [`Sessions`] records about devices for the compiler: whether a
//! device resolver was given, and the device keys a session assembly holds
//! the sessions to.

use std::marker::PhantomData;

use super::Sessions;

/// The sessions have no device resolver: a marker type parameter of
/// [`Sessions`] only, which every constructor starts from. A session
/// assembly held to no device keys takes such sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoDevices(crate::stack::Private);

/// The sessions have a device resolver
/// ([`Sessions::with_device_resolver`]): a marker type parameter of
/// [`Sessions`] only. A session assembly held to device keys takes only
/// such sessions, since a key is registered on, and a session bound to, the
/// device the resolver proves.
#[cfg(feature = "device")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Devices(crate::stack::Private);

// By hand, so that cloning asks nothing of the marker.
impl<S: Clone, D> Clone for Sessions<S, D> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            signing_keys: self.signing_keys.clone(),
            config: self.config.clone(),
            binding: self.binding.clone(),
            metrics: self.metrics.clone(),
            rng: self.rng.clone(),
            clock: self.clock.clone(),
            registry: self.registry.clone(),
            unknown_liveness: self.unknown_liveness,
            audit: self.audit.clone(),
            websocket_origins: self.websocket_origins.clone(),
            runtime: self.runtime.clone(),
            #[cfg(feature = "device")]
            device_resolver: self.device_resolver.clone(),
            #[cfg(feature = "device-keys")]
            device_keys: self.device_keys.clone(),
            devices: PhantomData,
        }
    }
}

impl<S, D> Sessions<S, D> {
    /// The same sessions under the device marker `D2`. The marker records a
    /// call made while the sessions are built; the layer they become has no
    /// use for it.
    pub(super) fn retyped<D2>(self) -> Sessions<S, D2> {
        Sessions {
            store: self.store,
            signing_keys: self.signing_keys,
            config: self.config,
            binding: self.binding,
            metrics: self.metrics,
            rng: self.rng,
            clock: self.clock,
            registry: self.registry,
            unknown_liveness: self.unknown_liveness,
            audit: self.audit,
            websocket_origins: self.websocket_origins,
            runtime: self.runtime,
            #[cfg(feature = "device")]
            device_resolver: self.device_resolver,
            #[cfg(feature = "device-keys")]
            device_keys: self.device_keys,
            devices: PhantomData,
        }
    }

    /// Hold sessions and devices to the device keys a session assembly
    /// holds them to (`device_keys(..)`, `device_keys_without_routes(..)`),
    /// when it applies the sessions; `None` from an assembly held to none.
    ///
    /// With a key service whose policy is not
    /// [`Off`](crate::device_key::KeyBindingPolicy::Off), the layer:
    ///
    /// - verifies the request's proof cookies and hands the device resolver
    ///   what they prove, so a device that has a key is proven only by it;
    /// - serves a session bound to a key only to a request that proves that
    ///   key, and any other request of it as a guest, leaving the row alone;
    /// - binds a signed-in session inside its registration window on a
    ///   request that proved its device by key, and offers a key
    ///   registration to a session that has just signed in on a device that
    ///   has none;
    /// - under [`Require`](crate::device_key::KeyBindingPolicy::Require),
    ///   ends a signed-in session (in a step-up too) that is still not bound
    ///   when the registration window, counted from its login, has passed:
    ///   the ending is recorded through the layer's audit sink before the
    ///   row is removed, as every ending the layer makes is.
    ///
    /// The two paths a key is registered and proven at are the key routes
    /// of the assembly that mounts them, inside its layer. CSRF between the
    /// two lets those requests through without a token: a signature over a
    /// challenge the server chose authenticates them. The layer of an
    /// assembly beside it marks none of them. The design is in
    /// `docs/sessions/device-bound-sessions.md`.
    #[cfg(feature = "device-keys")]
    pub(crate) fn holding_keys(
        mut self,
        keys: Option<crate::device_key::erased::HeldKeys>,
    ) -> Self {
        self.device_keys = keys;
        self
    }
}
