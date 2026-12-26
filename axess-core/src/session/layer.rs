//! The session stack: HMAC-signed session cookies and typed session data.
//!
//! # Cookie format
//!
//! `<session_id_base64url>.<hmac_base64url>`
//!
//! The HMAC-SHA256 covers the 16 bytes of the session id, under a sub-key
//! derived from the signing key. The cookie carries only the session id;
//! the session data lives in the store.
//!
//! # Request lifecycle
//!
//! 1. Extract and verify the session cookie (HMAC check with constant-time comparison).
//! 2. Load [`crate::session::SessionData`] from the store (or create an empty default).
//! 3. Insert `SessionHandle` into request extensions.
//! 4. Call the inner service.
//! 5. If the session was modified, save it back to the store (or cycle the ID first).
//! 6. Set the session cookie on the response.

mod age;
mod audit;
#[cfg(feature = "device-keys")]
pub(crate) mod device_keys;
mod devices;
pub(crate) mod entries;
pub(crate) mod handle;
pub(crate) mod held;
pub(crate) mod lifecycle;
mod lost_write;
mod service;
mod signing;
mod swap;

pub use audit::{LayerSessionEnded, SessionEndAudit, SessionEndReason, UnrecordedSessionEnds};
#[cfg(feature = "device")]
pub use devices::Devices;
pub use devices::NoDevices;
#[cfg(test)]
pub(crate) use handle::HandleShared;
pub(crate) use handle::{SessionHandle, SessionInner};
pub(crate) use lifecycle::mark_cookie_response;
pub(crate) use service::FreshSession;
// Tests outside the layer build a handle for a session of their own.
#[cfg(test)]
pub(crate) use signing::CookieSession;

#[cfg(feature = "device")]
use crate::device::resolver::{DeviceResolver, ErasedDeviceResolver};
use crate::session::binding::SessionBinding;
use crate::session::config::SessionConfig;
use crate::session::store::{SessionRegistryHandle, SessionStore};
use axess_clock::{Clock, SystemClock};
use axess_rng::{SecureRng, SystemRng};
use cookie::SameSite;
use signing::SigningKeyRing;
pub use signing::{PreviousSigningKeyError, SigningKey, SigningKeyError};
use std::{marker::PhantomData, sync::Arc, time::Duration};

/// What the session stack does with an authenticated session when the
/// registry given to [`Sessions::new`] cannot answer (it errored).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnknownLiveness {
    /// Treat the request as a guest for now, leave the stored row alone and
    /// do not replace the client's cookie, so the session works again once
    /// the registry answers. A gate that would refuse a guest answers such a
    /// request 503 with a `Retry-After`, and not as signed out
    /// ([`ReadOnlySession::is_unverified`](crate::session::ReadOnlySession::is_unverified)).
    /// The default, and the fail-closed choice.
    #[default]
    Reject,
    /// Trust the stored session. A registry outage then does not log anyone
    /// out, and does not enforce revocation either.
    ///
    /// A session whose rotation the registry could not move (the move
    /// erred, or the registry holds too many former keys of the user) is
    /// still ended at once, as `session_not_tracked`: the registry holds
    /// only its old key, so the next answered request would end it anyway.
    /// So is a login under
    /// [`with_max_sessions_per_user`](crate::authn::service::AuthnServiceBuilder::with_max_sessions_per_user)
    /// for whose user the registry cannot list the sessions, as it cannot be
    /// held to that limit; one whose entry the registry only does not confirm
    /// is held to it and kept.
    Accept,
}

/// The session stack: HMAC-signed session cookies and typed
/// [`crate::session::SessionData`], applied around a session assembly by
/// its `sessions(..)` step.
///
/// Handlers of the assembly's routes receive an
/// [`super::extractor::AuthSession`] (or, in a slot before CSRF, a
/// [`super::extractor::ReadOnlySession`]).
///
/// ```text
/// let guarded = stack
///     .guarded(routes)
///     .csrf(csrf_config)
///     .sessions(Sessions::new(store, signing_key, registry, audit), SessionPrincipals::session())?;
/// ```
///
/// A deployment with an authentication service builds it from the service,
/// with [`AuthnService::sessions`](crate::authn::service::AuthnService::sessions),
/// which fills in the service's registry, audit sink and clock.
///
/// # Configuration
///
/// Cookie attributes and TTL are set via the `with_*` builder methods:
///
/// ```text
/// let sessions = Sessions::new(store, key, registry, audit)
///     .with_ttl(Duration::from_secs(7200))
///     .with_secure(false)
///     .with_same_site(SameSite::Strict);
/// ```
///
/// The setters do not check anything, because their order varies. The whole
/// configuration is checked once, by the assembly's `sessions(..)`, with the
/// same rules as
/// [`SessionConfigBuilder::build`](crate::session::SessionConfigBuilder::build):
/// the TTL must be one second or more, the cookie name non-empty and made of
/// valid characters, a `__Host-` or `__Secure-` name needs `Secure`, a
/// `__Host-` name needs `Path=/`, and `SameSite=None` needs `Secure`. The
/// custom-data cap must fit in the store's row beside what the library puts
/// there ([`SessionStore::max_row_bytes`]). A violation is
/// refused there with [`StackError::SessionSettings`](crate::stack::StackError::SessionSettings),
/// naming the setting, rather than shipping a cookie browsers drop. No
/// constructor panics: the signing key is a [`SigningKey`], which refuses a
/// placeholder when it is made.
///
/// # Devices
///
/// `D` records whether the sessions have a device resolver: [`NoDevices`]
/// from every constructor, `Devices` once `with_device_resolver` has given
/// them one (feature `device`). A session assembly held to device keys
/// takes only `Sessions<_, Devices>`, since a key is registered on, and a
/// session bound to, the device the resolver proves; one held to none takes
/// either.
pub struct Sessions<S, D = NoDevices> {
    pub(super) store: S,
    pub(super) signing_keys: Arc<SigningKeyRing>,
    /// Behind an `Arc`, so the per-service and per-request clones are
    /// pointer copies.
    pub(super) config: Arc<SessionConfig>,
    pub(super) binding: Option<Arc<dyn SessionBinding>>,
    pub(super) metrics: Option<crate::metrics::MetricSinks>,
    /// Source of every session id the stack mints (new sessions and
    /// rotations). Defaults to [`SystemRng`]; see [`with_rng`](Self::with_rng).
    pub(super) rng: Arc<dyn SecureRng>,
    /// Clock for the age caps and the idle refresh; defaults to [`SystemClock`].
    pub(super) clock: Arc<dyn Clock>,
    /// Registry consulted for every authenticated record. `None` only for
    /// sessions built by [`without_registry_insecure`](Self::without_registry_insecure).
    pub(super) registry: Option<Arc<dyn SessionRegistryHandle>>,
    pub(super) unknown_liveness: UnknownLiveness,
    /// Where the stack records a session it ends by itself, before it
    /// removes the row. Every constructor takes it.
    pub(super) audit: Arc<dyn SessionEndAudit>,
    /// Origins a WebSocket upgrade may come from; empty means the request's
    /// own host. See [`with_websocket_origins`](Self::with_websocket_origins).
    pub(super) websocket_origins: Arc<[Arc<str>]>,
    /// The runtime the sessions were built in, if any: where a request
    /// dropped outside every runtime still finishes its session.
    pub(super) runtime: Option<tokio::runtime::Handle>,
    /// Optional device resolver invoked once per request between
    /// session-data load and the inner handler. Its answer becomes
    /// [`SessionData::device_id`](crate::session::SessionData::device_id):
    /// for a signed-in session `Some` sets it, `None` clears it, and a
    /// resolver error leaves it. A session with nobody signed in keeps none.
    #[cfg(feature = "device")]
    pub(super) device_resolver: Option<Arc<dyn ErasedDeviceResolver>>,
    /// The device-key service, when sessions and devices are held to device
    /// keys: the one the session assembly holds them to, given when it
    /// applies the sessions, with whether the assembly mounts its routes.
    #[cfg(feature = "device-keys")]
    pub(super) device_keys: Option<crate::device_key::erased::HeldKeys>,
    /// Whether a device resolver was given: a record for the compiler only.
    devices: PhantomData<fn() -> D>,
}

impl<S: SessionStore> Sessions<S> {
    /// Sessions over `store`, signed with `signing_key`, held to
    /// `registry`, with their endings recorded in `audit`.
    ///
    /// Uses [`SessionConfig::default()`]: production-safe defaults (24-hour
    /// sliding TTL, a 7-day cap from authentication and a 1-hour cap on
    /// impersonation, `Secure`, `HttpOnly`, `SameSite=Lax`). Lift a cap with
    /// [`with_max_session_age(None)`](Self::with_max_session_age) or
    /// [`with_max_impersonation_age(None)`](Self::with_max_impersonation_age).
    ///
    /// The registry is consulted for every authenticated session, so that a
    /// revocation (suspension, password reset, administrator kick,
    /// log-out-everywhere, the per-user session cap) takes effect on the next
    /// request whatever guards the route: an authenticated session the
    /// registry no longer holds is deleted from the store and the request runs
    /// as a new guest, with the client's cookie replaced. Guests and part-way
    /// logins are not checked. The cost is one registry call per authenticated
    /// request. Pass the registry the authentication service was built with,
    /// or build the sessions from the service with
    /// [`AuthnService::sessions`](crate::authn::service::AuthnService::sessions).
    /// What happens when the registry cannot answer is set by
    /// [`with_unknown_liveness`](Self::with_unknown_liveness). A deployment
    /// that truly keeps no registry builds with
    /// [`without_registry_insecure`](Self::without_registry_insecure).
    ///
    /// `audit` is told of every session the stack ends by itself: one that
    /// outlived an age cap, one the registry no longer holds, one revoked
    /// or untracked while its id rotated, one whose rotation the store
    /// could not make, one that device keys require and that stayed unbound
    /// ([`SessionEndReason`]). It is told first: the row is
    /// removed only when the sink answered, and a session whose ending
    /// cannot be recorded is refused and kept, to be ended by a later
    /// request. Pass
    /// [`AuthnService::session_end_audit`](crate::authn::service::AuthnService::session_end_audit)
    /// for rows in the identity store beside the rest of the audit trail.
    /// Sessions that are to record none of this say so by name, with
    /// [`UnrecordedSessionEnds::insecure`].
    ///
    /// The signing key derives sub-keys via HKDF for the cookie HMAC and
    /// the fingerprint HMAC (the CSRF step takes a key of its own); keep
    /// it in a secret store and rotate it with
    /// [`with_previous_signing_key`](Self::with_previous_signing_key).
    ///
    /// # Example
    ///
    #[cfg_attr(feature = "memory", doc = "```no_run")]
    #[cfg_attr(not(feature = "memory"), doc = "```ignore")]
    /// use axess_core::session::{Sessions, SigningKey, UnrecordedSessionEnds};
    /// use axess_core::{MemorySessionRegistry, MemorySessionStore};
    /// use axess_core::session::store::SessionRegistryAdapter;
    /// use std::{sync::Arc, time::Duration};
    ///
    /// # fn build() -> Result<(), Box<dyn std::error::Error>> {
    /// // Production: load 32 random bytes from a secret store (KMS, Vault, a
    /// // mounted secret). A wrong length or a constant key such as all
    /// // zeros is refused.
    /// let signing_key = SigningKey::try_from(
    ///     std::fs::read("/run/secrets/axess-signing-key")?.as_slice(),
    /// )?;
    /// let store = MemorySessionStore::default();
    /// let registry = Arc::new(SessionRegistryAdapter(MemorySessionRegistry::new()));
    /// // Production: `authn.sessions(store, signing_key)`, which takes the
    /// // service's registry and audit sink. This example has no service,
    /// // and says so.
    /// let audit = UnrecordedSessionEnds::insecure();
    ///
    /// let sessions = Sessions::new(store, signing_key, registry, audit)
    ///     .with_ttl(Duration::from_secs(3600))
    ///     .with_cookie_name("myapp.sid");
    /// # let _ = sessions;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(
        store: S,
        signing_key: SigningKey,
        registry: Arc<dyn SessionRegistryHandle>,
        audit: Arc<dyn SessionEndAudit>,
    ) -> Self {
        Self::build(store, &signing_key, Some(registry), audit)
    }

    /// Sessions that keep no registry, so a revocation removes the session
    /// from the registry only: the stored row stays valid on any route not
    /// behind the validator. Logs at error level once, at build. Prefer
    /// [`new`](Self::new).
    ///
    /// Such sessions still end at an age cap, and `audit` is told of it as
    /// for [`new`](Self::new).
    pub fn without_registry_insecure(
        store: S,
        signing_key: SigningKey,
        audit: Arc<dyn SessionEndAudit>,
    ) -> Self {
        tracing::error!(
            target: "axess::session::layer",
            "Sessions built without a registry: a revoked session (password reset, \
             administrator kick, log-out-everywhere) stays valid in the store on every route \
             not behind the validator"
        );
        Self::build(store, &signing_key, None, audit)
    }

    /// The sessions every constructor returns. The signing key is read
    /// through a reference, so the only copies made of it are the ones in
    /// the key ring's own buffers; the key itself is zeroed as it drops.
    fn build(
        store: S,
        signing_key: &SigningKey,
        registry: Option<Arc<dyn SessionRegistryHandle>>,
        audit: Arc<dyn SessionEndAudit>,
    ) -> Self {
        Self {
            store,
            // Derive distinct cookie / fingerprint HMAC sub-keys
            // from the master so a side-channel on one path cannot be
            // replayed against the other. Rotation slot starts empty;
            // adopters opt in via
            // [`with_previous_signing_key`](Self::with_previous_signing_key).
            signing_keys: Arc::new(SigningKeyRing::from_master(signing_key.bytes())),
            config: Arc::new(SessionConfig::default()),
            binding: None,
            metrics: None,
            rng: Arc::new(SystemRng),
            clock: Arc::new(SystemClock),
            registry,
            unknown_liveness: UnknownLiveness::default(),
            audit,
            websocket_origins: Arc::from(Vec::new()),
            runtime: tokio::runtime::Handle::try_current().ok(),
            #[cfg(feature = "device")]
            device_resolver: None,
            #[cfg(feature = "device-keys")]
            device_keys: None,
            devices: PhantomData,
        }
    }
}

impl<S: SessionStore, D> Sessions<S, D> {
    /// Set a previous signing key, for rotation without downtime.
    ///
    /// Cookie and fingerprint checks try the current key, then this one.
    /// A match under the previous key re-issues the cookie under the current
    /// key and, for the fingerprint, rewrites the stored fingerprint.
    ///
    /// The at-rest encryption takes a previous key the same way
    #[cfg_attr(
        any(
            feature = "sqlite",
            feature = "sqlite-unbundled",
            feature = "postgres",
            feature = "mysql",
            feature = "valkey",
            feature = "delegated-stored-encrypted"
        ),
        doc = "([`SessionCrypto::with_previous_key`](crate::session::SessionCrypto::with_previous_key)),"
    )]
    /// and the two rotations are independent: rotate the signing key
    /// without touching encryption, or vice versa, or plan both to overlap.
    ///
    /// # Errors
    ///
    /// [`PreviousSigningKeyError`] for a previous key equal to the current
    /// one, compared in constant time: such a rotation takes no key out of
    /// use. A constant key never gets here, since [`SigningKey`] refuses it.
    ///
    /// # One previous key
    ///
    /// Only one previous key is kept, so run at most one rotation per
    /// session TTL. Rotating again while a previous key is set drops the
    /// older key: cookies signed under it fail and their holders sign in
    /// again. See "Signing key rotation" in `OPERATIONS.md`.
    pub fn with_previous_signing_key(
        mut self,
        previous: SigningKey,
    ) -> Result<Self, PreviousSigningKeyError> {
        if self.signing_keys.current_is(previous.bytes()) {
            return Err(PreviousSigningKeyError);
        }
        // Same "mutate before cloning" contract as `config_mut`. When
        // the Arc has been shared, `Arc::make_mut` deep-copies the
        // ring (key material included) into a fresh Arc and mutates
        // that; the previously-cloned value keeps the un-rotated
        // ring: usually not what the caller intended, and it also
        // means the master key bytes exist in two places briefly.
        // The debug_assert catches this in dev; release builds allow
        // it (matches SessionConfig setter behavior).
        debug_assert!(
            Arc::strong_count(&self.signing_keys) == 1,
            "Sessions::with_previous_signing_key called after the sessions were cloned \
             (strong_count = {}). The rotation slot will only affect this clone; the \
             previously-cloned value keeps its original ring. Configure the sessions fully \
             before handing them to `sessions(..)`.",
            Arc::strong_count(&self.signing_keys),
        );
        Arc::make_mut(&mut self.signing_keys).set_previous(previous.bytes());
        Ok(self)
    }

    /// Whether a previous signing key is set, that is, a rotation is in
    /// progress.
    pub fn has_previous_signing_key(&self) -> bool {
        self.signing_keys.has_previous()
    }

    /// Clear the previous signing key, ending the rotation window.
    ///
    /// Call it once a session TTL has passed since the rotation began: no
    /// unexpired cookie is then signed under the previous key. Call it
    /// before the sessions are cloned or handed to `sessions(..)`; a debug
    /// build asserts that they were not cloned. With no previous key set,
    /// it does nothing.
    pub fn remove_previous_signing_key(mut self) -> Self {
        debug_assert!(
            Arc::strong_count(&self.signing_keys) == 1,
            "Sessions::remove_previous_signing_key called after the sessions were cloned \
             (strong_count = {}). The rotation slot will only clear on this clone; the \
             previously-cloned value keeps its previous key. Configure the sessions fully \
             before handing them to `sessions(..)`.",
            Arc::strong_count(&self.signing_keys),
        );
        Arc::make_mut(&mut self.signing_keys).clear_previous();
        self
    }

    /// The configuration, for a setter. A setter called after a clone
    /// changes only this copy (`Arc::make_mut`); a debug build asserts that
    /// the sessions were not cloned.
    fn config_mut(&mut self) -> &mut SessionConfig {
        debug_assert!(
            Arc::strong_count(&self.config) == 1,
            "Sessions setter called after the sessions were cloned (strong_count = {}). \
             The mutation will deep-copy SessionConfig and only affect this clone. Configure \
             the sessions fully before handing them to `sessions(..)`.",
            Arc::strong_count(&self.config),
        );
        Arc::make_mut(&mut self.config)
    }

    /// Derive a 32-byte sub-key from the current signing key for an `info`
    /// label, for an HMAC of the application's own (a push-notification
    /// token, say) instead of the signing key itself.
    ///
    /// Keep one stable label per use (`b"my-app.v1.push"`): a new label
    /// gives a new key. The sub-key comes from the current key only, so a
    /// caller that must verify across a rotation keeps its own previous key.
    /// The bytes are zeroed on drop ([`zeroize::Zeroizing`]).
    ///
    /// # Panics
    ///
    /// Panics on a label that starts with `axess.v1.reserved-label.`: the
    /// layer's own labels are remapped under that prefix, and a label there
    /// would share a key with one of them.
    pub fn derive_subkey(&self, info: &'static [u8]) -> zeroize::Zeroizing<[u8; 32]> {
        // Derives from the CURRENT master only. Adopters using
        // `derive_subkey` to feed their own HMAC sites (CSRF, push
        // tokens, etc.) do NOT get rotation-aware verify-with-fallback
        // for free; if they need it, they hold their own previous key
        // and try-current-then-previous themselves. Wiring rotation
        // into every downstream sub-key derivation would leak the
        // rotation state through an otherwise-simple API.
        self.signing_keys.derive_subkey(info)
    }

    /// Replace the layer's cookie and TTL settings with a [`SessionConfig`],
    /// typically one from
    /// [`SessionConfigBuilder::build`](crate::session::SessionConfigBuilder::build),
    /// which has already checked it.
    ///
    /// Settings made by earlier `with_*` calls are overwritten; call this
    /// first. The assembly's `sessions(..)` re-checks the whole
    /// configuration, whichever way it was built (see [`Sessions`]).
    pub fn with_config(mut self, config: SessionConfig) -> Self {
        self.config = Arc::new(config);
        self
    }

    /// Name the origins a WebSocket upgrade may come from.
    ///
    /// Call this when the socket is served from another host than the page
    /// that opens it.
    ///
    /// The browser sends the session cookie with a WebSocket upgrade from
    /// any site, so the layer checks the upgrade's `Origin` before it
    /// touches the session, over HTTP/1.1 and over HTTP/2, where the upgrade
    /// is a `CONNECT` request. The rule is the CSRF layer's:
    ///
    /// - With an allow-list, the `Origin` must be one of `origins`, compared
    ///   canonicalised (`https://APP.example.com:443` is
    ///   `https://app.example.com`). An upgrade without an `Origin` is
    ///   refused.
    /// - Without one (the default), the `Origin` must be the request's own
    ///   `Host` under `https` (`http` or `https` when the cookies are not
    ///   `Secure`). An upgrade with no `Origin`, which is not a browser's,
    ///   passes.
    /// - Under either rule, an `Origin` that is not an `http` or `https`
    ///   origin is refused. A refused upgrade answers `403` and no handler
    ///   runs.
    ///
    /// An entry is dropped, with a warning, when it is not an `http` or
    /// `https` origin (an upgrade's `Origin` is the page's, never a `ws://`
    /// or `wss://` URL), or when it holds more than an origin: a username
    /// or password, a path other than `/`, a query or a fragment. It is not
    /// reduced to its origin, since userinfo hides what that is
    /// (`https://app.example@evil.example` is `https://evil.example`). A
    /// list with no entry left is no allow-list: the own-host rule applies.
    #[must_use]
    pub fn with_websocket_origins(
        mut self,
        origins: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Self {
        let mut kept: Vec<Arc<str>> = Vec::new();
        for raw in origins {
            match crate::middleware::csrf::CsrfConfig::strict_origin(raw.as_ref()) {
                Some(origin) => kept.push(Arc::from(origin)),
                None => tracing::warn!(
                    "Sessions::with_websocket_origins: dropped an entry that is not an origin"
                ),
            }
        }
        self.websocket_origins = Arc::from(kept);
        self
    }

    /// Choose what to do with an authenticated session when the registry
    /// cannot answer (default: [`UnknownLiveness::Reject`]).
    pub fn with_unknown_liveness(mut self, policy: UnknownLiveness) -> Self {
        self.unknown_liveness = policy;
        self
    }

    /// End an authenticated session once `max_age` has passed since its
    /// login, however recently it was used or stepped up (default: 7 days).
    /// `None` lifts the cap, leaving the sliding TTL. Read on the layer's
    /// clock ([`with_clock`](Self::with_clock)).
    pub fn with_max_session_age(mut self, max_age: Option<Duration>) -> Self {
        self.config_mut().max_authenticated_age = max_age;
        self
    }

    /// End an impersonated session once `max_age` has passed since
    /// `begin_impersonation` (default: 1 hour; `None` lifts the cap),
    /// however active it is. Read on the layer's clock.
    pub fn with_max_impersonation_age(mut self, max_age: Option<Duration>) -> Self {
        self.config_mut().max_impersonation_age = max_age;
        self
    }

    /// Replace the clock the layer reads (default: [`SystemClock`]). The
    /// age caps (a session's and an impersonation's) and the idle refresh
    /// that re-arms a stored row's lifetime read it, so a simulated clock
    /// makes them deterministic.
    pub fn with_clock(mut self, clock: impl Clock) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Override the session TTL (default: 24 hours).
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.config_mut().ttl = ttl;
        self
    }

    /// Override the cookie name (default: `"__Host-axess.sid"`, or
    /// `"axess.sid"` when `Secure` is off or the path is not `/`).
    ///
    /// A name without the `__Host-` prefix can be planted from a sibling
    /// subdomain, or by a man in the middle on plain HTTP. A request that
    /// then carries the name twice with different values is treated as
    /// having no session cookie (the layer refuses to choose), so the user
    /// is logged out for as long as the planted cookie lives. Only the
    /// `__Host-` prefix (`Secure`, path `/`) keeps a browser from accepting
    /// such a cookie, so keep it unless you must not.
    pub fn with_cookie_name(mut self, name: impl Into<Arc<str>>) -> Self {
        let config = self.config_mut();
        config.cookie_name = name.into();
        config.cookie_name_explicit = true;
        self
    }

    /// Set the `Secure` flag on the session cookie (default: `true`).
    ///
    /// Set to `false` only for local HTTP development. In production,
    /// cookies without the `Secure` flag can be intercepted on the network.
    /// Without `Secure` the default name loses its `__Host-` prefix, so a
    /// network attacker can also plant a second cookie of the same name and
    /// log the user out for good (see
    /// [`with_cookie_name`](Self::with_cookie_name)).
    pub fn with_secure(mut self, secure: bool) -> Self {
        if !secure {
            tracing::warn!(
                "Sessions: Secure cookie flag disabled; session cookies \
                 will be sent over plain HTTP. Do not use in production."
            );
        }
        self.config_mut().secure = secure;
        self
    }

    /// Set the `SameSite` policy (default: `Lax`).
    pub fn with_same_site(mut self, same_site: SameSite) -> Self {
        self.config_mut().same_site = same_site;
        self
    }

    /// Set the `HttpOnly` flag on the session cookie (default: `true`).
    pub fn with_http_only(mut self, http_only: bool) -> Self {
        self.config_mut().http_only = http_only;
        self
    }

    /// Set the largest JSON-encoded size, in bytes, of the session's custom
    /// data (default: 64 KiB; `0` lifts the cap).
    ///
    /// `AuthSession::set_custom` and `AuthSession::mutate_custom` refuse an
    /// edit past the cap, or past what the store's row can hold. A cap the
    /// row cannot hold beside what the library puts there is refused when an
    /// assembly takes the sessions
    /// ([`SessionStore::max_row_bytes`]).
    /// Custom data an earlier configuration stored past the cap is cleared
    /// to `null` when the session is written, with a warning; the session
    /// itself is kept.
    pub fn with_max_custom_bytes(mut self, max: usize) -> Self {
        self.config_mut().max_custom_bytes = max;
        self
    }

    /// Set the cookie `Path` attribute (default: `"/"`).
    ///
    /// A path other than `/` makes a cookie whose name was not set with
    /// [`with_cookie_name`](Self::with_cookie_name) lose its `__Host-`
    /// prefix (a warning says so): the browser then accepts a cookie of the
    /// same name planted from a sibling subdomain, which can log the user
    /// out for good (a request with the name twice reads as no cookie) or
    /// fixate a session. Keep `/` where you can.
    pub fn with_path(mut self, path: impl Into<Arc<str>>) -> Self {
        let config = self.config_mut();
        config.path = path.into();
        crate::session::config::warn_if_host_prefix_dropped(
            &config.path,
            config.cookie_name_explicit,
        );
        self
    }

    /// Enable session-to-client binding for hijacking detection.
    ///
    /// When enabled, the library hashes client-specific request properties
    /// (determined by the [`SessionBinding`] implementation) and stores the
    /// hash in the session at its first step out of `Guest`. On every
    /// subsequent request the hash is recomputed and compared; on a
    /// mismatch the request runs as a guest under a new id (the cookie may
    /// have been stolen by a different client) and the stored session is
    /// left for the client it is bound to.
    ///
    /// ```text
    /// use axess::session::UserAgentBinding;
    ///
    /// let sessions = Sessions::new(store, key, registry, audit)
    ///     .with_binding(UserAgentBinding);
    /// ```
    pub fn with_binding(mut self, binding: impl SessionBinding) -> Self {
        self.binding = Some(Arc::new(binding));
        self
    }

    /// Replace the RNG that mints session ids (default: [`SystemRng`]).
    ///
    /// Every id the layer creates draws from it: the id of a request that
    /// arrives without a trusted session, the replacement id after a
    /// rotation (login, step-up completion, regenerate), and the id minted
    /// when a binding mismatch resets a session. A seeded RNG makes the
    /// whole sequence reproducible.
    pub fn with_rng(mut self, rng: impl SecureRng) -> Self {
        self.rng = Arc::new(rng);
        self
    }

    /// Attach the metric sinks the layer reports to: the session concern
    /// (created, invalidated, binding mismatch, fingerprint backfill) and the
    /// rotation concern (a fingerprint that matched only the previous key).
    pub fn with_metrics(mut self, metrics: crate::metrics::MetricSinks) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Configure a [`DeviceResolver`] to stamp
    /// [`SessionData::device_id`](crate::session::SessionData::device_id)
    /// before the inner handler runs, on every request of a signed-in session.
    /// A session with nobody signed in keeps no device.
    ///
    /// Errors returned by the resolver are logged via `tracing::warn!`
    /// and leave `device_id` as the loaded session carried it; device
    /// resolution never fails the request.
    /// When unset (the default), `device_id` stays at whatever the loaded
    /// session carried, which for new sessions is `None`.
    ///
    /// The sessions it returns are `Sessions<S, Devices>`: the only ones a
    /// session assembly held to device keys takes.
    ///
    /// See [`docs/identity/device.md`](https://github.com/GnomesOfZurich/axess/blob/main/docs/identity/device.md)
    /// for the full design.
    #[cfg(feature = "device")]
    pub fn with_device_resolver<R>(self, resolver: R) -> Sessions<S, Devices>
    where
        R: DeviceResolver,
    {
        let mut sessions = self.retyped();
        sessions.device_resolver = Some(Arc::new(resolver));
        sessions
    }

    /// The clock the authentication service reads, shared rather than
    /// wrapped again.
    pub(crate) fn with_shared_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The tower layer a session assembly applies, its configuration
    /// checked once and resolved.
    ///
    /// # Errors
    ///
    /// [`StackError::SessionSettings`](crate::stack::StackError::SessionSettings)
    /// naming the setting no browser honours, or the custom-data cap the
    /// store's row cannot hold.
    pub(crate) fn into_layer(
        mut self,
        principals: crate::principal::PrincipalSteps,
    ) -> Result<SessionsLayer<S>, crate::stack::StackError> {
        let config = (*self.config)
            .clone()
            .checked()
            .and_then(|config| config.with_row_limit(self.store.max_row_bytes()))
            .map_err(crate::stack::StackError::SessionSettings)?;
        self.config = Arc::new(config);
        if self.runtime.is_none() {
            self.runtime = tokio::runtime::Handle::try_current().ok();
        }
        let shared = handle::HandleShared::new(
            self.rng.clone(),
            principals,
            self.runtime.clone(),
            Some(age::AgeCaps::of(&self.config, self.clock.clone())),
            self.metrics.clone(),
        );
        Ok(SessionsLayer {
            sessions: self.retyped(),
            shared,
        })
    }
}

/// The tower layer of a [`Sessions`], with its configuration checked: what a
/// session assembly's `sessions(..)` applies.
#[derive(Clone)]
pub(crate) struct SessionsLayer<S> {
    pub(super) sessions: Sessions<S>,
    /// The RNG, the principal steps and the runtime every handle of these
    /// sessions shares.
    pub(super) shared: Arc<handle::HandleShared>,
}

// The `config_mut` debug_assert fires when a `Sessions` is cloned
// and *then* mutated.
// The Arc<SessionConfig> deep-copy in `Arc::make_mut` would otherwise
// silently divorce the two layers' configs. The assertion is a debug-only
// guard so the test is gated behind `debug_assertions`.
#[cfg(all(test, debug_assertions))]
mod make_mut_tests {
    use super::*;
    use crate::session::store::MemorySessionStore;

    #[test]
    #[should_panic(expected = "Sessions setter called after the sessions were cloned")]
    fn setter_after_clone_panics_in_debug() {
        let store = MemorySessionStore::new();
        let layer = crate::testing::test_sessions(store);
        let cloned = layer.clone();
        // Cloning bumps the Arc strong count to 2; the next `with_ttl`
        // will trip the assertion before `Arc::make_mut` deep-copies.
        layer.with_ttl(Duration::from_secs(60));
        drop(cloned);
    }

    #[test]
    fn setter_before_clone_does_not_panic() {
        let store = MemorySessionStore::new();
        let layer = crate::testing::test_sessions(store)
            .with_ttl(Duration::from_secs(60))
            .with_secure(false);
        // Clone after setters is fine; the configuration is already finalised.
        drop(layer.clone());
    }
}

/// The signing key is checked when it is made, so no constructor panics,
/// and a rotation refuses a previous key that is the current one.
#[cfg(test)]
mod signing_key_tests {
    use super::*;
    use crate::session::store::MemorySessionStore;

    #[test]
    fn a_previous_signing_key_equal_to_the_current_is_refused() {
        let sessions = crate::testing::test_sessions(MemorySessionStore::new());
        let current = crate::testing::test_signing_key(crate::testing::TEST_SESSION_KEY_SEED);
        let refused = sessions.with_previous_signing_key(current);
        assert!(matches!(refused, Err(PreviousSigningKeyError)));
    }

    #[test]
    fn a_previous_signing_key_that_differs_is_installed() {
        let sessions = crate::testing::test_sessions(MemorySessionStore::new())
            .with_previous_signing_key(crate::testing::test_signing_key(200))
            .expect("a key other than the current one");
        assert!(sessions.has_previous_signing_key());
    }

    #[test]
    fn no_constructor_panics() {
        let made = std::panic::catch_unwind(|| {
            let key = || crate::testing::test_signing_key(3);
            let _ = Sessions::new(
                MemorySessionStore::new(),
                key(),
                crate::MemorySessionRegistry::new().handle(),
                Arc::new(UnrecordedSessionEnds::quiet()),
            );
            let _ = Sessions::without_registry_insecure(
                MemorySessionStore::new(),
                key(),
                Arc::new(UnrecordedSessionEnds::quiet()),
            );
        });
        assert!(made.is_ok());
    }
}

/// `with_secure(false)` MUST emit a tracing warning so an
/// operator running on plain HTTP cannot miss the implication
/// of disabling the cookie's `Secure` flag in production.
/// `with_secure(true)` MUST stay silent: a warning on the safe
/// configuration trains operators to ignore the channel.
///
/// Pins `delete !` on the `if !secure` guard in `with_secure`:
/// with the `!` removed the predicate inverts, the warning fires
/// for `secure=true` (every production deployment) and stays silent
/// for `secure=false` (the actually-dangerous configuration).
#[cfg(test)]
mod with_secure_warning_tests {
    use crate::session::store::MemorySessionStore;
    use axess_testing::mock_tracing::TracingCapture;

    #[test]
    fn with_secure_false_emits_warning() {
        let capture = TracingCapture::install();
        let store = MemorySessionStore::new();
        drop(crate::testing::test_sessions(store).with_secure(false));
        assert!(
            capture.contains_at_level(tracing::Level::WARN, "Secure cookie flag disabled"),
            "with_secure(false) must warn about plain-HTTP cookies"
        );
    }

    #[test]
    fn with_secure_true_does_not_emit_warning() {
        let capture = TracingCapture::install();
        let store = MemorySessionStore::new();
        drop(crate::testing::test_sessions(store).with_secure(true));
        assert!(
            !capture.contains_at_level(tracing::Level::WARN, "Secure cookie flag disabled"),
            "with_secure(true) must NOT warn; `delete !` mutation would invert this"
        );
    }
}

/// A path other than `/` drops the `__Host-` prefix of the default cookie
/// name; `with_path` says so once, and stays quiet when nothing is dropped.
#[cfg(test)]
mod with_path_warning_tests {
    use crate::session::store::MemorySessionStore;
    use axess_testing::mock_tracing::TracingCapture;

    fn warnings(capture: &TracingCapture) -> usize {
        capture
            .events()
            .iter()
            .filter(|e| e.level == tracing::Level::WARN && e.message.contains("__Host-"))
            .count()
    }

    #[test]
    fn a_non_root_path_warns_once_that_the_host_prefix_is_dropped() {
        let capture = TracingCapture::install();
        drop(crate::testing::test_sessions(MemorySessionStore::new()).with_path("/app"));
        assert_eq!(warnings(&capture), 1, "events: {:?}", capture.events());
    }

    #[test]
    fn the_root_path_and_a_chosen_name_do_not_warn() {
        let capture = TracingCapture::install();
        drop(crate::testing::test_sessions(MemorySessionStore::new()).with_path("/"));
        drop(
            crate::testing::test_sessions(MemorySessionStore::new())
                .with_cookie_name("sid")
                .with_path("/app"),
        );
        assert_eq!(warnings(&capture), 0);
    }
}

/// Layer-level coverage for the signing-key rotation retire path.
///
/// `SigningKeyRing::clear_previous` is exercised at the ring level in
/// `session::layer::signing::rotation_tests::ring_clear_previous_ends_rotation_window`;
/// these tests pin the layer's `with_*` / `remove_*` orchestration
/// (the `Arc::make_mut` step + `has_previous_signing_key` predicate)
/// so an accidental short-circuit of the retire method surfaces here
/// instead of silently keeping the previous slot alive.
#[cfg(test)]
mod signing_key_retire_tests {
    use crate::session::store::MemorySessionStore;

    #[test]
    fn remove_previous_signing_key_retires_the_slot() {
        let store = MemorySessionStore::new();
        let layer = crate::testing::test_sessions(store)
            .with_previous_signing_key(crate::testing::test_signing_key(0xAA))
            .expect("a key other than the current one");
        assert!(
            layer.has_previous_signing_key(),
            "with_previous_signing_key must install a slot the predicate observes"
        );

        let after = layer.remove_previous_signing_key();
        assert!(
            !after.has_previous_signing_key(),
            "remove_previous_signing_key must retire the slot"
        );
    }

    /// Idempotency: calling the retire method on a layer that has no
    /// previous key must be a no-op, not a panic. Operators sometimes
    /// invoke the retire step unconditionally at startup after a
    /// scheduled rotation window; a panic would take down the process.
    #[test]
    fn remove_previous_signing_key_on_fresh_layer_is_noop() {
        let store = MemorySessionStore::new();
        let layer = crate::testing::test_sessions(store);
        assert!(!layer.has_previous_signing_key());
        let after = layer.remove_previous_signing_key();
        assert!(!after.has_previous_signing_key());
    }
}
