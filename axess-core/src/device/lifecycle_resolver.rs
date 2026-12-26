//! [`LifecycleDeviceResolver`]: turn-key [`DeviceResolver`] that wires
//! a [`DeviceFingerprintExtractor`] + [`DeviceLifecycleService`] into
//! the per-request flow the
//! [`Sessions`](crate::session::Sessions) expects.
//!
//! # Why this exists
//!
//! Without this, every consumer that wants device tracking has to
//! re-implement the same glue: find the tenant, read the client address,
//! call the extractor, read the device cookie and the session's device,
//! resolve by proof through the lifecycle
//! ([`resolve_or_keep`](DeviceLifecycleService::resolve_or_keep)), hand the
//! cookie of a new device to the session layer, and return the device with
//! whether the request proved it. `LifecycleDeviceResolver` collapses it
//! to a single
//! [`Sessions::with_device_resolver`](crate::session::Sessions::with_device_resolver)
//! call.
//!
//! # The tenant and the hooks
//!
//! The tenant a device is scoped to comes from the [`TenantSource`] the
//! resolver is built with: [`TenantSource::Session`], the tenant the session
//! runs in, or [`TenantSource::from_fn`], an asynchronous function of
//! the request. Three hooks distinguish a deployment further. `client_ip_fn`
//! and `user_fn` are functions of the [`ResolveContext`] the session layer
//! hands the resolver; `new_id_fn` takes no argument and returns the id of a
//! new device:
//!
//! | Hook | Default | When to override |
//! |------|---------|------------------|
//! | `client_ip_fn` | the client address the edge of the stack resolved ([`ResolveContext::address`]), which every served request carries | override only where the address comes from somewhere axess cannot see, such as a platform's own header |
//! | `user_fn` | the person at the browser of an authenticated session ([`ResolveContext::session_user`]: its user, or the administrator impersonating that user), `None` for a guest | rarely: the user returned owns the device that is created |
//! | `new_id_fn` | a UUID v4 drawn from the resolver's RNG (`with_rng`, default `SystemRng`) | when you have an id scheme of your own; for a deterministic UUID scheme under test, seed the RNG instead |
//!
//! [`with_tenant_fn`](LifecycleDeviceResolver::with_tenant_fn) replaces the
//! tenant source with a function that needs no lookup.
//!
//! # Devices are matched by proof
//!
//! The fingerprint is a hint a client can copy, so it never selects an
//! existing device. A device is found by the token in the device cookie (see
//! [`proof`](crate::device::proof)). A request with no authenticated user
//! (a guest, or a session part-way through a login) is recognised by its
//! token if it presents a valid one, so step-up can judge it, and otherwise
//! has no device; it writes nothing. The first request that carries an
//! authenticated user and no valid token creates a device for that user and
//! issues the cookie. A later request of that session that presents no
//! token (a visit arriving from another site does not send the strict
//! cookie) keeps the session's device and is answered
//! [`BoundDevice::Unproven`]: the device is recognised, and only a request
//! that presents the token, or the one the device is created on, is answered
//! [`Proven`](BoundDevice::Proven).
//!
//! # Impersonated sessions
//!
//! The browser of a session an administrator is impersonating a user in is
//! the administrator's. The session layer hands the resolver the
//! administrator as the request's user, so the request's device is found
//! among the administrator's or created as the administrator's own, and no
//! device is created, claimed or sighted for the user the session runs as.
//!
//! # Requests with no tenant, another tenant or no fingerprint
//!
//! For a guest, a tenant source that answers `None` short-circuits to
//! `Ok(None)`: there is no meaningful "device" without a tenant scope
//! (see "The per-tenant pepper" in `docs/identity/device.md` on
//! cross-tenant correlation). For a request that carries a user it is
//! [`LifecycleResolveError::TenantMissing`], a fault of the deployment's
//! tenant source, and the session keeps its device.
//! A lookup that answers, for a signed-in session, a tenant other than the
//! one the session runs in resolves no device: a lookup reads the request,
//! which the client writes, so its answer is not taken over the session's.
//! An impersonated session runs in the impersonated user's tenant and
//! records no tenant of the administrator's, so it is held to the user's
//! tenant, and so is the administrator's device on its requests.
//! A request the extractor cannot fingerprint (the default extractor needs a
//! `User-Agent`) has no device when it is a guest's, whatever it presents.
//! One that carries a user is resolved as any other, by the token it
//! presents, the key it proved or the device its session keeps, since the
//! fingerprint has no part in finding a device; it is given no new device,
//! because a new row stores the fingerprint. A client that never sends a
//! `User-Agent` therefore has no device at all.
//!
//! A guest has no tenant under [`TenantSource::Session`] and that is silent.
//! An authenticated request with no tenant is a wiring fault, and a costly
//! one: no device is created, no cookie is issued, and every later judgement
//! of "a device this account has used" has nothing to stand on.
//! [`TenantSource::Session`] cannot produce it, since every signed-in
//! session has a tenant; a lookup of your own can. The first request that
//! carries a user and yields no tenant is reported once at `error`, and so is
//! the first lookup that answers another tenant than the session's for a
//! session that is not impersonated. Under an impersonation across tenants a
//! lookup of the request (the tenant of its host name, say) answers the
//! administrator's tenant; that request has no device, as expected, and is
//! not reported, so the one report is kept for a fault. The first
//! request that carries a user, cannot be fingerprinted and finds no device
//! is reported once at `warn`: a client that sends no `User-Agent` makes
//! one, so it need not be a fault of the deployment.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axess_clock::Clock;
use axess_rng::SecureRng;

use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::device::fingerprint::DeviceFingerprintExtractor;
use crate::device::lifecycle::{DeviceLifecycleService, DeviceRequest};
use crate::device::proof::{DeviceCookieConfig, DeviceToken};
use crate::device::resolver::{BoundDevice, DeviceResolver, ResolveContext};
use crate::device::store::DeviceStore;

mod source;

pub use source::{TenantLookup, TenantSource};

/// Function shape: the client IP of a request. Default returns the address
/// the edge of the stack resolved; see the module docs for when to override
/// it.
type ClientIpFn = Arc<dyn Fn(&ResolveContext<'_>) -> Option<IpAddr> + Send + Sync>;

/// Function shape: the user a request's device is resolved for. Default
/// returns the person at the browser of an authenticated session, `None`
/// otherwise.
type UserFn = Arc<dyn Fn(&ResolveContext<'_>) -> Option<UserId> + Send + Sync>;

/// Function shape: mint a fresh [`DeviceId`]. Unset by default, in which
/// case the id is a UUID v4 drawn from the resolver's RNG.
type NewIdFn = Arc<dyn Fn() -> DeviceId + Send + Sync>;

/// Why [`LifecycleDeviceResolver`] could not say which device a request
/// has. The session layer treats either as a failed resolution: the session
/// keeps the device it has.
#[derive(Debug, thiserror::Error)]
pub enum LifecycleResolveError<E: std::error::Error + Send + Sync + 'static> {
    /// The request carries an authenticated user and the tenant source
    /// answered no tenant: a fault of the deployment's tenant source.
    #[error("the device resolver found a user and no tenant")]
    TenantMissing,
    /// The device store could not answer.
    #[error(transparent)]
    Store(#[from] E),
}

/// Built-in [`DeviceResolver`] composing
/// [`DeviceFingerprintExtractor`] + [`DeviceLifecycleService`] with the
/// tenant source and the three hooks documented in the module-level docs.
///
/// Cheap to clone (every field is `Arc` or `Clone`); construct once at
/// startup, hand to
/// [`Sessions::with_device_resolver`](crate::session::Sessions::with_device_resolver).
pub struct LifecycleDeviceResolver<E, S, C>
where
    E: DeviceFingerprintExtractor,
    S: DeviceStore,
    C: Clock,
{
    extractor: Arc<E>,
    lifecycle: DeviceLifecycleService<S>,
    clock: Arc<C>,
    tenant: TenantSource,
    client_ip_fn: ClientIpFn,
    user_fn: UserFn,
    new_id_fn: Option<NewIdFn>,
    rng: Arc<dyn SecureRng>,
    cookie: DeviceCookieConfig,
    /// Set once a request that carries a user yielded no tenant.
    tenant_missing_reported: Arc<AtomicBool>,
    /// Set once a lookup answered another tenant than the session's.
    tenant_mismatch_reported: Arc<AtomicBool>,
    /// Set once a request that carries a user yielded no fingerprint and
    /// found no device.
    fingerprint_missing_reported: Arc<AtomicBool>,
}

impl<E, S, C> Clone for LifecycleDeviceResolver<E, S, C>
where
    E: DeviceFingerprintExtractor,
    S: DeviceStore,
    C: Clock,
{
    fn clone(&self) -> Self {
        Self {
            extractor: self.extractor.clone(),
            lifecycle: self.lifecycle.clone(),
            clock: self.clock.clone(),
            tenant: self.tenant.clone(),
            client_ip_fn: self.client_ip_fn.clone(),
            user_fn: self.user_fn.clone(),
            new_id_fn: self.new_id_fn.clone(),
            rng: self.rng.clone(),
            cookie: self.cookie.clone(),
            tenant_missing_reported: self.tenant_missing_reported.clone(),
            tenant_mismatch_reported: self.tenant_mismatch_reported.clone(),
            fingerprint_missing_reported: self.fingerprint_missing_reported.clone(),
        }
    }
}

impl<E, S, C> LifecycleDeviceResolver<E, S, C>
where
    E: DeviceFingerprintExtractor,
    S: DeviceStore,
    C: Clock,
{
    /// Construct with the three collaborators, the tenant source and the
    /// documented defaults for the hooks. Override any of them with
    /// `with_client_ip_fn` / `with_user_fn` / `with_new_id_fn` before passing
    /// the resolver to the session layer.
    pub fn new(
        extractor: E,
        lifecycle: DeviceLifecycleService<S>,
        clock: C,
        tenant: TenantSource,
    ) -> Self {
        Self {
            extractor: Arc::new(extractor),
            lifecycle,
            clock: Arc::new(clock),
            tenant,
            client_ip_fn: default_client_ip_fn(),
            user_fn: default_user_fn(),
            new_id_fn: None,
            rng: Arc::new(axess_rng::SystemRng),
            cookie: DeviceCookieConfig::default(),
            tenant_missing_reported: Arc::new(AtomicBool::new(false)),
            tenant_mismatch_reported: Arc::new(AtomicBool::new(false)),
            fingerprint_missing_reported: Arc::new(AtomicBool::new(false)),
        }
    }

    /// `true` once a request that carried a user and yielded no tenant has
    /// been reported.
    #[cfg(test)]
    pub(crate) fn reported_missing_tenant(&self) -> bool {
        self.tenant_missing_reported.load(Ordering::Relaxed)
    }

    /// `true` once a lookup that answered another tenant than the
    /// session's, for a session that is not impersonated, has been reported.
    #[cfg(test)]
    pub(crate) fn reported_other_tenant(&self) -> bool {
        self.tenant_mismatch_reported.load(Ordering::Relaxed)
    }

    /// `true` once a request that carried a user, could not be fingerprinted
    /// and found no device has been reported.
    #[cfg(test)]
    pub(crate) fn reported_missing_fingerprint(&self) -> bool {
        self.fingerprint_missing_reported.load(Ordering::Relaxed)
    }

    /// Take the tenant from `f`, a function of the request with no lookup to
    /// wait on, in place of the source the resolver was built with. Its
    /// answer is held to the session's tenant as a lookup's is. A function
    /// that waits on a lookup goes through [`TenantSource::from_fn`].
    pub fn with_tenant_fn<F>(mut self, f: F) -> Self
    where
        F: Fn(&ResolveContext<'_>) -> Option<TenantId> + Send + Sync + 'static,
    {
        self.tenant = TenantSource::from_sync_fn(f);
        self
    }

    /// Override the client-IP extraction strategy.
    pub fn with_client_ip_fn<F>(mut self, f: F) -> Self
    where
        F: Fn(&ResolveContext<'_>) -> Option<IpAddr> + Send + Sync + 'static,
    {
        self.client_ip_fn = Arc::new(f);
        self
    }

    /// Override the user-extraction strategy. The default reads the person
    /// at the browser of the session the layer found authenticated
    /// ([`ResolveContext::session_user`]), so a device is created with its
    /// owner at the first authenticated request, and a request with no user
    /// creates none. Return `Some` only for a user who has proved who they
    /// are: the user returned here owns the device that is created.
    pub fn with_user_fn<F>(mut self, f: F) -> Self
    where
        F: Fn(&ResolveContext<'_>) -> Option<UserId> + Send + Sync + 'static,
    {
        self.user_fn = Arc::new(f);
        self
    }

    /// Override the new-id minting strategy. Without it a new device's id
    /// is a UUID v4 drawn from the resolver's RNG; see
    /// [`with_rng`](Self::with_rng).
    pub fn with_new_id_fn<F>(mut self, f: F) -> Self
    where
        F: Fn() -> DeviceId + Send + Sync + 'static,
    {
        self.new_id_fn = Some(Arc::new(f));
        self
    }

    /// Choose how the device cookie is named and sent. The default is the
    /// strict `__Host-` form; see [`DeviceCookieConfig`].
    ///
    /// # Panics
    ///
    /// Panics if a browser would not keep the cookie: its lifetime is below
    /// one second, its name is no cookie name, or a `__Host-` or `__Secure-`
    /// name lacks `Secure`. Every request would then create a device anew.
    #[track_caller]
    pub fn with_cookie(mut self, cookie: DeviceCookieConfig) -> Self {
        if let Some(why) = cookie.refusal() {
            panic!("DeviceCookieConfig: {why} (name {:?})", cookie.name());
        }
        self.cookie = cookie;
        self
    }

    /// Replace the RNG that mints new device ids (default: `SystemRng`).
    ///
    /// Ignored when [`with_new_id_fn`](Self::with_new_id_fn) is set. A seeded
    /// RNG makes the sequence of device ids reproducible.
    pub fn with_rng(mut self, rng: impl SecureRng) -> Self {
        self.rng = Arc::new(rng);
        self
    }

    /// The tenant the request's device is scoped to, `Err` where it has
    /// none to be resolved under: `Ok(None)`, a guest without a tenant, and
    /// a lookup that answered another tenant than the session's, both
    /// resolve no device.
    async fn tenant_of(
        &self,
        cx: &ResolveContext<'_>,
        user: Option<&UserId>,
    ) -> Result<Option<TenantId>, LifecycleResolveError<S::Error>> {
        let tenant = match &self.tenant {
            TenantSource::Session => cx.session_tenant(),
            TenantSource::Lookup(lookup) => {
                let answered = lookup.answer(cx).await;
                // A signed-in session's device lives in the tenant the
                // session runs in. A lookup reads the request, which the
                // client writes, so an answer naming another tenant is not
                // taken: no device, rather than a device scoped to a tenant
                // other than the session's. Explained once, loudly; every
                // such request has no device. An
                // impersonated session is no exception: the session records
                // no tenant of the administrator's, so nothing could bound
                // an answer naming another tenant than the one it runs in.
                // It is not reported, though: under an impersonation across
                // tenants a lookup of the request answers the
                // administrator's tenant, which is expected, and the one
                // report is kept for a session whose answer is a fault.
                if let (Some(answered), Some(session)) = (answered, cx.session_tenant())
                    && answered != session
                {
                    if !cx.impersonated
                        && !self.tenant_mismatch_reported.swap(true, Ordering::Relaxed)
                    {
                        tracing::error!(
                            "the device resolver's tenant source answered another tenant than the \
                             session runs in: no device is resolved for such a request; make \
                             the source answer the session's tenant for a signed-in session, or \
                             use `TenantSource::Session`"
                        );
                    }
                    return Ok(None);
                }
                answered
            }
        };
        // No tenant → no scoped device. Silent for a guest. For a request
        // that carries a user it is a fault of the deployment, and a
        // failure: the session keeps the device it has, where an answer of
        // "no device" would take it away. It is explained once, loudly, and
        // every such request is a failed resolution in the layer's log.
        if tenant.is_none() && user.is_some() {
            if !self.tenant_missing_reported.swap(true, Ordering::Relaxed) {
                tracing::error!(
                    "the device resolver found a user and no tenant: no device is created \
                     and no device cookie is issued, so nothing can recognise this user's \
                     devices; make the tenant source answer for every authenticated request, \
                     or use `TenantSource::Session`, which reads the tenant the session \
                     authenticated into"
                );
            }
            return Err(LifecycleResolveError::TenantMissing);
        }
        Ok(tenant)
    }
}

impl<E, S, C> DeviceResolver for LifecycleDeviceResolver<E, S, C>
where
    E: DeviceFingerprintExtractor,
    S: DeviceStore,
    C: Clock,
{
    type Error = LifecycleResolveError<S::Error>;

    async fn resolve(&self, cx: &ResolveContext<'_>) -> Result<Option<BoundDevice>, Self::Error> {
        let user = (self.user_fn)(cx);
        let Some(tenant) = self.tenant_of(cx, user.as_ref()).await? else {
            return Ok(None);
        };
        let client_ip = (self.client_ip_fn)(cx);
        // A request too thin to fingerprint (the default extractor needs a
        // `User-Agent`): a guest's has no device. The fingerprint only goes on
        // a new row, so one that carries a user is found by its token, its key
        // or its session's device as any other, and given no new device.
        let fingerprint =
            self.extractor
                .extract(&tenant, cx.headers(), client_ip, cx.ipv6_grouping());
        if fingerprint.is_none() && user.is_none() {
            return Ok(None);
        }
        let presented = self.cookie.presented(cx.headers());
        let session_device = cx.session_device();
        let now = self.clock.now();
        let new_id_fn = self.new_id_fn.clone();
        let rng = self.rng.clone();
        let request = DeviceRequest {
            tenant: &tenant,
            user: user.as_ref(),
            fingerprint,
            presented: &presented,
            session_device: session_device.as_ref(),
            keys: cx.keys(),
        };
        let resolved = self
            .lifecycle
            .resolve_or_keep(request, now, &*self.rng, move || match new_id_fn {
                Some(f) => f(),
                None => mint_device_id(&*rng),
            })
            .await?;
        let Some(resolved) = resolved else {
            // A guest's request may find no device. One that carries a user
            // finds none only when it has no fingerprint and so cannot be
            // given a new device; the client may send no `User-Agent`, so it
            // is explained once at `warn`.
            if fingerprint.is_none()
                && !self
                    .fingerprint_missing_reported
                    .swap(true, Ordering::Relaxed)
            {
                tracing::warn!(
                    "the device resolver found a user and could not fingerprint the request \
                     (the default extractor needs a `User-Agent`), and the request proved no \
                     device and its session kept none: no device is created for it"
                );
            }
            return Ok(None);
        };
        if let Some(token) = resolved.issued() {
            self.hand_over_cookie(cx, &resolved.id(), token, &presented);
        }
        // Proven for a device the request proved; recognised, and no more,
        // for the device its session kept without presenting a token.
        Ok(Some(resolved.bound()))
    }
}

impl<E, S, C> LifecycleDeviceResolver<E, S, C>
where
    E: DeviceFingerprintExtractor,
    S: DeviceStore,
    C: Clock,
{
    /// Leave the `Set-Cookie` that carries a newly issued token for the
    /// session layer to send: the new device first, then the entries the
    /// request presented for the profile's other devices.
    fn hand_over_cookie(
        &self,
        cx: &ResolveContext<'_>,
        id: &DeviceId,
        token: &DeviceToken,
        presented: &[crate::device::proof::PresentedDevice],
    ) {
        match self.cookie.set_cookie(id, token, presented) {
            Some(value) => cx.set_device_cookie(value),
            None => tracing::warn!("the device cookie could not be encoded and was not sent"),
        }
    }
}

// ── Defaults ─────────────────────────────────────────────────────────

fn default_client_ip_fn() -> ClientIpFn {
    // The address the edge resolved, which every served request carries.
    // It is never read from `X-Forwarded-For` here, which is the header a
    // caller writes.
    Arc::new(|cx: &ResolveContext<'_>| cx.address())
}

fn default_user_fn() -> UserFn {
    // The person at the browser of the session the layer found
    // authenticated: its user, or the administrator impersonating that
    // user. `None` for a guest, who is recognised by a valid device token
    // and otherwise has no device; an authenticated user only ever gets a
    // device they own.
    Arc::new(|cx: &ResolveContext<'_>| cx.session_user())
}

fn mint_device_id(rng: &dyn SecureRng) -> DeviceId {
    // `try_new` validates against control chars / oversize; a UUID
    // string never trips either, so the expect is total.
    DeviceId::try_new(axess_identity::mint_v4(rng).to_string())
        .expect("a UUID string is always a valid DeviceId")
}

#[cfg(test)]
mod tests;
