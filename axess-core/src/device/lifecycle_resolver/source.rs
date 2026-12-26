//! [`TenantSource`]: where [`LifecycleDeviceResolver`](super::LifecycleDeviceResolver)
//! takes the tenant a device is scoped to.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::authn::ids::TenantId;
use crate::device::resolver::ResolveContext;

/// The future a [`TenantSource::from_fn`] function answers with.
type TenantFuture<'a> = Pin<Box<dyn Future<Output = Option<TenantId>> + Send + 'a>>;

/// An asynchronous tenant function.
type AsyncTenantFn = Arc<dyn for<'a> Fn(&'a ResolveContext<'a>) -> TenantFuture<'a> + Send + Sync>;

/// A synchronous tenant function.
type SyncTenantFn = Arc<dyn Fn(&ResolveContext<'_>) -> Option<TenantId> + Send + Sync>;

/// Where a [`LifecycleDeviceResolver`](super::LifecycleDeviceResolver) takes
/// the tenant a request's device is scoped to. A required argument of
/// [`LifecycleDeviceResolver::new`](super::LifecycleDeviceResolver::new).
///
/// The tenant of a signed-in session's device is always the tenant the
/// session runs in ([`ResolveContext::session_tenant`]): a
/// [`Lookup`](Self::Lookup) reads the request, which the client writes, so
/// one that answers another tenant for a signed-in session resolves no
/// device for the request, and the resolver reports the first such request
/// of a session that is not impersonated at `error`. An impersonated session
/// runs in the impersonated user's tenant and records no tenant of the
/// administrator's, so it is held to the user's tenant as any signed-in
/// session is; a lookup of the request that answers the administrator's
/// tenant there, as one of the host name does under an impersonation across
/// tenants, leaves the request with no device and is not reported. A lookup
/// decides the tenant of a guest's request, which has no session tenant. An
/// answer of `None` for a signed-in session refuses it nothing: it is a
/// fault of the deployment,
/// [`LifecycleResolveError::TenantMissing`](super::LifecycleResolveError::TenantMissing),
/// reported at `error`, and the session keeps the device it was bound to.
#[derive(Clone, Debug)]
pub enum TenantSource {
    /// The tenant the session runs in
    /// ([`ResolveContext::session_tenant`]). A guest, and a session part-way
    /// through a login, have none, and so have no device.
    Session,
    /// The tenant a function of the request answers: made by
    /// [`from_fn`](Self::from_fn), or by
    /// [`LifecycleDeviceResolver::with_tenant_fn`](super::LifecycleDeviceResolver::with_tenant_fn)
    /// for a function that needs no lookup.
    Lookup(TenantLookup),
}

impl TenantSource {
    /// The tenant `f` answers for each request. `f` is asynchronous, so a
    /// tenant found by a lookup (a store of host names, say) is found by the
    /// source itself, from the request's context:
    ///
    #[cfg_attr(feature = "testing", doc = "```")]
    #[cfg_attr(not(feature = "testing"), doc = "```ignore")]
    /// use axess_core::device::{LifecycleDeviceResolver, TenantSource};
    ///
    /// # use axess_core::authn::TenantId;
    /// # use axess_core::device::{
    /// #     DefaultFingerprintExtractor, DeviceLifecycleService, DeviceResolver, MemoryDeviceStore,
    /// #     ResolveContext,
    /// # };
    /// # use axum::http::{HeaderMap, Request};
    /// # #[derive(Clone)]
    /// # struct Tenants;
    /// # impl Tenants {
    /// #     async fn for_host(&self, headers: &HeaderMap) -> Option<TenantId> {
    /// #         let host = headers.get("host")?;
    /// #         (host == "acme.example.com").then(|| axess_identity::testing::tenant("acme"))
    /// #     }
    /// # }
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let tenants = Tenants;
    /// # let pepper = std::sync::Arc::new(|_: &TenantId| axess_core::testing::test_key(2));
    /// # let extractor = DefaultFingerprintExtractor::new(pepper);
    /// # let lifecycle = DeviceLifecycleService::new(MemoryDeviceStore::new());
    /// # let clock = axess_core::MockClock::at_reference();
    /// // `tenants` is the application's own lookup.
    /// let source = TenantSource::from_fn(move |cx| {
    ///     let tenants = tenants.clone();
    ///     Box::pin(async move { tenants.for_host(cx.headers()).await })
    /// });
    /// let resolver = LifecycleDeviceResolver::new(extractor, lifecycle, clock, source);
    /// # // Alice is given a device at the host the lookup knows. At another, the
    /// # // source answers no tenant for her session, a fault of the deployment.
    /// # for (host, resolves) in [("acme.example.com", true), ("other.example.com", false)] {
    /// #     let request = Request::builder().header("host", host).header("user-agent", "sample");
    /// #     let (parts, ()) = request.body(())?.into_parts();
    /// #     let signed_in = ResolveContext::for_test(&parts)
    /// #         .with_session_user(axess_identity::testing::user("alice"))
    /// #         .with_session_tenant(axess_identity::testing::tenant("acme"));
    /// #     let device = resolver.resolve(&signed_in).await.ok().flatten();
    /// #     assert_eq!(device.is_some(), resolves);
    /// # }
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_fn<F>(f: F) -> Self
    where
        F: for<'a> Fn(&'a ResolveContext<'a>) -> TenantFuture<'a> + Send + Sync + 'static,
    {
        Self::Lookup(TenantLookup(Lookup::Async(Arc::new(f))))
    }

    /// The tenant `f` answers for each request, with no lookup to wait on.
    pub(crate) fn from_sync_fn<F>(f: F) -> Self
    where
        F: Fn(&ResolveContext<'_>) -> Option<TenantId> + Send + Sync + 'static,
    {
        Self::Lookup(TenantLookup(Lookup::Sync(Arc::new(f))))
    }
}

/// A function of the request that answers its tenant, held by
/// [`TenantSource::Lookup`]. Only [`TenantSource::from_fn`] and
/// [`LifecycleDeviceResolver::with_tenant_fn`](super::LifecycleDeviceResolver::with_tenant_fn)
/// make one.
#[derive(Clone)]
pub struct TenantLookup(Lookup);

#[derive(Clone)]
enum Lookup {
    Async(AsyncTenantFn),
    Sync(SyncTenantFn),
}

impl TenantLookup {
    /// The tenant the function answers for `cx`.
    pub(crate) async fn answer(&self, cx: &ResolveContext<'_>) -> Option<TenantId> {
        match &self.0 {
            Lookup::Async(f) => f(cx).await,
            Lookup::Sync(f) => f(cx),
        }
    }
}

impl std::fmt::Debug for TenantLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TenantLookup(..)")
    }
}
