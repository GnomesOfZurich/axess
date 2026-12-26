//! [`ResolveContext`]: what the session layer hands a
//! [`DeviceResolver`](super::DeviceResolver) for one request.

use std::borrow::Cow;
use std::net::IpAddr;

use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, Uri};

use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::client_address::Ipv6Grouping;
use crate::device::proof::DeviceCookieSlot;
use crate::device_key::{KeyEnforcement, ProvenKey};

/// What a [`DeviceResolver`](super::DeviceResolver) reads of one request, as
/// the session layer hands it.
///
/// It holds the request's method, URI and headers; for a signed-in session,
/// the person at its browser, the tenant it runs in and the device it was
/// last bound to; the client address the stack's edge resolved; whether
/// device keys are enforced and which keys the request proved; and the slot
/// a resolver leaves a device cookie in. It holds no extension map, so a
/// resolver reads what the session layer and the edge established and
/// nothing an outer layer put beside it.
///
/// Only the session layer builds one, for each request it resolves a device
/// for. A test builds one with `ResolveContext::for_test`, under the
/// `testing` feature.
pub struct ResolveContext<'a> {
    pub(crate) method: &'a Method,
    pub(crate) uri: &'a Uri,
    pub(crate) headers: &'a HeaderMap,
    /// The route template the request matched, for a log field.
    pub(crate) route: &'a str,
    pub(crate) address: Option<IpAddr>,
    /// The IPv6 grouping of the edge that resolved `address`.
    pub(crate) ipv6_grouping: Ipv6Grouping,
    pub(crate) session_user: Option<UserId>,
    pub(crate) session_tenant: Option<TenantId>,
    pub(crate) session_device: Option<DeviceId>,
    /// Whether an administrator is impersonating the signed-in session's
    /// user, so that the tenant it runs in is the user's and not that of the
    /// person at its browser.
    pub(crate) impersonated: bool,
    /// The keys the request proved, under a session layer that enforces
    /// device keys; `None` where keys are not enforced.
    pub(crate) keys: Option<Cow<'a, [ProvenKey]>>,
    pub(crate) cookie: DeviceCookieSlot,
}

impl<'a> ResolveContext<'a> {
    /// The context of the request whose head is `parts`, with nobody signed
    /// in: what the edge resolved and what the session layer's key step
    /// verified, read from the carriers they left in its extensions.
    pub(crate) fn read(parts: &'a Parts) -> Self {
        let resolved = crate::client_address::Resolved::of(&parts.extensions);
        Self {
            method: &parts.method,
            uri: &parts.uri,
            headers: &parts.headers,
            route: crate::logged_route::logged_route(&parts.extensions),
            address: resolved.map(|address| address.ip),
            ipv6_grouping: resolved.map_or_else(Ipv6Grouping::default, |address| address.grouping),
            session_user: None,
            session_tenant: None,
            session_device: None,
            impersonated: false,
            keys: proven_keys(parts),
            cookie: DeviceCookieSlot::default(),
        }
    }

    /// For a signed-in session: the person at its browser, the tenant it
    /// runs in, the device it was last bound to, and whether an
    /// administrator is impersonating its user.
    pub(crate) fn signed_in(
        mut self,
        person: UserId,
        tenant: Option<TenantId>,
        device: Option<DeviceId>,
        impersonated: bool,
    ) -> Self {
        self.session_user = Some(person);
        self.session_tenant = tenant;
        self.session_device = device;
        self.impersonated = impersonated;
        self
    }

    /// The request's method.
    pub fn method(&self) -> &Method {
        self.method
    }

    /// The request's URI.
    pub fn uri(&self) -> &Uri {
        self.uri
    }

    /// The request's headers. Every one of them is the client's to write.
    pub fn headers(&self) -> &HeaderMap {
        self.headers
    }

    /// The client address the stack's edge resolved. Every request a served
    /// stack handles has one; a context built for a test has one only when
    /// the test gives it.
    pub fn address(&self) -> Option<IpAddr> {
        self.address
    }

    /// The IPv6 grouping the stack's edge was built with
    /// ([`Edge::ipv6_grouping`](crate::stack::Edge::ipv6_grouping)), which a
    /// fingerprint extractor keys an IPv6 [`address`](Self::address) under,
    /// as the rate limiter and the login throttle do. The default, a /64,
    /// for a context built for a test that sets none.
    pub fn ipv6_grouping(&self) -> Ipv6Grouping {
        self.ipv6_grouping
    }

    /// The person at the browser of a signed-in session: the user the
    /// session signed in, and for a session an administrator is
    /// impersonating the user in, the administrator
    /// ([`ReadOnlySession::impersonator`](crate::session::extractor::ReadOnlySession::impersonator)).
    /// A session in a step-up is still the signed-in session it began from
    /// and has the same person while the step is open.
    ///
    /// The browser of an impersonated session is the administrator's, so the
    /// device of its requests is the administrator's own and never one of
    /// the user's. `None` for a guest and for a session part-way through a
    /// login, so a resolver that reads it never attributes a device to a user
    /// who has not proved who they are.
    pub fn session_user(&self) -> Option<UserId> {
        self.session_user
    }

    /// The tenant a signed-in session runs in: the tenant the login service
    /// stored when it authenticated the session, or for a session an
    /// administrator is impersonating a user in, the user's tenant, stored
    /// when the impersonation began. Under an impersonation across tenants
    /// it is therefore not the tenant of the administrator, who is
    /// [`session_user`](Self::session_user). `None` exactly when
    /// [`session_user`](Self::session_user) is.
    pub fn session_tenant(&self) -> Option<TenantId> {
        self.session_tenant
    }

    /// The device a signed-in session was last bound to, if it has one.
    ///
    /// A request that presents no device token (a cross-site navigation
    /// does not send the `SameSite=Strict` device cookie) keeps this device
    /// instead of being given a new one, as a device the request did not
    /// prove ([`BoundDevice::Unproven`](super::BoundDevice::Unproven)).
    pub fn session_device(&self) -> Option<DeviceId> {
        self.session_device
    }

    /// Whether device keys are enforced for the request and which keys it
    /// proved, as the session layer verified them: what a device resolution
    /// is held to ([`DeviceRequest::keys`](crate::device::DeviceRequest)).
    /// Under a session layer that enforces device keys, a device that has a
    /// key is proven only by that key, whichever resolver asks.
    pub fn keys(&self) -> KeyEnforcement<'_> {
        KeyEnforcement::from_proven(self.keys.as_deref())
    }

    /// Leave `value`, a `Set-Cookie` value, to be sent with the response:
    /// the cookie that carries a device token a resolver issued. A second
    /// call replaces the first.
    pub fn set_device_cookie(&self, value: HeaderValue) {
        self.cookie.set(value);
    }

    /// The `Set-Cookie` value a resolver left, taken out of the slot.
    pub(crate) fn take_device_cookie(&mut self) -> Option<HeaderValue> {
        self.cookie.take()
    }
}

impl std::fmt::Debug for ResolveContext<'_> {
    /// The URI and the headers are left out: a path, a query or a cookie can
    /// carry a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolveContext")
            .field("method", self.method)
            .field("route", &self.route)
            .field("address", &self.address)
            .field("ipv6_grouping", &self.ipv6_grouping)
            .field("session_user", &self.session_user)
            .field("session_tenant", &self.session_tenant)
            .field("session_device", &self.session_device)
            .field("impersonated", &self.impersonated)
            .field("keys_enforced", &self.keys.is_some())
            .finish_non_exhaustive()
    }
}

/// The keys the session layer's key step verified for the request, under a
/// layer that enforces device keys.
#[cfg(feature = "device-keys")]
fn proven_keys(parts: &Parts) -> Option<Cow<'_, [ProvenKey]>> {
    parts
        .extensions
        .get::<crate::device_key::KeyCheck>()
        .map(|check| Cow::Borrowed(check.proven()))
}

/// Without the `device-keys` feature no layer enforces device keys.
#[cfg(not(feature = "device-keys"))]
fn proven_keys(_: &Parts) -> Option<Cow<'_, [ProvenKey]>> {
    None
}
