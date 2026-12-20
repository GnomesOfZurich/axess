//! A [`ResolveContext`] for a test of a device resolver, which has no
//! session layer to build one.

use std::borrow::Cow;
use std::net::IpAddr;

use axum::http::HeaderValue;
use axum::http::request::Parts;

use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::device::ResolveContext;
use crate::device_key::ProvenKey;

impl<'a> ResolveContext<'a> {
    /// The context of a request whose head is `parts`, as the session layer
    /// hands it for a guest: the method, the URI and the headers, no person
    /// at the browser and no session tenant or device. The client address,
    /// with its IPv6 grouping, and the device keys are read from what the
    /// stack's edge and the session layer's key step left in the extensions
    /// of `parts`, as the session layer reads them, so the parts of a
    /// request a served stack handled give the address the edge resolved and
    /// the keys the request proved. Parts a test builds by hand carry
    /// neither: the context has no client address, the default grouping,
    /// and enforces no device keys. The `with_*` methods add what a test
    /// needs. Not available in a production build.
    pub fn for_test(parts: &'a Parts) -> Self {
        Self::read(parts)
    }

    /// The person at the browser of the signed-in session.
    pub fn with_session_user(mut self, user: UserId) -> Self {
        self.session_user = Some(user);
        self
    }

    /// The tenant the session runs in.
    pub fn with_session_tenant(mut self, tenant: TenantId) -> Self {
        self.session_tenant = Some(tenant);
        self
    }

    /// The device the session was last bound to.
    pub fn with_session_device(mut self, device: DeviceId) -> Self {
        self.session_device = Some(device);
        self
    }

    /// The client address the edge resolved.
    pub fn with_address(mut self, address: IpAddr) -> Self {
        self.address = Some(address);
        self
    }

    /// The IPv6 grouping the edge was built with.
    pub fn with_ipv6_grouping(mut self, grouping: crate::client_address::Ipv6Grouping) -> Self {
        self.ipv6_grouping = grouping;
        self
    }

    /// Device keys enforced, with `proven` the keys the request proved, as
    /// a session layer that enforces keys would have verified them. An empty
    /// list is enforcement with nothing proven.
    pub fn with_proven_keys(mut self, proven: Vec<ProvenKey>) -> Self {
        self.keys = Some(Cow::Owned(proven));
        self
    }

    /// The `Set-Cookie` value the resolver left for the response, taken out
    /// of the context.
    pub fn issued_device_cookie(&self) -> Option<HeaderValue> {
        self.take_device_cookie()
    }
}
