//! [`DeviceFingerprintExtractor`]: pluggable computation of
//! [`FingerprintHash`] from an HTTP request.
//!
//! # Why a trait
//!
//! The choice of inputs (full UA vs UA-family-only, IPv4 /24 vs /32,
//! Accept-Language top entry vs full list, screen-class bucket vs
//! none) is a privacy/proportionality decision that varies by
//! deployment. A regulated-fintech app will want the minimum useful
//! set (data minimisation, GDPR Art 5(1)(c); see
//! [`docs/identity/device.md`], "Retention and personal data"); a hobby
//! project may not bother with IP truncation.
//! axess ships a sensible default and lets consumers swap in their
//! own implementation.
//!
//! # The default
//!
//! [`DefaultFingerprintExtractor`] hashes
//! `User-Agent || Accept-Language top || network(client_ip)`
//! with a tenant-scoped HMAC-SHA256 pepper, the network being the /24 of an
//! IPv4 client and an IPv6 client's prefix under the stack's
//! [`Ipv6Grouping`], which the rate limiter and the login throttle key the
//! address on as well. It hashes the whole User-Agent and does not parse
//! it into browser and OS families. A deployment that must minimise data
//! should implement its own extractor that keeps only the families.
//!
//! # Tenant scoping
//!
//! The pepper is keyed per-tenant so the same physical device under
//! tenants A and B produces different `FingerprintHash` values.
//! Required for GDPR controller separation in multi-tenant SaaS
//! ([`docs/identity/device.md`], "The per-tenant pepper"). The default
//! extractor takes a closure that
//! resolves a tenant to its pepper, so applications can derive the
//! pepper however suits them (per-tenant secret in a vault, KDF over
//! a master key, …).
//!
//! [`docs/identity/device.md`]: ../../../../docs/identity/device.md

use std::net::IpAddr;
use std::sync::Arc;

use axum::http::HeaderMap;
use axum::http::header;
use hmac::Mac;

use crate::authn::ids::TenantId;
use crate::client_address::Ipv6Grouping;
use crate::client_address::network::{ClientNetwork, prefix_of};
use crate::device::types::FingerprintHash;

/// Pluggable strategy for deriving a [`FingerprintHash`] from an HTTP
/// request and a tenant identity.
///
/// Implementors choose the input set. Output is always a 32-byte
/// keyed hash; the *contents* of those bytes are an opaque cookie
/// from the caller's perspective.
pub trait DeviceFingerprintExtractor: Send + Sync + 'static {
    /// Compute the fingerprint hash. Returns `None` when the request
    /// lacks the inputs the extractor requires (e.g. missing
    /// `User-Agent` for a UA-required extractor).
    /// [`LifecycleDeviceResolver`](crate::device::LifecycleDeviceResolver)
    /// answers such a request with no device when it is a guest's, and
    /// resolves one that carries a user by its token, its key or its
    /// session's device, as any other, creating no device for it.
    ///
    /// Takes the request's headers, the inputs a fingerprint is made of
    /// beside the client address: a resolver passes
    /// [`ResolveContext::headers`](super::resolver::ResolveContext::headers),
    /// and a caller holding a whole request passes `request.headers()`.
    /// `grouping` is the stack's IPv6 grouping
    /// ([`ResolveContext::ipv6_grouping`](super::resolver::ResolveContext::ipv6_grouping)):
    /// an extractor that reads the address keys an IPv6 client on that
    /// prefix, or on a shorter one, never on a longer one, so the
    /// fingerprint names no finer a client than the rate limiter and the
    /// login throttle do.
    fn extract(
        &self,
        tenant_id: &TenantId,
        headers: &HeaderMap,
        client_ip: Option<IpAddr>,
        grouping: Ipv6Grouping,
    ) -> Option<FingerprintHash>;
}

/// Resolves a tenant to its 32-byte HMAC pepper.
///
/// The pepper should be stable for the lifetime of the tenant: after a
/// rotation no stored fingerprint hash of that tenant matches a request
/// any more, which strands every device a lookup by fingerprint would
/// find (a device found by its token is unaffected). Most deployments derive the pepper from a master key via
/// HKDF-Expand with the tenant_id as `info`.
///
/// `Arc<dyn>` so the same resolver can be cloned into the extractor
/// without moving the closure into a generic.
pub type TenantPepperResolver = Arc<dyn Fn(&TenantId) -> [u8; 32] + Send + Sync>;

/// Default [`DeviceFingerprintExtractor`] over `User-Agent`,
/// `Accept-Language` (top entry), and the truncated client IP
/// (IPv4 → /24, IPv6 → its prefix under the stack's [`Ipv6Grouping`], a /64
/// by default), keyed with a tenant-scoped pepper.
///
/// **Limitations**: see [module docs](self). Does NOT parse UA down
/// to family/OS, does NOT include screen-class. Adequate for risk-
/// scoring use; deployments under strict data-minimisation review
/// should implement their own extractor.
///
/// # The fingerprint is a hint, not an authenticator
///
/// Every input is chosen by the client: the `User-Agent` and
/// `Accept-Language` headers are copied verbatim, and the address is
/// truncated to a /24 or an IPv6 prefix an attacker on the same network, or
/// anywhere when no client address is supplied, can share. Anyone who knows
/// a user's headers produces the same fingerprint, and a lookup by
/// fingerprint
/// ([`ensure_device`](crate::device::DeviceLifecycleService::ensure_device))
/// matches them to the same device row. A match therefore says "this request looks like that
/// device", never "this is that device", and nothing that grants access
/// should rest on it alone. The default
/// [`StepUpPolicy`](crate::authn::service::StepUpPolicy) asks for a factor
/// on a `Trusted` device for this reason. A device secret the client holds
/// and presents (a cookie or an app-held key, compared in constant time
/// against a stored hash) is what proves a device; the extractor does not
/// provide one, and the device token of
/// [`proof`](crate::device::proof) is the one the stock resolver uses.
pub struct DefaultFingerprintExtractor {
    pepper: TenantPepperResolver,
}

impl DefaultFingerprintExtractor {
    /// Construct with a tenant→pepper resolver.
    pub fn new(pepper: TenantPepperResolver) -> Self {
        Self { pepper }
    }
}

impl DeviceFingerprintExtractor for DefaultFingerprintExtractor {
    fn extract(
        &self,
        tenant_id: &TenantId,
        headers: &HeaderMap,
        client_ip: Option<IpAddr>,
        grouping: Ipv6Grouping,
    ) -> Option<FingerprintHash> {
        // The inputs begin with the User-Agent: a request without one is
        // not fingerprinted, whatever its address.
        let ua = headers.get(header::USER_AGENT)?;
        let pepper = (self.pepper)(tenant_id);

        let mut mac = crate::hmac::new_signer(&pepper);

        // Domain-separation prefix so a future change in input set
        // (e.g. adding screen-class) doesn't collide with the
        // existing fingerprints. Bump on layout changes.
        mac.update(b"axess.device.v1\0");

        // User-Agent.
        mac.update(b"ua\0");
        mac.update(ua.as_bytes());
        mac.update(b"\0");

        // Accept-Language top entry (everything before the first ';' or ',').
        if let Some(top) = accept_language_top(headers) {
            mac.update(b"al\0");
            mac.update(&top);
            mac.update(b"\0");
        }

        // Truncated client IP: the /24 of an IPv4 client, and an IPv6
        // client's prefix under the stack's grouping, the network the rate
        // limiter and the login throttle key it on, so a user roaming within
        // that network keeps one fingerprint.
        if let Some(ip) = client_ip {
            mac.update(b"ip\0");
            mac.update(&truncate_ip(ip, grouping));
            mac.update(b"\0");
        }

        let bytes: [u8; 32] = mac.finalize().into_bytes().into();
        Some(FingerprintHash::from_bytes(bytes))
    }
}

/// Top-priority `Accept-Language` entry, as bytes: cut at the first `,`
/// and then at the first `;`, trimmed of ASCII white space, its ASCII
/// letters lowered. `en-CH;q=0.9,en;q=0.5` → `b"en-ch"`. Returns `None`
/// when the header is absent or the entry empty.
///
/// The header is read as bytes, so an entry with bytes outside ASCII counts
/// as itself rather than as no header; an ASCII entry gives the bytes it
/// always gave, so no stored fingerprint of one changes.
fn accept_language_top(headers: &HeaderMap) -> Option<Vec<u8>> {
    let raw = headers.get(header::ACCEPT_LANGUAGE)?.as_bytes();
    let head = raw.split(|&b| b == b',').next()?;
    let head = head.split(|&b| b == b';').next()?.trim_ascii();
    if head.is_empty() {
        return None;
    }
    Some(head.to_ascii_lowercase())
}

/// Truncate an IP address for fingerprinting, on the network the throttle
/// and the rate limiter key it as (see `ClientNetwork`):
/// - an IPv4 client: the /24 of its address;
/// - an IPv6 address that carries an IPv4 client (IPv4-mapped, which a
///   dual-stack listener reports, IPv4-translated, IPv4-compatible, NAT64,
///   6to4, Teredo): the /24 of that client, as if it had arrived over IPv4;
/// - an address under the locally used NAT64 prefix: its /120, where an
///   IPv4 /24 sits under the common /96 translator prefix;
/// - any other IPv6 address: its prefix under `grouping`, the one the rate
///   limiter and the login throttle key it on.
///
/// Cut as plain IPv6 addresses, to any grouping prefix of 32 to 64 bits,
/// the forms that carry the client in their low 64 bits (IPv4-mapped,
/// IPv4-translated, IPv4-compatible, NAT64, Teredo) would keep only what
/// every client of one translator or Teredo server shares (nothing but
/// zeros for the mapped form, nothing past the `64:ff9b::/96` translator
/// prefix for NAT64), and all of those clients would share one fingerprint
/// input.
///
/// Returns the raw bytes (4 or 16) with the trailing portion
/// zeroed, so a cellular user roaming within their ISP keeps one
/// fingerprint across NAT changes.
fn truncate_ip(ip: IpAddr, grouping: Ipv6Grouping) -> Vec<u8> {
    match ClientNetwork::of(ip, grouping) {
        ClientNetwork::V4(v4) => {
            let o = v4.octets();
            vec![o[0], o[1], o[2], 0]
        }
        ClientNetwork::Whole(v6) => prefix_of(v6, 120).octets().to_vec(),
        ClientNetwork::Prefix(net, _) => net.octets().to_vec(),
    }
}

#[cfg(test)]
mod tests;
