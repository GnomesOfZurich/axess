//! The proof cookie and the registration offer: two values the session layer
//! mints and reads with keys derived from its signing key.
//!
//! # The proof cookie
//!
//! ```text
//! <name>_<16 hex of SHA-256(tenant.device)> = v1.<tenant>.<device>.<thumbprint>.<expires>.<mac>
//! ```
//!
//! It says "the holder of this device's key signed a challenge, and that is
//! good until `expires`". The expiry is inside the MAC, so a copy does not
//! outlive it however often the owner's client refreshes. Reading one is a
//! MAC and a comparison with the clock; no store is read. The name carries a
//! digest of the tenant and the device id so that two devices registered in
//! one browser profile keep separate cookies.
//!
//! # The offer
//!
//! ```text
//! v1.<expires>.<mac>
//! ```
//!
//! The challenge a registration proof signs. It is not stored: the MAC
//! covers the session's key, the tenant and the device it was made for, so it is
//! good for exactly those and until `expires`.

use crate::authn::ids::{DeviceId, TenantId};
use crate::device_key::{DeviceKeyConfig, KeyThumbprint, ProvenKey};
use crate::session::cookies::cookie_pairs;
use crate::session::hmac::{HmacSha256, new_signer};
use crate::session::id::SessionKey;
use axess_clock::{Timestamp, Until};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::Mac;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Longest proof cookie value read; a real one is about 180 bytes.
const MAX_PROOF_COOKIE_BYTES: usize = 320;

/// The most proof cookies whose MAC one request checks: one per device
/// registered in the browser profile, and a profile shared by more accounts
/// than this proves only the first ones. A value that does not parse as a
/// proof cookie costs no MAC and is not counted.
pub(crate) const MAX_PROOF_COOKIES: usize = 8;

const PROOF_DOMAIN: &[u8] = b"axess.device-key.proof.v1";
const OFFER_DOMAIN: &[u8] = b"axess.device-key.offer.v1";

/// The MAC keys of the proof cookie and the offer, under the current signing
/// key and, during a rotation, the previous one. Each is kept as the HMAC
/// state keyed with it, which wipes itself on drop (the tests of
/// `session::hmac` hold it to that): a tag then costs the hash of its message
/// and not of its key.
#[derive(Clone)]
pub(crate) struct KeyCookieKeys {
    current: HmacSha256,
    previous: Option<HmacSha256>,
}

impl KeyCookieKeys {
    pub(crate) fn new(current: &[u8; 32], previous: Option<&[u8; 32]>) -> Self {
        Self {
            current: new_signer(current),
            previous: previous.map(|key| new_signer(key)),
        }
    }
}

/// HMAC-SHA256 over a domain label and length-prefixed fields, so no two
/// different field lists share one byte string.
fn mac(keyed: &HmacSha256, domain: &[u8], fields: &[&[u8]]) -> [u8; 32] {
    let mut signer = keyed.clone();
    signer.update(domain);
    for field in fields {
        signer.update(&(field.len() as u64).to_be_bytes());
        signer.update(field);
    }
    signer.finalize().into_bytes().into()
}

/// Whether `tag` is the MAC of the fields under the current key or, during a
/// rotation, the previous one.
fn mac_holds(keys: &KeyCookieKeys, domain: &[u8], fields: &[&[u8]], tag: &[u8]) -> bool {
    let under = |keyed: &HmacSha256| bool::from(mac(keyed, domain, fields)[..].ct_eq(tag));
    // Both are computed when there are two, so the time taken does not say
    // which key a value was minted under.
    let current = under(&keys.current);
    let previous = keys.previous.as_ref().is_some_and(under);
    current | previous
}

/// The cookie name for the proof of `device` of `tenant` under the
/// configured base name: the base, an underscore, and the first 16 hex
/// digits of SHA-256 over the tenant and the device id. One slot per device
/// whatever shape an id scheme gives its ids (time-ordered ids share their
/// leading digits), and nothing in the name reads back as the id.
pub(crate) fn proof_cookie_name(base: &str, tenant: &TenantId, device: &DeviceId) -> String {
    format!(
        "{base}_{}",
        axess_rng::hex::encode(proof_cookie_digest(tenant, device))
    )
}

/// The first 8 bytes of SHA-256 over the tenant and the device id, in the
/// hyphenated lower-case form their `Display` writes, joined by a dot: what
/// the proof cookie's name carries in hex. Nothing is allocated, so the
/// request path can find a bound device's cookie at no heap cost.
fn proof_cookie_digest(tenant: &TenantId, device: &DeviceId) -> [u8; 8] {
    let mut text = uuid::Uuid::encode_buffer();
    let mut hasher = Sha256::new();
    hasher.update(
        tenant
            .as_uuid()
            .hyphenated()
            .encode_lower(&mut text)
            .as_bytes(),
    );
    hasher.update(b".");
    hasher.update(
        device
            .as_uuid()
            .hyphenated()
            .encode_lower(&mut text)
            .as_bytes(),
    );
    let mut digest = [0u8; 8];
    digest.copy_from_slice(&hasher.finalize()[..8]);
    digest
}

/// Whether `name` is the proof cookie name [`proof_cookie_name`] gives
/// under `base` for the tenant and device whose digest is `digest`: the
/// base, an underscore and the digest's 16 lower-case hex digits, compared
/// without allocating.
fn is_proof_cookie_named(name: &str, base: &str, digest: &[u8; 8]) -> bool {
    let Some(hex) = name
        .strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('_'))
    else {
        return false;
    };
    let mut decoded = [0u8; 8];
    // The decoder takes either case; the name is written in lower case only.
    hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && axess_rng::hex::decode_to_slice(hex, &mut decoded).is_ok()
        && decoded == *digest
}

fn proof_fields<'a>(
    tenant: &'a str,
    device: &'a str,
    thumbprint: &'a KeyThumbprint,
    expires: &'a [u8; 8],
) -> [&'a [u8]; 4] {
    [
        tenant.as_bytes(),
        device.as_bytes(),
        thumbprint.as_bytes(),
        expires,
    ]
}

/// The proof cookie value for `proven`, good until `expires_at`.
pub(crate) fn mint_proof(keys: &KeyCookieKeys, proven: &ProvenKey, expires_at: Until) -> String {
    let (tenant, device) = (proven.tenant.to_string(), proven.device.to_string());
    let expires = expires_at.unix_seconds();
    let tag = mac(
        &keys.current,
        PROOF_DOMAIN,
        &proof_fields(&tenant, &device, &proven.thumbprint, &expires.to_be_bytes()),
    );
    format!(
        "v1.{tenant}.{device}.{}.{expires}.{}",
        proven.thumbprint.to_text(),
        URL_SAFE_NO_PAD.encode(tag)
    )
}

/// A value in the proof cookie's shape whose MAC is not checked yet:
/// everything in it is the sender's claim.
struct ProofValue<'a> {
    tenant_text: &'a str,
    device_text: &'a str,
    key: ProvenKey,
    expires_secs: i64,
    tag: Vec<u8>,
}

impl<'a> ProofValue<'a> {
    /// The value's fields, `None` when it is not in the proof cookie's
    /// shape. Costs no MAC.
    fn parse(value: &'a str) -> Option<Self> {
        if value.len() > MAX_PROOF_COOKIE_BYTES {
            return None;
        }
        let mut parts = value.split('.');
        let (
            Some("v1"),
            Some(tenant_text),
            Some(device_text),
            Some(thumbprint),
            Some(expires),
            Some(tag),
            None,
        ) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        )
        else {
            return None;
        };
        let expires_secs: i64 = expires.parse().ok()?;
        // One spelling per value: a number written another way is not ours.
        if expires_secs.to_string() != expires {
            return None;
        }
        let thumbprint_bytes: [u8; 32] =
            URL_SAFE_NO_PAD.decode(thumbprint).ok()?.try_into().ok()?;
        Some(Self {
            tenant_text,
            device_text,
            key: ProvenKey {
                tenant: TenantId::try_new(tenant_text).ok()?,
                device: DeviceId::try_new(device_text).ok()?,
                thumbprint: KeyThumbprint::from_bytes(thumbprint_bytes),
            },
            expires_secs,
            tag: URL_SAFE_NO_PAD.decode(tag).ok()?,
        })
    }

    /// The key the value proves at `now`, `None` when it is not one this
    /// layer minted, when `now` is at or past its expiry plus `grace`, or
    /// when it expires later than any proof minted at `now` does, on a node
    /// whose clock is ahead by the allowance.
    fn verify(
        self,
        keys: &KeyCookieKeys,
        now: Timestamp,
        grace: std::time::Duration,
    ) -> Option<ProvenKey> {
        if !mac_holds(
            keys,
            PROOF_DOMAIN,
            &proof_fields(
                self.tenant_text,
                self.device_text,
                &self.key.thumbprint,
                &self.expires_secs.to_be_bytes(),
            ),
            &self.tag,
        ) {
            return None;
        }
        // A proof whose end never comes is at no reading past it, grace or
        // none, and neither is one whose grace is too long to hold: the end
        // of the grace is an end like the proof's own.
        let expires = Until::from_unix_seconds(self.expires_secs)?;
        if let Until::At(expires_at) = expires
            && Until::At(now) >= Until::after(expires_at, grace)
        {
            return None;
        }
        // The longest lifetime any configuration takes, not this one's: a
        // lifetime an operator shortens signs nobody out. A proof minted for
        // all of it by a node whose clock is a little ahead expires that
        // much later, so the difference is allowed for.
        let longest = DeviceKeyConfig::PROOF_TTL_RANGE
            .1
            .saturating_add(DeviceKeyConfig::NODE_CLOCK_ALLOWANCE);
        if too_far_ahead(expires, longest, now) {
            return None;
        }
        Some(self.key)
    }
}

/// Whether `time` lies further ahead of `now` than `span`.
///
/// Nothing this feature dates lies further ahead than the span it is good
/// for, unless the clock that dated it ran ahead and was set back. What was
/// dated then would otherwise be good for as long as the clock was wrong.
/// For what is dated when it is made (a challenge, a login) the span itself
/// is the allowance, so clocks that differ a little, or are corrected by a
/// little, refuse nothing. What is dated by its end is ahead by all of its
/// span from the start, so its caller adds the allowance
/// ([`DeviceKeyConfig::NODE_CLOCK_ALLOWANCE`]) to the span.
pub(crate) fn too_far_ahead(time: Until, span: std::time::Duration, now: Timestamp) -> bool {
    time > Until::after(now, span)
}

/// The key a proof cookie value proves at `now`, `None` when the value is
/// not one this layer minted or `now` is at or past its expiry plus `grace`.
/// One value alone, for the tests and the fuzz targets: a request's
/// cookies are read by [`read_proofs`].
#[cfg(any(test, feature = "testing"))]
pub(crate) fn read_proof(
    keys: &KeyCookieKeys,
    value: &str,
    now: Timestamp,
    grace: std::time::Duration,
) -> Option<ProvenKey> {
    ProofValue::parse(value)?.verify(keys, now, grace)
}

/// Every key the request's proof cookies prove at `now`: the cookies whose
/// name starts with `base` and an underscore.
///
/// `bound` is the tenant and device a session is bound to: the cookie named
/// for them is read before any other, so cookies another page set beside it
/// cannot push its proof out. A value that does not parse as a proof cookie
/// is skipped and costs nothing; at most [`MAX_PROOF_COOKIES`] MACs are
/// checked in all.
pub(crate) fn read_proofs(
    keys: &KeyCookieKeys,
    headers: &axum::http::HeaderMap,
    base: &str,
    bound: Option<(&TenantId, &DeviceId)>,
    now: Timestamp,
    grace: std::time::Duration,
) -> Vec<ProvenKey> {
    let first = bound.map(|(tenant, device)| proof_cookie_digest(tenant, device));
    let is_first = |name: &str| {
        first
            .as_ref()
            .is_some_and(|digest| is_proof_cookie_named(name, base, digest))
    };
    let is_proof = |name: &str| {
        name.strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('_'))
    };
    let named_first = cookie_pairs(headers).filter(|(name, _)| is_first(name));
    let the_others = cookie_pairs(headers).filter(|(name, _)| is_proof(name) && !is_first(name));
    let mut proven = Vec::new();
    let mut checked = 0usize;
    for (_, value) in named_first.chain(the_others) {
        let Some(parsed) = ProofValue::parse(value) else {
            continue;
        };
        if checked == MAX_PROOF_COOKIES {
            break;
        }
        checked += 1;
        if let Some(key) = parsed.verify(keys, now, grace)
            && !proven.contains(&key)
        {
            proven.push(key);
        }
    }
    proven
}

fn offer_fields<'a>(
    session: &'a SessionKey,
    tenant: &'a str,
    device: &'a str,
    expires: &'a [u8; 8],
) -> [&'a [u8]; 4] {
    [
        session.as_bytes(),
        tenant.as_bytes(),
        device.as_bytes(),
        expires,
    ]
}

/// The offer for `device` of `tenant`, made to `session`, good until
/// `expires_at`.
pub(crate) fn mint_offer(
    keys: &KeyCookieKeys,
    session: &SessionKey,
    tenant: &TenantId,
    device: &DeviceId,
    expires_at: Until,
) -> String {
    let expires = expires_at.unix_seconds();
    let tag = mac(
        &keys.current,
        OFFER_DOMAIN,
        &offer_fields(
            session,
            &tenant.to_string(),
            &device.to_string(),
            &expires.to_be_bytes(),
        ),
    );
    format!("v1.{expires}.{}", URL_SAFE_NO_PAD.encode(tag))
}

/// Whether `offer` was made to `session` for `device` of `tenant` and has
/// not expired at `now`.
pub(crate) fn offer_holds(
    keys: &KeyCookieKeys,
    offer: &str,
    session: &SessionKey,
    tenant: &TenantId,
    device: &DeviceId,
    now: Timestamp,
) -> bool {
    if offer.len() > MAX_PROOF_COOKIE_BYTES {
        return false;
    }
    let mut parts = offer.split('.');
    let (Some("v1"), Some(expires), Some(tag), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(expires_secs) = expires.parse::<i64>() else {
        return false;
    };
    if expires_secs.to_string() != expires {
        return false;
    }
    let Ok(tag) = URL_SAFE_NO_PAD.decode(tag) else {
        return false;
    };
    let genuine = mac_holds(
        keys,
        OFFER_DOMAIN,
        &offer_fields(
            session,
            &tenant.to_string(),
            &device.to_string(),
            &expires_secs.to_be_bytes(),
        ),
        &tag,
    );
    genuine
        && Until::from_unix_seconds(expires_secs)
            .is_some_and(|expires_at| Until::At(now) < expires_at)
}

#[cfg(test)]
mod props;
#[cfg(test)]
mod tests;
