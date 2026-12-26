//! Device keys: the values a device-bound session is made of.
//!
//! A device key is a key pair the client generates where the private half
//! can be used and cannot be read: P-384 or P-256, from a browser or from
//! an app. The server keeps the public half, with its curve, on the device
//! row, and from then on serves a bound session, and counts the
//! device as proven, only for a request that proves the key: by a
//! short-lived proof cookie minted against a signature by that key, or by a
//! request proof signed by it. The design, the threat it
//! answers and what it does not answer are in
//! `docs/sessions/device-bound-sessions.md`.
//!
//! The types here are plain values and are compiled whatever the features,
//! so a stored device row and a stored session have one shape in every
//! build. The service that registers and proves keys, the proof cookie and
//! the routes are behind the `device-keys` feature.

// Every request that carries a proof cookie, a key proof or a device's
// identifier reaches this code, so none of it may panic: an `unwrap`, an
// `expect` or a `panic!` outside the tests is refused when the code is
// linted.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::session::data::AuthState;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

#[cfg(feature = "device-keys")]
mod config;
#[cfg(feature = "device-keys")]
pub(crate) mod cookie;
#[cfg(feature = "device-keys")]
pub(crate) mod erased;
#[cfg(feature = "device-keys")]
mod service;

#[cfg(feature = "device-keys")]
pub use config::{DeviceKeyConfig, DeviceKeyConfigError, KeyOrigin, RequestHead};
#[cfg(feature = "device-keys")]
pub use service::{
    DeviceKeyError, DeviceKeyService, KeyProof, MAX_REQUEST_PROOF_AGE, ProvedKey,
    REQUEST_PROOF_CLOCK_ALLOWANCE, RegisteredKey, RequestProof, RequestProofSender,
};

/// What the session layer does about device keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyBindingPolicy {
    /// Nothing: no key is offered, the two key paths are not answered, a
    /// bound session is served without proof and a device is proven by its
    /// token, as before device keys existed. What is stored stays stored,
    /// so switching back resumes where it stopped. The operator's switch for
    /// a fault in a browser's implementation; a client cannot reach it.
    Off,
    /// Offer a key to every client and hold every session and device that
    /// has one to it. A client that registers none keeps a bearer session.
    #[default]
    Prefer,
    /// As [`Prefer`](Self::Prefer), and a signed-in session that is not bound
    /// ends once the registration window has passed since its login. A
    /// session in a step-up is held to the same window, which the step-up
    /// neither pauses nor restarts. The session layer ends it as it ends
    /// every session it ends by itself: the layer's audit sink records it
    /// (reason `key_binding_required`) before its row is removed. For a fleet
    /// of managed clients: a browser with no support cannot stay signed in.
    Require,
}

/// Thirty-two bytes stored as 64 hex characters, as a device's fingerprint
/// hash is.
mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&axess_rng::hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let mut out = [0u8; 32];
        axess_rng::hex::decode_to_slice(&text, &mut out)
            .map_err(|_| serde::de::Error::custom("expected 64 hex characters"))?;
        Ok(out)
    }
}

/// The RFC 7638 SHA-256 thumbprint of a device key: the key's name.
///
/// Not a secret. Two thumbprints are compared in constant time all the same
/// ([`matches`](Self::matches)), because one side of the comparison is
/// usually a value a client sent.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyThumbprint(#[serde(with = "hex32")] [u8; 32]);

impl KeyThumbprint {
    /// Wrap the 32 bytes of a thumbprint.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The unpadded base64url text, as a `cnf.jkt` claim spells it.
    pub fn to_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// Whether the two are the same thumbprint, in constant time.
    pub fn matches(&self, other: &KeyThumbprint) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl std::fmt::Debug for KeyThumbprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyThumbprint({})", self.to_text())
    }
}

/// A device's public key as its row stores it: the two affine coordinates,
/// big-endian, of a point on P-256 or P-384.
///
/// Stored as `crv` (`P-256` or `P-384`) and the coordinates `x` and `y` in
/// hex. A row written by 0.20, when every device key was P-256, holds `x`
/// and `y` alone. Such a row is refused with an error that says so, and the
/// device store's `reseal_earlier_rows` names the curve in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DevicePublicKey {
    /// A P-256 key, whose proofs are signed with `ES256`.
    P256 {
        /// The x coordinate, big-endian.
        x: [u8; 32],
        /// The y coordinate, big-endian.
        y: [u8; 32],
    },
    /// A P-384 key, whose proofs are signed with `ES384`.
    P384 {
        /// The x coordinate, big-endian.
        x: [u8; 48],
        /// The y coordinate, big-endian.
        y: [u8; 48],
    },
}

/// The row form of a [`DevicePublicKey`] as it is written.
#[derive(Serialize)]
struct StoredKeyOut {
    crv: &'static str,
    x: String,
    y: String,
}

/// The row form of a [`DevicePublicKey`] as it is read: `crv` is absent from
/// a row 0.20 wrote, which is refused by name rather than as a missing field.
#[derive(Deserialize)]
struct StoredKeyIn {
    #[serde(default)]
    crv: Option<String>,
    x: String,
    y: String,
}

impl Serialize for DevicePublicKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let (crv, x, y): (_, &[u8], &[u8]) = match self {
            Self::P256 { x, y } => ("P-256", x, y),
            Self::P384 { x, y } => ("P-384", x, y),
        };
        StoredKeyOut {
            crv,
            x: axess_rng::hex::encode(x),
            y: axess_rng::hex::encode(y),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for DevicePublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        fn coordinate<E: serde::de::Error, const N: usize>(text: &str) -> Result<[u8; N], E> {
            let mut out = [0u8; N];
            axess_rng::hex::decode_to_slice(text, &mut out)
                .map_err(|_| E::custom(format_args!("expected {} hex characters", 2 * N)))?;
            Ok(out)
        }
        let row = StoredKeyIn::deserialize(d)?;
        match row.crv.as_deref() {
            None => Err(serde::de::Error::custom(
                "a stored device key names no curve, as 0.20 wrote it: run the device store's \
                 `reseal_earlier_rows`, or give a key the application stored itself a `crv` of \
                 `P-256`",
            )),
            Some("P-256") => Ok(Self::P256 {
                x: coordinate(&row.x)?,
                y: coordinate(&row.y)?,
            }),
            Some("P-384") => Ok(Self::P384 {
                x: coordinate(&row.x)?,
                y: coordinate(&row.y)?,
            }),
            Some(_) => Err(serde::de::Error::custom(
                "a device key's `crv` must be `P-256` or `P-384`",
            )),
        }
    }
}

#[cfg(feature = "device-keys")]
impl From<axess_factors::key_proof::EcPublicKey> for DevicePublicKey {
    fn from(key: axess_factors::key_proof::EcPublicKey) -> Self {
        use axess_factors::key_proof::EcPublicKey;
        match key {
            EcPublicKey::P256 { x, y } => Self::P256 { x, y },
            EcPublicKey::P384 { x, y } => Self::P384 { x, y },
        }
    }
}

#[cfg(feature = "device-keys")]
impl From<DevicePublicKey> for axess_factors::key_proof::EcPublicKey {
    fn from(key: DevicePublicKey) -> Self {
        match key {
            DevicePublicKey::P256 { x, y } => Self::P256 { x, y },
            DevicePublicKey::P384 { x, y } => Self::P384 { x, y },
        }
    }
}

/// Which front-end registered a key, and so which shape its proofs have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyProofShape {
    /// A browser that implements the Device Bound Session Credentials draft.
    Browser,
    /// A client that signs RFC 9449 proofs itself.
    App,
}

/// Why a browser says it sent a request without refreshing the session's
/// proof first ([`MissingKeyProof::refresh_skipped`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefreshSkipped {
    /// It could not reach the refresh path.
    Unreachable,
    /// The refresh path answered with a fault of the server's, such as the
    /// 503 it gives while the device store does not answer.
    ServerError,
    /// It had signed as often as it allows a site, and signs again once some
    /// minutes have passed. A proof lifetime
    /// (`DeviceKeyConfig::with_proof_ttl`) that is too short brings it about.
    QuotaExceeded,
}

impl RefreshSkipped {
    /// A stable snake_case name for use as a label value: the token of the
    /// draft.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::ServerError => "server_error",
            Self::QuotaExceeded => "quota_exceeded",
        }
    }
}

#[cfg(feature = "device-keys")]
impl From<axess_factors::key_proof::browser_draft::SkipReason> for RefreshSkipped {
    fn from(reason: axess_factors::key_proof::browser_draft::SkipReason) -> Self {
        use axess_factors::key_proof::browser_draft::SkipReason;
        match reason {
            SkipReason::Unreachable => Self::Unreachable,
            SkipReason::ServerError => Self::ServerError,
            SkipReason::QuotaExceeded => Self::QuotaExceeded,
        }
    }
}

/// The request presented the cookie of a session bound to a device key and
/// no proof of the key, so it runs as a guest
/// ([`ReadOnlySession::missing_key_proof`](crate::session::extractor::ReadOnlySession::missing_key_proof)).
///
/// Three callers look like this: the session's own browser, whose proof ran
/// out and was not refreshed; a browser whose device was revoked or lost its
/// key; and whoever copied the cookie. With a
/// [`refresh_skipped`](Self::refresh_skipped) the caller says it is the
/// first, and a page that asks to try again serves it better than a login
/// page. Without one, a sign-in is the way on, and a link to the same
/// address helps a browser that came from another site, which refreshes only
/// for a request of the application's own. Nothing here proves which caller
/// it is, so it is never a reason to serve what a guest is not served.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MissingKeyProof {
    refresh_skipped: Option<RefreshSkipped>,
}

impl MissingKeyProof {
    #[cfg(feature = "device-keys")]
    pub(crate) fn new(refresh_skipped: Option<RefreshSkipped>) -> Self {
        Self { refresh_skipped }
    }

    /// Why the browser says it did not refresh first, when the request
    /// says so for this session. A claim of the caller's: any client can
    /// send the header.
    pub fn refresh_skipped(self) -> Option<RefreshSkipped> {
        self.refresh_skipped
    }
}

/// A challenge a device key signs: 32 bytes from the injected RNG, accepted
/// once.
///
/// It is unpredictable before it is issued and worthless without the key, so
/// a stored one is no secret; `Debug` still prints none of it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyChallenge(#[serde(with = "hex32")] [u8; 32]);

impl KeyChallenge {
    /// Draw a challenge from `rng`.
    pub fn mint(rng: &dyn axess_rng::SecureRng) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Wrap 32 bytes, for a store that kept them.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The text a client is handed and signs: unpadded base64url.
    pub fn to_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl std::fmt::Debug for KeyChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyChallenge(***)")
    }
}

/// How a request proved its device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceProof {
    /// By the secret token on the device cookie, or by being the request the
    /// device was created on. A bearer proof: whoever copied the cookie
    /// store holds it too.
    Token,
    /// By a proof of the device's key that the session layer verified: a
    /// proof cookie minted against a signature of the key, or a request
    /// proof signed by it. The thumbprint names the key.
    Key(KeyThumbprint),
}

/// The device key a request proved: what its proof cookie or its request
/// proof, verified by the session layer, says. It is the request's own
/// answer and is never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenKey {
    /// The tenant the device belongs to.
    pub tenant: TenantId,
    /// The device.
    pub device: DeviceId,
    /// The key the proof was made with.
    pub thumbprint: KeyThumbprint,
}

/// What a session layer that enforces device keys verified of one request,
/// left for the device resolution of the same request: the keys the request
/// proved, if any.
///
/// Its presence is what turns enforcement on. With it, a device that has a
/// key is proven only by that key, and its token alone proves nothing. A
/// layer with no key service, or one whose policy is off, leaves none, and a
/// device is proven by its token.
///
/// Only the session layer makes one, and it stays inside axess: what it
/// holds is what the layer verified, so nothing else can say a request
/// proved a key. A device resolution reads it through the request's
/// [`ResolveContext::keys`](crate::device::ResolveContext::keys).
#[cfg(feature = "device-keys")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyCheck {
    /// The keys the request proved: one per device registered in the
    /// browser profile whose proof it carried, usually one or none.
    proven: Vec<ProvenKey>,
}

/// Whether device keys are enforced for a request and what the request
/// proved: what a device resolution is held to
/// ([`DeviceRequest::keys`](crate::device::DeviceRequest)).
///
/// [`ResolveContext::keys`](crate::device::ResolveContext::keys) answers it
/// from what the session layer verified, and nothing else makes one with
/// enforcement on outside a test, so a resolver cannot leave enforcement out
/// or claim a proof the layer did not verify: under an enforcing layer a
/// device that has a key is proven only by that key, whichever resolver
/// asks.
#[cfg(feature = "device")]
#[derive(Debug, Clone, Copy)]
pub struct KeyEnforcement<'a>(Option<&'a [ProvenKey]>);

#[cfg(feature = "device")]
impl<'a> KeyEnforcement<'a> {
    /// Enforcement with `proven`, the keys the request proved, or none
    /// where the layer enforces no keys.
    pub(crate) fn from_proven(proven: Option<&'a [ProvenKey]>) -> Self {
        Self(proven)
    }

    /// The keys the request proved, `None` where keys are not enforced.
    pub(crate) fn proven(self) -> Option<&'a [ProvenKey]> {
        self.0
    }

    /// The key the request proved for `device` of `tenant`, if keys are
    /// enforced and it proved one.
    pub(crate) fn for_device(self, tenant: &TenantId, device: &DeviceId) -> Option<&'a ProvenKey> {
        self.0?
            .iter()
            .find(|proven| proven.tenant == *tenant && proven.device == *device)
    }

    /// The proven key that names `device` and has `thumbprint`, with the
    /// tenant its proof was made for.
    pub(crate) fn key_of(self, device: &DeviceId, thumbprint: &KeyThumbprint) -> Option<ProvenKey> {
        self.0?
            .iter()
            .find(|proven| proven.device == *device && proven.thumbprint.matches(thumbprint))
            .copied()
    }

    /// No enforcement, for a test that resolves a device with no request.
    /// A test that enforces keys builds a
    /// [`ResolveContext`](crate::device::ResolveContext) with the keys the
    /// request proved (`ResolveContext::with_proven_keys`) and reads its
    /// [`keys`](crate::device::ResolveContext::keys). Not available in a
    /// production build.
    #[cfg(any(test, feature = "testing"))]
    pub fn none_for_tests() -> Self {
        Self(None)
    }
}

#[cfg(feature = "device-keys")]
impl KeyCheck {
    /// What the layer verified of one request.
    pub(crate) fn new(proven: Vec<ProvenKey>) -> Self {
        Self { proven }
    }

    /// The keys the request proved.
    pub(crate) fn proven(&self) -> &[ProvenKey] {
        &self.proven
    }
}

/// Marks a request the session layer admitted to one of the two device-key
/// paths. Such a request is authenticated by a signature over a challenge
/// the server chose, which no other site can make a browser produce, so the
/// CSRF layer lets it through without a token. Only the session layer can
/// place it.
#[cfg(feature = "device-keys")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct SignedKeyRequest;

/// The binding of a session to a device key: which device, which key, for
/// whom, and since when. Stored on the session row.
///
/// A binding is made for one person, the owner of the device: the
/// administrator while the session is an impersonation, else the
/// signed-in user. It is in force only while that person is the one at the
/// browser of the session ([`in_force_for`](Self::in_force_for)); a binding
/// that is not in force binds nothing, and the session layer drops it from
/// the row at the next write. While it is in force, the session is served
/// only to a request that proves exactly this tenant, device and key, by a
/// valid proof cookie or a request proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionKeyBinding {
    /// The person the device belongs to, for whom the binding was made: the
    /// administrator of an impersonation, else the signed-in user.
    pub owner: UserId,
    /// The tenant the device belongs to.
    pub tenant_id: TenantId,
    /// The device.
    pub device_id: DeviceId,
    /// The device's key.
    pub thumbprint: KeyThumbprint,
    /// When the session was bound, from the injected clock.
    pub bound_at: axess_clock::Timestamp,
}

impl SessionKeyBinding {
    /// Whether this binding holds for a session in `state`: the session is
    /// signed in (authenticated, or in a step-up of that session) and the
    /// person at its browser is the one the binding was made for.
    ///
    /// Only the owner is compared, not the tenant. `tenant_id` is the
    /// tenant the device belongs to, and a user belongs to one tenant, so
    /// the same owner means the same device tenant. An administrator who
    /// impersonates a user of another tenant is still the person at the
    /// browser, with their own device and key, and the binding holds.
    pub fn in_force_for(&self, state: &AuthState) -> bool {
        state.person_at_browser() == Some(self.owner)
    }

    /// Whether `proven` is the key this session is bound to.
    pub fn is_met_by(&self, proven: &ProvenKey) -> bool {
        self.tenant_id == proven.tenant
            && self.device_id == proven.device
            && self.thumbprint.matches(&proven.thumbprint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stored_forms_round_trip_as_hex_strings() {
        let thumbprint = KeyThumbprint::from_bytes([0xab; 32]);
        let json = serde_json::to_string(&thumbprint).unwrap();
        assert_eq!(json, format!("\"{}\"", "ab".repeat(32)));
        assert_eq!(
            serde_json::from_str::<KeyThumbprint>(&json).unwrap(),
            thumbprint
        );

        let key = DevicePublicKey::P256 {
            x: [1; 32],
            y: [2; 32],
        };
        let json = serde_json::to_value(key).unwrap();
        assert_eq!(json["crv"], "P-256");
        assert_eq!(json["x"], "01".repeat(32));
        assert_eq!(json["y"], "02".repeat(32));
        assert_eq!(
            serde_json::from_value::<DevicePublicKey>(json).unwrap(),
            key
        );
        let key = DevicePublicKey::P384 {
            x: [3; 48],
            y: [4; 48],
        };
        let json = serde_json::to_value(key).unwrap();
        assert_eq!(json["crv"], "P-384");
        assert_eq!(json["x"], "03".repeat(48));
        assert_eq!(
            serde_json::from_value::<DevicePublicKey>(json).unwrap(),
            key
        );

        let challenge = KeyChallenge::from_bytes([3; 32]);
        let json = serde_json::to_string(&challenge).unwrap();
        assert_eq!(
            serde_json::from_str::<KeyChallenge>(&json).unwrap(),
            challenge
        );
        assert_eq!(
            serde_json::to_string(&KeyProofShape::Browser).unwrap(),
            "\"browser\""
        );
        assert!(serde_json::from_str::<KeyThumbprint>("\"abcd\"").is_err());
    }

    #[test]
    fn a_challenge_comes_from_the_injected_rng_and_prints_nothing() {
        let rng = crate::testing::mock_random::MockRng::new(11);
        let first = KeyChallenge::mint(&rng);
        let second = KeyChallenge::mint(&rng);
        assert_ne!(first, second);
        assert_eq!(
            first,
            KeyChallenge::mint(&crate::testing::mock_random::MockRng::new(11))
        );
        assert_eq!(format!("{first:?}"), "KeyChallenge(***)");
        assert_eq!(first.to_text().len(), 43);
    }

    #[test]
    fn a_thumbprint_prints_and_hands_back_its_own_bytes() {
        let thumbprint = KeyThumbprint::from_bytes([0xff; 32]);
        assert_eq!(thumbprint.as_bytes(), &[0xff; 32]);
        let text = format!("{}8", "_".repeat(42));
        assert_eq!(thumbprint.to_text(), text);
        assert_eq!(format!("{thumbprint:?}"), format!("KeyThumbprint({text})"));
    }

    #[cfg(feature = "device")]
    #[test]
    fn a_key_check_answers_only_for_its_own_tenant_and_device() {
        let tenant = crate::authn::ids::testing::tenant("t");
        let device = crate::authn::ids::testing::device("d");
        let proven = ProvenKey {
            tenant,
            device,
            thumbprint: KeyThumbprint::from_bytes([5; 32]),
        };
        let proven_keys = [proven];
        let check = KeyEnforcement::from_proven(Some(&proven_keys));
        assert_eq!(check.for_device(&tenant, &device), Some(&proven));
        let other_tenant = crate::authn::ids::testing::tenant("other");
        let other_device = crate::authn::ids::testing::device("other");
        assert_eq!(check.for_device(&other_tenant, &device), None);
        assert_eq!(check.for_device(&tenant, &other_device), None);
        let thumbprint = proven.thumbprint;
        assert_eq!(check.key_of(&device, &thumbprint), Some(proven));
        assert_eq!(check.key_of(&other_device, &thumbprint), None);
        let other_key = KeyThumbprint::from_bytes([6; 32]);
        assert_eq!(check.key_of(&device, &other_key), None);
        assert_eq!(
            KeyEnforcement::from_proven(Some(&[])).for_device(&tenant, &device),
            None
        );
        assert_eq!(
            KeyEnforcement::from_proven(None).for_device(&tenant, &device),
            None
        );
    }

    /// The names are label values a dashboard selects on.
    #[test]
    fn a_skipped_refresh_is_named_by_the_drafts_token() {
        for (reason, name) in [
            (RefreshSkipped::Unreachable, "unreachable"),
            (RefreshSkipped::ServerError, "server_error"),
            (RefreshSkipped::QuotaExceeded, "quota_exceeded"),
        ] {
            assert_eq!(reason.as_str(), name);
        }
    }

    #[test]
    fn a_binding_is_met_only_by_its_own_tenant_device_and_key() {
        let tenant = crate::authn::ids::testing::tenant("t");
        let device = crate::authn::ids::testing::device("d");
        let binding = SessionKeyBinding {
            owner: crate::authn::ids::testing::user("u"),
            tenant_id: tenant,
            device_id: device,
            thumbprint: KeyThumbprint::from_bytes([5; 32]),
            bound_at: axess_clock::testing::MockClock::reference_time(),
        };
        let proven = ProvenKey {
            tenant,
            device,
            thumbprint: KeyThumbprint::from_bytes([5; 32]),
        };
        assert!(binding.is_met_by(&proven));
        assert!(!binding.is_met_by(&ProvenKey {
            tenant: crate::authn::ids::testing::tenant("other"),
            ..proven
        }));
        assert!(!binding.is_met_by(&ProvenKey {
            device: crate::authn::ids::testing::device("other"),
            ..proven
        }));
        assert!(!binding.is_met_by(&ProvenKey {
            thumbprint: KeyThumbprint::from_bytes([6; 32]),
            ..proven
        }));
    }

    /// The proven key of a device is found by the device and the key
    /// together: a key registered on two devices, or two keys proven for one
    /// device, never answers for the other.
    #[cfg(feature = "device")]
    #[test]
    fn a_proven_key_is_found_by_its_device_and_its_thumbprint_together() {
        let tenant = crate::authn::ids::testing::tenant("t");
        let first = crate::authn::ids::testing::device("first");
        let second = crate::authn::ids::testing::device("second");
        let shared = KeyThumbprint::from_bytes([5; 32]);
        let other = KeyThumbprint::from_bytes([6; 32]);
        let key = |device, thumbprint| ProvenKey {
            tenant,
            device,
            thumbprint,
        };
        let proven = [key(first, shared), key(second, other), key(second, shared)];
        let check = KeyEnforcement::from_proven(Some(&proven));
        assert_eq!(check.key_of(&second, &shared), Some(proven[2]));
        assert_eq!(check.key_of(&first, &shared), Some(proven[0]));
        assert_eq!(check.key_of(&first, &other), None);
    }
}
