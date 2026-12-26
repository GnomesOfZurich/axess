//! Device-key proofs: a signature by a key the client holds, over a challenge
//! the server chose.
//!
//! A device-bound session rests on one statement, "this request comes from
//! the holder of the key registered for this device", and this module is the
//! verifier of it. A proof is a compact JWS signed with `ES256` over a P-256
//! key or with `ES384` over a P-384 key ([`KeyProofShape::algorithms`]). It comes in two shapes that differ only
//! in where the claims sit:
//!
//! | Shape | `typ` | Key | Challenge | What it is for |
//! |---|---|---|---|---|
//! | [`Browser`](KeyProofShape::Browser) | [`browser_draft::PROOF_TYP`] | per [`browser_draft::PROOF_KEY_PLACE`] | [`browser_draft::PROOF_CHALLENGE_CLAIM`] | the browser draft, where the browser signs unprompted |
//! | [`App`](KeyProofShape::App) | `dpop+jwt` | the `jwk` header | `nonce` | RFC 9449, for a client that signs itself |
//!
//! # What is and is not read
//!
//! - **For a proof that answers a challenge, the challenge is the
//!   freshness.** The server minted it and knows its age, and it is accepted
//!   once. No time claim of such a proof is read, so the client's clock
//!   decides nothing, and [`ParsedKeyProof::verify`] and [`verify_key_proof`]
//!   read no clock at all.
//! - **A request proof is the one exception.** A proof in the app shape that
//!   rides on an ordinary request answers no challenge
//!   ([`ParsedKeyProof::verify_request`]): its freshness is its `iat`, the
//!   client's clock, held to a lifetime and a clock allowance against the
//!   `now` the caller passes in, and its `jti`, which the caller records in
//!   a replay store so the proof is accepted once.
//! - **The key is the sender's only at registration.** A registration proof
//!   carries its key ([`ProofKey::Embedded`]) and proves possession of it.
//!   Every later proof is verified under the key the server stored
//!   ([`ProofKey::Stored`]); a key the proof carries is then ignored.
//! - **A request proof under the key it carries stands for nothing yet.**
//!   [`ParsedKeyProof::verify_request_carried`] checks the signature without
//!   a store read and answers a [`CarriedKeyProof`]: proof that the sender
//!   holds some key, which becomes a [`VerifiedRequestProof`] only once
//!   [`CarriedKeyProof::for_key`] or [`CarriedKeyProof::for_thumbprint`] has
//!   compared it with the key held for the device.
//! - **Two curves, one algorithm each.** A client signs `ES384` over P-384,
//!   the curve CNSA 2.0 names, or `ES256` over P-256: an app the one it
//!   chose, a browser one it supports of the two the server offers. The key's curve must be the one the
//!   proof's `alg` signs over, and a stored key of one curve verifies no
//!   proof of the other. No RSA key and no other curve is read: the key is
//!   the client's choice, so each one more would cost the server a parser
//!   for a key a stranger supplies.
//!
//! # Two steps
//!
//! [`parse_key_proof`] checks the structure and yields the challenge the
//! proof answers without verifying anything, so a caller can refuse a proof
//! for a challenge that is gone before it spends a signature verification.
//! [`ParsedKeyProof::verify`] then checks the target and the signature.
//! [`verify_key_proof`] does both, challenge first. A browser-shaped proof
//! names no target in the constants' revision of the draft
//! ([`browser_draft::PROOF_AUDIENCE_CLAIM`] is `None`), so for that shape
//! the target is not compared and the challenge alone binds the proof to its
//! endpoint: the caller makes each challenge single-use and takes a browser
//! proof over it at one endpoint only. An app-shaped proof is held to `htm`
//! and `htu`.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "testing")] {
//! use axess_factors::key_proof::testing::SoftwareKey;
//! use axess_factors::key_proof::{
//!     KeyProofRequest, KeyProofShape, ProofKey, ProofTarget, verify_key_proof,
//! };
//!
//! let key = SoftwareKey::from_seed([7; 32]);
//! let target = ProofTarget { method: "POST", url: "https://app.example/axess/device-key" };
//! let proof = key.sign(KeyProofShape::App, target, "the-challenge", true);
//!
//! let verified = verify_key_proof(KeyProofRequest {
//!     jws: &proof,
//!     shape: KeyProofShape::App,
//!     target,
//!     challenge: "the-challenge",
//!     key: ProofKey::Embedded,
//! })
//! .expect("a proof over the right challenge, by the key it carries");
//! assert_eq!(verified.key, key.public());
//! # }
//! ```

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::time::Duration;
use subtle::ConstantTimeEq;

pub mod browser_draft;
#[cfg(test)]
mod curve_tests;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;

/// Longest proof read, in bytes. A real one (a header with an EC key, three
/// claims, a signature) is under 1 KiB; anything past this is refused before
/// it is split or decoded.
pub const MAX_KEY_PROOF_BYTES: usize = 8 * 1024;

/// The `typ` of a proof in the [`App`](KeyProofShape::App) shape (RFC 9449).
pub const APP_PROOF_TYP: &str = "dpop+jwt";

/// Longest `jti` a request proof may carry, in bytes. A UUID is 36.
pub const MAX_REQUEST_JTI_BYTES: usize = 256;

pub use crate::jwk_ec::{EcCurve, EcPublicKey};

/// Read a public key from a JWK its sender chose: `kty` `EC`, a `crv` of
/// `P-256` or `P-384`, an `x` and a `y` of that curve's length that are a
/// point of the curve, and no private member. The point is checked where the
/// key enters, so a pair of coordinates that is no point of its curve is
/// never stored.
pub fn key_from_jwk(jwk: &serde_json::Value) -> Result<EcPublicKey, KeyProofError> {
    EcPublicKey::from_jwk(jwk).map_err(|_| KeyProofError::Key)
}

/// Which front-end made a proof, and so where its claims sit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyProofShape {
    /// The browser draft; see [`browser_draft`] for its layout.
    Browser,
    /// RFC 9449: `htm`, `htu`, and the challenge in `nonce`.
    App,
}

impl KeyProofShape {
    /// The JWS algorithms a proof in this shape may be signed with, the
    /// stronger first: `ES384` and `ES256` for an app, which signs with a
    /// key it made itself, and [`browser_draft::PROOF_ALGORITHMS`] for a
    /// browser, which picks one of those the server's registration header
    /// offers it ([`browser_draft::registration_header_value`]).
    pub const fn algorithms(self) -> &'static [&'static str] {
        match self {
            Self::App => &["ES384", "ES256"],
            Self::Browser => browser_draft::PROOF_ALGORITHMS,
        }
    }
}

/// The key a proof is verified under.
#[derive(Debug, Clone, Copy)]
pub enum ProofKey<'a> {
    /// The key the proof carries: a registration, which proves possession of
    /// the key it presents.
    Embedded,
    /// The key the server stored for the device: every later proof. A key
    /// the proof carries is not read.
    Stored(&'a EcPublicKey),
}

/// The request a proof must have been made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofTarget<'a> {
    /// The HTTP method, compared exactly. Read in the
    /// [`App`](KeyProofShape::App) shape (`htm`).
    pub method: &'a str,
    /// Scheme, host and path, with no query or fragment: `htu` in the
    /// [`App`](KeyProofShape::App) shape, the audience claim in the
    /// [`Browser`](KeyProofShape::Browser) shape when
    /// [`browser_draft::PROOF_AUDIENCE_CLAIM`] names one. The app shape's
    /// `htu` is compared with it as RFC 9449 section 4.3 says: an exact
    /// repetition always matches, the query and fragment are ignored, and
    /// the scheme's and the host's case, a written default port and the case
    /// of a percent-escape's hex digits do not matter. The browser shape's
    /// audience is compared exactly.
    pub url: &'a str,
}

/// Why a proof was refused. Each variant is one check, and none carries any
/// of the sender's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyProofError {
    /// Longer than [`MAX_KEY_PROOF_BYTES`].
    #[error("the key proof is too large")]
    TooLarge,
    /// Not three base64url segments holding two JSON objects and a signature.
    #[error("the key proof is not a compact JWS of two JSON objects")]
    Malformed,
    /// `alg` is not one of its shape's [`algorithms`](KeyProofShape::algorithms),
    /// or is not the algorithm of the curve of the key it is verified under.
    #[error("the key proof is not signed with ES256 or ES384 over its key's curve")]
    Algorithm,
    /// `typ` is not the one its shape requires.
    #[error("the key proof has the wrong `typ`")]
    Type,
    /// The key it carries is missing, is not a P-256 or P-384 public key, or
    /// holds a private member, or the stored key it is verified under is no
    /// point of its curve.
    #[error("the key proof has no usable P-256 or P-384 public key")]
    Key,
    /// It was made for another method or URL.
    #[error("the key proof was made for another request")]
    Target,
    /// It answers another challenge, or none.
    #[error("the key proof does not answer the challenge")]
    Challenge,
    /// The signature is not the key's.
    #[error("the key proof's signature does not verify")]
    Signature,
    /// A request proof's `iat` is missing or outside the accepted window.
    #[error("the key proof's `iat` is outside the accepted window")]
    Time,
    /// A request proof carries no `jti`, or one longer than
    /// [`MAX_REQUEST_JTI_BYTES`].
    #[error("the key proof carries no usable `jti`")]
    Identifier,
    /// The proof is in a [`KeyProofShape`] the endpoint it was sent to does
    /// not take, whatever its `typ`: a browser-shaped proof sent beside a
    /// device's secret, which names no endpoint.
    #[error("the key proof is in a shape this endpoint does not take")]
    Shape,
}

/// A proof whose structure, algorithm and type hold. Nothing in it is
/// verified yet: the challenge it reports is the sender's claim.
#[derive(Debug, Clone)]
pub struct ParsedKeyProof<'a> {
    signing_input: &'a str,
    signature: &'a str,
    header: serde_json::Value,
    claims: serde_json::Value,
    shape: KeyProofShape,
    /// The curve the proof's `alg` signs over.
    curve: EcCurve,
}

/// Check a proof's size, structure, algorithm and type.
pub fn parse_key_proof(
    jws: &str,
    shape: KeyProofShape,
) -> Result<ParsedKeyProof<'_>, KeyProofError> {
    // A proof is self-signed, so anyone can mint one: the size is bounded
    // before anything is split or decoded.
    if jws.len() > MAX_KEY_PROOF_BYTES {
        return Err(KeyProofError::TooLarge);
    }
    let mut segments = jws.split('.');
    let (Some(head), Some(body), Some(signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Err(KeyProofError::Malformed);
    };
    let header = json_object(head)?;
    let claims = json_object(body)?;
    // No extension is understood, so none may be marked critical (RFC 7515
    // section 4.1.11): a proof that says it must be understood is not.
    if header.get("crit").is_some() {
        return Err(KeyProofError::Malformed);
    }
    let curve = header
        .get("alg")
        .and_then(|v| v.as_str())
        .filter(|alg| shape.algorithms().contains(alg))
        .and_then(EcCurve::from_jws_algorithm)
        .ok_or(KeyProofError::Algorithm)?;
    let typ = match shape {
        KeyProofShape::Browser => browser_draft::PROOF_TYP,
        KeyProofShape::App => APP_PROOF_TYP,
    };
    if header.get("typ").and_then(|v| v.as_str()) != Some(typ) {
        return Err(KeyProofError::Type);
    }
    Ok(ParsedKeyProof {
        signing_input: &jws[..head.len() + 1 + body.len()],
        signature,
        header,
        claims,
        shape,
        curve,
    })
}

/// One segment of a JWS as the JSON object it must hold.
fn json_object(segment: &str) -> Result<serde_json::Value, KeyProofError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| KeyProofError::Malformed)?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| KeyProofError::Malformed)?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(KeyProofError::Malformed)
    }
}

impl ParsedKeyProof<'_> {
    /// The challenge the proof says it answers. Unverified.
    pub fn challenge(&self) -> Option<&str> {
        let claim = match self.shape {
            KeyProofShape::Browser => browser_draft::PROOF_CHALLENGE_CLAIM,
            KeyProofShape::App => "nonce",
        };
        self.claims.get(claim).and_then(|v| v.as_str())
    }

    /// Whether the proof says it answers `challenge`, compared in constant
    /// time. A proof with no challenge answers none.
    pub fn answers(&self, challenge: &str) -> bool {
        self.challenge()
            .is_some_and(|claimed| bool::from(claimed.as_bytes().ct_eq(challenge.as_bytes())))
    }

    /// Check that the proof was made for `target` and signed by `key`.
    ///
    /// The challenge is not compared here: compare it with
    /// [`answers`](Self::answers), before or after, as the caller's order of
    /// refusals needs.
    pub fn verify(
        &self,
        target: ProofTarget<'_>,
        key: ProofKey<'_>,
    ) -> Result<VerifiedKeyProof, KeyProofError> {
        self.check_target(target)?;
        let key = match key {
            ProofKey::Stored(key) => *key,
            ProofKey::Embedded => self.embedded_key()?,
        };
        if !signature_holds(self.signing_input, self.signature, &key, self.curve)? {
            return Err(KeyProofError::Signature);
        }
        Ok(VerifiedKeyProof {
            key,
            thumbprint: key.thumbprint(),
        })
    }

    fn check_target(&self, target: ProofTarget<'_>) -> Result<(), KeyProofError> {
        let claim = |name: &str| self.claims.get(name).and_then(|v| v.as_str());
        let holds = match self.shape {
            KeyProofShape::Browser => {
                audience_holds(browser_draft::PROOF_AUDIENCE_CLAIM, claim, target.url)
            }
            KeyProofShape::App => {
                claim("htm") == Some(target.method)
                    && claim("htu").is_some_and(|htu| crate::htu::htu_names(htu, target.url))
            }
        };
        if holds {
            Ok(())
        } else {
            Err(KeyProofError::Target)
        }
    }

    /// The public key the proof carries, where its shape puts it.
    fn embedded_key(&self) -> Result<EcPublicKey, KeyProofError> {
        let jwk = match self.shape {
            KeyProofShape::App => self.header.get("jwk"),
            KeyProofShape::Browser => match browser_draft::PROOF_KEY_PLACE {
                browser_draft::KeyPlace::Header => self.header.get(browser_draft::PROOF_KEY_MEMBER),
                browser_draft::KeyPlace::Claims => self.claims.get(browser_draft::PROOF_KEY_MEMBER),
            },
        };
        // The key is read on the curve the proof's `alg` signs over: a `crv`
        // naming the other is refused before its coordinates are read, so a
        // proof reaches no parser of a curve its `alg` does not name.
        EcPublicKey::from_jwk_on(jwk.ok_or(KeyProofError::Key)?, self.curve).map_err(|refusal| {
            if matches!(refusal, crate::jwk_ec::JwkRefusal::OtherCurve { .. }) {
                KeyProofError::Algorithm
            } else {
                KeyProofError::Key
            }
        })
    }
}

/// Whether a browser proof names `url` in `audience`, the claim its
/// revision of the draft carries the endpoint in. A revision with no such
/// claim binds the proof to its endpoint by the challenge alone.
fn audience_holds<'c>(
    audience: Option<&str>,
    claim: impl Fn(&str) -> Option<&'c str>,
    url: &str,
) -> bool {
    audience.is_none_or(|name| claim(name) == Some(url))
}

/// Whether `signature` is `key`'s over `signing_input`, made with the
/// algorithm of `curve`, the curve the proof's `alg` names.
fn signature_holds(
    signing_input: &str,
    signature: &str,
    key: &EcPublicKey,
    curve: EcCurve,
) -> Result<bool, KeyProofError> {
    use jsonwebtoken::{Algorithm, DecodingKey};
    // `DecodingKey::from_jwk` joins the coordinates and checks no point, so
    // every key is checked here, as `key_from_jwk` checks one where it
    // enters: a stored pair, which anyone can write into the public fields,
    // that is no point of its curve is a key fault, never a signature that
    // fails.
    if !key.is_on_curve() {
        return Err(KeyProofError::Key);
    }
    // One key, one algorithm: a proof whose `alg` signs over another curve
    // than the key's is not this key's proof.
    if key.curve() != curve {
        return Err(KeyProofError::Algorithm);
    }
    let algorithm = match curve {
        EcCurve::P256 => Algorithm::ES256,
        EcCurve::P384 => Algorithm::ES384,
    };
    let jwk: jsonwebtoken::jwk::Jwk =
        serde_json::from_value(key.to_jwk()).map_err(|_| KeyProofError::Key)?;
    let decoding_key = DecodingKey::from_jwk(&jwk).map_err(|_| KeyProofError::Key)?;
    crate::jwt::verify(
        signature,
        signing_input.as_bytes(),
        &decoding_key,
        algorithm,
    )
    .map_err(|_| KeyProofError::Signature)
}

/// What a proof that rides on an ordinary request is checked against: the
/// request and the time. The key is named apart, by the method that verifies
/// ([`ParsedKeyProof::verify_request`] under a stored key,
/// [`ParsedKeyProof::verify_request_carried`] under the one the proof
/// carries).
#[derive(Debug, Clone, Copy)]
pub struct RequestProofCheck<'a> {
    /// The request the proof must have been made for (`htm`, `htu`).
    pub target: ProofTarget<'a>,
    /// Now, in Unix seconds, from the caller's injected clock.
    pub now_unix: i64,
    /// How long before now the proof's `iat` may lie: the proof's
    /// lifetime. Counted in whole seconds, as `iat` and `now_unix` are, so
    /// a fraction of a second in it changes nothing.
    pub max_age: Duration,
    /// How long after now the proof's `iat` may lie: what the sender's
    /// clock may run ahead by, and no more, since a proof dated ahead is one
    /// made before it is used. Counted in whole seconds, as `max_age` is.
    pub max_ahead: Duration,
}

/// A request proof that verified under the key expected for the device. Its
/// `jti` is the caller's to record, so the same proof is not accepted twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRequestProof {
    /// The key the signature held under: the stored one, or the one the
    /// proof carried once it was compared with the expected key.
    pub key: EcPublicKey,
    /// The thumbprint of that key.
    pub thumbprint: [u8; 32],
    /// The proof's `jti`.
    pub jti: String,
    /// The proof's `iat`, in Unix seconds.
    pub iat: i64,
}

/// A request proof whose signature holds under the key the proof carries
/// ([`ParsedKeyProof::verify_request_carried`]).
///
/// That shows the sender holds the key and nothing about whose key it is:
/// anybody can make a key and sign with it. It becomes a
/// [`VerifiedRequestProof`] only through [`for_key`](Self::for_key) or
/// [`for_thumbprint`](Self::for_thumbprint), which compare its key with the
/// one expected for the device, and it hands out no `jti` before then, so
/// nothing is recorded for a proof by a key that is not the device's.
///
/// It is no verified proof and does not pass for one. The crate's ui test
/// (`tests/carried_key_proof_unverified.rs`) holds this case to its recorded
/// compiler error, which this toolchain's rustdoc does not check:
///
/// ```compile_fail
/// use axess_factors::key_proof::{CarriedKeyProof, VerifiedRequestProof};
///
/// fn trusted(carried: CarriedKeyProof) -> VerifiedRequestProof {
///     carried
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedKeyProof {
    proof: VerifiedRequestProof,
}

impl CarriedKeyProof {
    /// The key the proof carries and its signature holds under.
    pub fn key(&self) -> &EcPublicKey {
        &self.proof.key
    }

    /// The RFC 7638 SHA-256 thumbprint of [`key`](Self::key).
    pub fn thumbprint(&self) -> &[u8; 32] {
        &self.proof.thumbprint
    }

    /// The verified proof, when the key it carries is `expected`; otherwise
    /// [`KeyProofError::Signature`], since the proof is then not signed by
    /// the expected key.
    pub fn for_key(self, expected: &EcPublicKey) -> Result<VerifiedRequestProof, KeyProofError> {
        self.for_thumbprint(&expected.thumbprint())
    }

    /// The verified proof, when the thumbprint of the key it carries is
    /// `expected`, compared in constant time; otherwise
    /// [`KeyProofError::Signature`].
    pub fn for_thumbprint(
        self,
        expected: &[u8; 32],
    ) -> Result<VerifiedRequestProof, KeyProofError> {
        if bool::from(self.proof.thumbprint.ct_eq(expected)) {
            Ok(self.proof)
        } else {
            Err(KeyProofError::Signature)
        }
    }
}

/// The whole seconds of a span, the largest count for one past it.
fn whole_seconds(span: Duration) -> i64 {
    i64::try_from(span.as_secs()).unwrap_or(i64::MAX)
}

impl ParsedKeyProof<'_> {
    /// Verify a proof in the [`App`](KeyProofShape::App) shape that rides on
    /// an ordinary request rather than answering a challenge: RFC 9449's
    /// `htm` and `htu`, an `iat` no more than `max_age` before now and
    /// no more than `max_ahead` after it, a `jti` of at most
    /// [`MAX_REQUEST_JTI_BYTES`], and the signature under `key`, the key the
    /// server stored for the device. A key the proof carries is not read.
    ///
    /// Freshness here comes from the `iat` and the single use of the `jti`,
    /// so the caller must record the returned `jti` in a replay store for
    /// the whole span over which the proof is accepted (`max_age` plus
    /// `max_ahead`), and refuse one it already holds.
    pub fn verify_request(
        &self,
        check: RequestProofCheck<'_>,
        key: &EcPublicKey,
    ) -> Result<VerifiedRequestProof, KeyProofError> {
        let (jti, iat) = self.request_claims(check)?;
        self.signed_request(*key, jti, iat)
    }

    /// The checks of [`verify_request`](Self::verify_request), with the
    /// signature under the key the proof carries in its `jwk` header, which
    /// costs the server no read.
    ///
    /// That shows only that the sender holds the key it presents, so the
    /// answer is a [`CarriedKeyProof`]: compare its key with the one held for
    /// the device ([`CarriedKeyProof::for_key`] or
    /// [`CarriedKeyProof::for_thumbprint`]) before the proof stands and its
    /// `jti` is recorded.
    pub fn verify_request_carried(
        &self,
        check: RequestProofCheck<'_>,
    ) -> Result<CarriedKeyProof, KeyProofError> {
        let (jti, iat) = self.request_claims(check)?;
        let key = self.embedded_key()?;
        self.signed_request(key, jti, iat)
            .map(|proof| CarriedKeyProof { proof })
    }

    /// A request proof's shape, target, `iat` and `jti`, checked against
    /// `check`: the `jti` and the `iat` when they hold.
    fn request_claims(&self, check: RequestProofCheck<'_>) -> Result<(&str, i64), KeyProofError> {
        if self.shape != KeyProofShape::App {
            return Err(KeyProofError::Type);
        }
        self.check_target(check.target)?;
        let iat = self
            .claims
            .get("iat")
            .and_then(|v| v.as_i64())
            .ok_or(KeyProofError::Time)?;
        // A whole count of seconds is within a span exactly when it is
        // within the span's whole seconds.
        let (max_age, max_ahead) = (whole_seconds(check.max_age), whole_seconds(check.max_ahead));
        let within = check.now_unix.checked_sub(iat).is_some_and(|age| {
            age <= max_age && age.checked_neg().is_some_and(|ahead| ahead <= max_ahead)
        });
        if !within {
            return Err(KeyProofError::Time);
        }
        let jti = self
            .claims
            .get("jti")
            .and_then(|v| v.as_str())
            .filter(|jti| !jti.is_empty() && jti.len() <= MAX_REQUEST_JTI_BYTES)
            .ok_or(KeyProofError::Identifier)?;
        Ok((jti, iat))
    }

    /// The request proof, when its signature is `key`'s.
    fn signed_request(
        &self,
        key: EcPublicKey,
        jti: &str,
        iat: i64,
    ) -> Result<VerifiedRequestProof, KeyProofError> {
        if !signature_holds(self.signing_input, self.signature, &key, self.curve)? {
            return Err(KeyProofError::Signature);
        }
        Ok(VerifiedRequestProof {
            key,
            thumbprint: key.thumbprint(),
            jti: jti.to_owned(),
            iat,
        })
    }
}

/// Everything [`verify_key_proof`] needs.
#[derive(Debug, Clone, Copy)]
pub struct KeyProofRequest<'a> {
    /// The proof, a compact JWS.
    pub jws: &'a str,
    /// The front-end that sent it.
    pub shape: KeyProofShape,
    /// The request it must have been made for.
    pub target: ProofTarget<'a>,
    /// The challenge it must answer.
    pub challenge: &'a str,
    /// The key it is verified under.
    pub key: ProofKey<'a>,
}

/// A proof that verified: the key that signed it and that key's thumbprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedKeyProof {
    /// The key the signature is by: the stored one, or at a registration the
    /// one the proof carried.
    pub key: EcPublicKey,
    /// The key's RFC 7638 SHA-256 thumbprint.
    pub thumbprint: [u8; 32],
}

/// Verify a proof: structure, then the challenge, then the target and the
/// signature. Reads no clock.
///
/// A [`Browser`](KeyProofShape::Browser) proof names no target
/// ([`browser_draft::PROOF_AUDIENCE_CLAIM`] is `None`), so the challenge is
/// all that binds it to an endpoint. The caller must make each challenge
/// single-use, and accept a browser proof over it at one endpoint only: a
/// challenge taken at two places lets a proof made for one be spent at the
/// other.
pub fn verify_key_proof(request: KeyProofRequest<'_>) -> Result<VerifiedKeyProof, KeyProofError> {
    let parsed = parse_key_proof(request.jws, request.shape)?;
    if !parsed.answers(request.challenge) {
        return Err(KeyProofError::Challenge);
    }
    parsed.verify(request.target, request.key)
}
