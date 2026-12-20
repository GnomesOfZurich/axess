//! An EC public key on P-256 or P-384, given as a JWK by whoever sent it.
//!
//! Two verifiers read a key the sender chose: the DPoP proof verifier and the
//! device-key proof verifier. Both hold it to the same rules before a key is
//! built from it, and both name it by the same RFC 7638 thumbprint, so the
//! rules live here once. [`EcPublicKey`] is the key: its curve travels with
//! its coordinates, so a key is never read under another curve's rules.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

/// Members of a JWK that hold private key material (RFC 7517 §4, RFC 7518
/// §6): an EC or OKP `d`, the RSA `p`, `q`, `dp`, `dq`, `qi` and `oth`, and a
/// symmetric `k`. A key that travels in a proof is public.
const PRIVATE_JWK_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// A NIST curve a proof key may sit on, with the one JWS algorithm that
/// signs over it (RFC 7518 §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcCurve {
    /// P-256, signed with `ES256`.
    P256,
    /// P-384, signed with `ES384`.
    P384,
}

impl EcCurve {
    /// The curve's name in a JWK's `crv` member: `P-256` or `P-384`.
    pub const fn jwk_name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        }
    }

    /// The JWS algorithm that signs over the curve: `ES256` or `ES384`.
    pub const fn jws_algorithm(self) -> &'static str {
        match self {
            Self::P256 => "ES256",
            Self::P384 => "ES384",
        }
    }

    /// The curve a JWK's `crv` names, or `None` for any other text.
    pub fn from_jwk_name(name: &str) -> Option<Self> {
        match name {
            "P-256" => Some(Self::P256),
            "P-384" => Some(Self::P384),
            _ => None,
        }
    }

    /// The curve the JWS algorithm `alg` signs over, or `None` for any
    /// other algorithm.
    pub fn from_jws_algorithm(alg: &str) -> Option<Self> {
        match alg {
            "ES256" => Some(Self::P256),
            "ES384" => Some(Self::P384),
            _ => None,
        }
    }

    /// The length of one coordinate in bytes: 32 or 48.
    pub const fn coordinate_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }
}

/// An EC public key as its two affine coordinates, big-endian, on the curve
/// its variant names.
///
/// Built from a JWK only when the JWK names `EC` and a curve of
/// [`EcCurve`], holds an `x` and a `y` of that curve's length that are a
/// point of the curve, and carries no private member. The variants' fields
/// are public, so a key read back from storage can hold any pair: a verifier
/// refuses a pair that is no point of its curve before it checks a signature
/// with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcPublicKey {
    /// A P-256 key.
    P256 {
        /// The x coordinate.
        x: [u8; 32],
        /// The y coordinate.
        y: [u8; 32],
    },
    /// A P-384 key.
    P384 {
        /// The x coordinate.
        x: [u8; 48],
        /// The y coordinate.
        y: [u8; 48],
    },
}

impl EcPublicKey {
    /// The key on `curve` with the coordinates `x` and `y`, or `None` when
    /// either is not that curve's length or the pair is no point of the
    /// curve.
    pub fn from_coordinates(curve: EcCurve, x: &[u8], y: &[u8]) -> Option<Self> {
        let key = match curve {
            EcCurve::P256 => Self::P256 {
                x: x.try_into().ok()?,
                y: y.try_into().ok()?,
            },
            EcCurve::P384 => Self::P384 {
                x: x.try_into().ok()?,
                y: y.try_into().ok()?,
            },
        };
        key.is_on_curve().then_some(key)
    }

    /// The curve the key is on.
    pub const fn curve(&self) -> EcCurve {
        match self {
            Self::P256 { .. } => EcCurve::P256,
            Self::P384 { .. } => EcCurve::P384,
        }
    }

    /// The x coordinate, big-endian.
    pub fn x(&self) -> &[u8] {
        match self {
            Self::P256 { x, .. } => x,
            Self::P384 { x, .. } => x,
        }
    }

    /// The y coordinate, big-endian.
    pub fn y(&self) -> &[u8] {
        match self {
            Self::P256 { y, .. } => y,
            Self::P384 { y, .. } => y,
        }
    }

    /// Whether the coordinates are a point of the key's curve. A key built
    /// from a JWK always is; one assembled from stored fields may not be.
    pub fn is_on_curve(&self) -> bool {
        let mut sec1 = Vec::with_capacity(1 + 2 * self.curve().coordinate_len());
        sec1.push(0x04);
        sec1.extend_from_slice(self.x());
        sec1.extend_from_slice(self.y());
        match self.curve() {
            EcCurve::P256 => p256::PublicKey::from_sec1_bytes(&sec1).is_ok(),
            EcCurve::P384 => p384::PublicKey::from_sec1_bytes(&sec1).is_ok(),
        }
    }

    /// The key as a public JWK with exactly `crv`, `kty`, `x` and `y`.
    pub fn to_jwk(&self) -> serde_json::Value {
        let mut members = serde_json::Map::new();
        members.insert("crv".to_string(), self.curve().jwk_name().into());
        members.insert("kty".to_string(), "EC".into());
        members.insert("x".to_string(), URL_SAFE_NO_PAD.encode(self.x()).into());
        members.insert("y".to_string(), URL_SAFE_NO_PAD.encode(self.y()).into());
        serde_json::Value::Object(members)
    }

    /// The RFC 7638 JWK thumbprint of the key: the SHA-256 of its required
    /// members, `crv`, `kty`, `x` and `y` in that order, as compact JSON.
    pub fn thumbprint(&self) -> [u8; 32] {
        // RFC 7638 fixes the member order, so the text is written out rather
        // than left to a map's ordering: with `serde_json`'s `preserve_order`
        // on somewhere in the build, a map keeps the order it was filled in.
        // The curve name and the coordinates need no JSON escaping.
        let canonical = format!(
            r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
            self.curve().jwk_name(),
            URL_SAFE_NO_PAD.encode(self.x()),
            URL_SAFE_NO_PAD.encode(self.y())
        );
        Sha256::digest(canonical.as_bytes()).into()
    }

    /// [`thumbprint`](Self::thumbprint) as the unpadded base64url text a
    /// `cnf.jkt` claim carries.
    pub fn thumbprint_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.thumbprint())
    }

    /// Read a public key from a JWK its sender chose: no private member,
    /// `kty` `EC`, a `crv` of [`EcCurve`], `x` and `y` base64url without
    /// padding of the curve's length, and a point of the curve. Only the
    /// device-key reader, which names no `alg`, reads a key of either curve.
    #[cfg(any(feature = "key-proof", test))]
    pub(crate) fn from_jwk(jwk: &serde_json::Value) -> Result<Self, JwkRefusal> {
        Self::read_jwk(jwk, None)
    }

    /// Read a public key as `from_jwk` does, for a key that must sit on
    /// `curve`, the curve a proof's `alg` signs over. A `crv` naming another
    /// curve is refused before the coordinates are read, so a sender reaches
    /// no parser of a curve the verifier was not asked for.
    pub(crate) fn from_jwk_on(jwk: &serde_json::Value, curve: EcCurve) -> Result<Self, JwkRefusal> {
        Self::read_jwk(jwk, Some(curve))
    }

    fn read_jwk(jwk: &serde_json::Value, expected: Option<EcCurve>) -> Result<Self, JwkRefusal> {
        refuse_private_members(jwk)?;
        if jwk.get("kty").and_then(|v| v.as_str()) != Some("EC") {
            return Err(JwkRefusal::Member {
                member: "kty",
                why: "must be `EC`",
            });
        }
        let curve = jwk
            .get("crv")
            .and_then(|v| v.as_str())
            .and_then(EcCurve::from_jwk_name)
            .ok_or(JwkRefusal::Member {
                member: "crv",
                why: "must be `P-256` or `P-384`",
            })?;
        if let Some(expected) = expected.filter(|expected| *expected != curve) {
            return Err(JwkRefusal::OtherCurve {
                found: curve,
                expected,
            });
        }
        let coordinate = |member: &'static str| -> Result<Vec<u8>, JwkRefusal> {
            let refuse = |why: &'static str| JwkRefusal::Member { member, why };
            let text = jwk
                .get(member)
                .and_then(|v| v.as_str())
                .ok_or_else(|| refuse("must be a string"))?;
            let bytes = URL_SAFE_NO_PAD
                .decode(text)
                .map_err(|_| refuse("must be base64url without padding"))?;
            if bytes.len() != curve.coordinate_len() {
                return Err(refuse(match curve {
                    EcCurve::P256 => "must be 32 bytes",
                    EcCurve::P384 => "must be 48 bytes",
                }));
            }
            Ok(bytes)
        };
        let (x, y) = (coordinate("x")?, coordinate("y")?);
        Self::from_coordinates(curve, &x, &y).ok_or(JwkRefusal::NotOnCurve)
    }
}

/// Why a JWK was refused. The verifier that asked puts its own words around
/// it; none of the sender's text is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JwkRefusal {
    /// The value is not a JSON object.
    NotAnObject,
    /// The key carries a member that holds private key material.
    PrivateMaterial,
    /// A member is missing or is not what an EC public key has.
    Member {
        /// The member's name.
        member: &'static str,
        /// What it must be.
        why: &'static str,
    },
    /// The coordinates are no point of the curve the key names.
    NotOnCurve,
    /// The `crv` names another curve than the one the key must sit on.
    OtherCurve {
        /// The curve the `crv` names.
        found: EcCurve,
        /// The curve the key must sit on.
        expected: EcCurve,
    },
}

/// A key that travels in a proof is public. A JWK that carries the private
/// half has handed it to everyone who can read the request.
pub(crate) fn refuse_private_members(jwk: &serde_json::Value) -> Result<(), JwkRefusal> {
    let members = jwk.as_object().ok_or(JwkRefusal::NotAnObject)?;
    if PRIVATE_JWK_MEMBERS
        .iter()
        .any(|member| members.contains_key(*member))
    {
        return Err(JwkRefusal::PrivateMaterial);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
