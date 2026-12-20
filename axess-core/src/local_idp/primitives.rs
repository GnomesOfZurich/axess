//! Primitives shared between the production
//! [`LocalIdp`](crate::local_idp::LocalIdp) and the test
#![cfg_attr(
    feature = "testing",
    doc = "[`LocalIdpFixture`](crate::testing::local_idp::LocalIdpFixture):"
)]
#![cfg_attr(not(feature = "testing"), doc = "`LocalIdpFixture`:")]
//! the
//! signing key ([`LocalIdpSigningKey`]), the claim builder ([`MintClaims`]),
//! the issuance listener ([`IssuanceListener`], with its [`IssuanceEvent`])
//! and small helpers live here so production code does not have to import
//! from `crate::testing`.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::jwk::Jwk;
#[cfg(any(test, feature = "testing"))]
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey};
use p256::elliptic_curve::Generate as _;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::{DecodePrivateKey as EcDecodePrivateKey, EncodePrivateKey as EcEncodePrivateKey};
use zeroize::Zeroizing;

/// RFC 7638 thumbprint of a canonical public-key JWK member string, used as
/// the `kid` of a generated key so two generated keys never share one.
fn thumbprint_kid(canonical_jwk: &str) -> String {
    use sha2::Digest as _;
    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(canonical_jwk.as_bytes()))
}

// ── LocalIdpSigningKey ───────────────────────────────────────────────────────

/// A signing key with its public JWK, `kid` and algorithm: the key a
/// [`LocalIdp`](crate::local_idp::LocalIdp) or a
#[cfg_attr(
    feature = "testing",
    doc = "[`LocalIdpFixture`](crate::testing::local_idp::LocalIdpFixture)"
)]
#[cfg_attr(not(feature = "testing"), doc = "`LocalIdpFixture`")]
/// signs with.
///
/// Build one from stored key material for a key that stays the same across
/// runs, or several for a JWKS with current and historical keys.
///
/// The key is an EC key, P-256 (`ES256`) or P-384 (`ES384`), unless the
/// `local-idp-rsa` feature is on, which adds the RSA constructors (`RS256`,
/// `RS384`, `RS512`). A build without that feature does not compile the
/// `rsa` crate.
///
/// The keypair is held as DER bytes internally (PKCS#8 for EC matching
/// [`EncodingKey::from_ec_der`], PKCS#1 for RSA matching
/// [`EncodingKey::from_rsa_der`]), plus the precomputed public [`Jwk`]
/// the JWKS lists. The DER bytes held here are in a
/// [`zeroize`] buffer that is zeroed on drop. The parsed `p256::SecretKey`,
/// `p384::SecretKey` or `RsaPrivateKey` a constructor started from zeroizes
/// itself when the
/// constructor returns (both types wipe their secret parts on drop). What
/// is not zeroized is the [`EncodingKey`] built from the DER bytes once at
/// construction (one copy of the key, shared by every mint and every clone
/// of the same value) and any copy `jsonwebtoken` makes while signing. This
/// is a test and development IdP, not a place for a production key.
pub struct LocalIdpSigningKey {
    /// The private key as DER, in the encoding [`EncodingKey`]'s constructor
    /// for the key type takes. For EC that is PKCS#8 (the body of
    /// `-----BEGIN PRIVATE KEY-----`), not raw SEC1 `ECPrivateKey`:
    /// `jsonwebtoken` rejects the SEC1 wrapping silently with an "invalid
    /// key" surface that is easy to misdiagnose as a DPoP signing failure.
    /// For RSA (`local-idp-rsa`) it is PKCS#1 (the body of
    /// `-----BEGIN RSA PRIVATE KEY-----`).
    private_der: Zeroizing<Vec<u8>>,
    /// Built from `private_der` once, so signing does not copy the private
    /// key into a new unzeroized `EncodingKey` on every mint.
    encoding: EncodingKey,
    jwk: Jwk,
    key_id: String,
    algorithm: Algorithm,
}

impl Clone for LocalIdpSigningKey {
    fn clone(&self) -> Self {
        Self {
            private_der: self.private_der.clone(),
            encoding: self.encoding.clone(),
            jwk: self.jwk.clone(),
            key_id: self.key_id.clone(),
            algorithm: self.algorithm,
        }
    }
}

impl std::fmt::Debug for LocalIdpSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalIdpSigningKey")
            .field("key_id", &self.key_id)
            .field("algorithm", &self.algorithm)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl LocalIdpSigningKey {
    /// Generate a fresh P-256 keypair under `ES256` with the default
    /// key id. EC key generation takes about a millisecond, far less than
    /// RSA, and its tokens are smaller. Use it over `generate_rsa` (feature
    /// `local-idp-rsa`) for cloud-STS endpoints, which expect ES256-shaped
    /// tokens, and for FAPI 2.0, which mandates ES256/PS256.
    pub fn generate_es256() -> Self {
        Self::generate_es256_with_rng(&axess_rng::SystemRng)
    }

    /// Like [`Self::generate_es256`] but drives keygen with the supplied
    /// [`SecureRng`](axess_rng::SecureRng), enabling
    /// deterministic-simulation tests to reproduce key material.
    pub fn generate_es256_with_rng(rng: &dyn axess_rng::SecureRng) -> Self {
        let mut adapter = SecureRngAdapter(rng);
        let secret = p256::SecretKey::generate_from_rng(&mut adapter);
        Self::from_p256(&secret, None, Algorithm::ES256)
    }

    /// Generate a fresh P-384 keypair under `ES384` with the default key
    /// id: the curve CNSA 2.0 names, for a verifier held to it. Its key
    /// is as quick to make as a P-256 one, and its tokens are a little
    /// larger.
    pub fn generate_es384() -> Self {
        Self::generate_es384_with_rng(&axess_rng::SystemRng)
    }

    /// Like [`Self::generate_es384`] but drives keygen with the supplied
    /// [`SecureRng`](axess_rng::SecureRng), enabling
    /// deterministic-simulation tests to reproduce key material.
    pub fn generate_es384_with_rng(rng: &dyn axess_rng::SecureRng) -> Self {
        let mut adapter = SecureRngAdapter(rng);
        let secret = p384::SecretKey::generate_from_rng(&mut adapter);
        Self::from_p384(&secret, None, Algorithm::ES384)
    }

    /// Load an EC private key from PEM. Accepts PKCS#8
    /// (`-----BEGIN PRIVATE KEY-----`) or SEC1
    /// (`-----BEGIN EC PRIVATE KEY-----`); the choice is auto-detected
    /// from the PEM header.
    ///
    /// `algorithm` names the curve: `ES256` reads a P-256 key and `ES384`
    /// a P-384 key. A key on the other curve fails to parse.
    pub fn from_ec_pem(
        pem: &str,
        key_id: impl Into<String>,
        algorithm: Algorithm,
    ) -> Result<Self, LocalIdpKeyError> {
        let curve = check_ec_alg(algorithm)?;
        let sec1 = pem
            .trim_start()
            .starts_with("-----BEGIN EC PRIVATE KEY-----");
        let parse = |e: &dyn std::fmt::Display| LocalIdpKeyError::PemParse(e.to_string());
        let key_id = Some(key_id.into());
        Ok(match curve {
            EcCurve::P256 => {
                // SEC1; `p256::SecretKey` reads it via `from_sec1_pem`.
                let secret = if sec1 {
                    p256::SecretKey::from_sec1_pem(pem)
                        .or_else(|_| p256::SecretKey::from_pkcs8_pem(pem))
                } else {
                    p256::SecretKey::from_pkcs8_pem(pem)
                }
                .map_err(|e| parse(&e))?;
                Self::from_p256(&secret, key_id, algorithm)
            }
            EcCurve::P384 => {
                let secret = if sec1 {
                    p384::SecretKey::from_sec1_pem(pem)
                        .or_else(|_| p384::SecretKey::from_pkcs8_pem(pem))
                } else {
                    p384::SecretKey::from_pkcs8_pem(pem)
                }
                .map_err(|e| parse(&e))?;
                Self::from_p384(&secret, key_id, algorithm)
            }
        })
    }

    /// Load an EC private key from PKCS#8 DER bytes, on the curve
    /// `algorithm` names (see [`Self::from_ec_pem`]).
    pub fn from_ec_pkcs8_der(
        der: &[u8],
        key_id: impl Into<String>,
        algorithm: Algorithm,
    ) -> Result<Self, LocalIdpKeyError> {
        let parse = |e: &dyn std::fmt::Display| LocalIdpKeyError::DerParse(e.to_string());
        let key_id = Some(key_id.into());
        Ok(match check_ec_alg(algorithm)? {
            EcCurve::P256 => Self::from_p256(
                &p256::SecretKey::from_pkcs8_der(der).map_err(|e| parse(&e))?,
                key_id,
                algorithm,
            ),
            EcCurve::P384 => Self::from_p384(
                &p384::SecretKey::from_pkcs8_der(der).map_err(|e| parse(&e))?,
                key_id,
                algorithm,
            ),
        })
    }

    /// Load an EC private key from SEC1 DER bytes, on the curve
    /// `algorithm` names (see [`Self::from_ec_pem`]).
    pub fn from_ec_sec1_der(
        der: &[u8],
        key_id: impl Into<String>,
        algorithm: Algorithm,
    ) -> Result<Self, LocalIdpKeyError> {
        let parse = |e: &dyn std::fmt::Display| LocalIdpKeyError::DerParse(e.to_string());
        let key_id = Some(key_id.into());
        Ok(match check_ec_alg(algorithm)? {
            EcCurve::P256 => Self::from_p256(
                &p256::SecretKey::from_sec1_der(der).map_err(|e| parse(&e))?,
                key_id,
                algorithm,
            ),
            EcCurve::P384 => Self::from_p384(
                &p384::SecretKey::from_sec1_der(der).map_err(|e| parse(&e))?,
                key_id,
                algorithm,
            ),
        })
    }

    fn from_p256(secret: &p256::SecretKey, key_id: Option<String>, algorithm: Algorithm) -> Self {
        let pkcs8_der = Zeroizing::new(
            secret
                .to_pkcs8_der()
                .expect("PKCS#8 DER encode never fails on valid P-256 key")
                .as_bytes()
                .to_vec(),
        );
        let point = secret.public_key().to_sec1_point(false);
        let x = point.x().expect("uncompressed P-256 point has x");
        let y = point.y().expect("uncompressed P-256 point has y");
        Self::from_ec_parts(pkcs8_der, x.as_slice(), y.as_slice(), key_id, algorithm)
    }

    fn from_p384(secret: &p384::SecretKey, key_id: Option<String>, algorithm: Algorithm) -> Self {
        let pkcs8_der = Zeroizing::new(
            secret
                .to_pkcs8_der()
                .expect("PKCS#8 DER encode never fails on valid P-384 key")
                .as_bytes()
                .to_vec(),
        );
        let point = secret.public_key().to_sec1_point(false);
        let x = point.x().expect("uncompressed P-384 point has x");
        let y = point.y().expect("uncompressed P-384 point has y");
        Self::from_ec_parts(pkcs8_der, x.as_slice(), y.as_slice(), key_id, algorithm)
    }

    /// The key from its PKCS#8 DER and its public coordinates. With no
    /// `key_id`, the key id is the RFC 7638 thumbprint of the public key, so
    /// two generated keys never share one.
    fn from_ec_parts(
        pkcs8_der: Zeroizing<Vec<u8>>,
        x: &[u8],
        y: &[u8],
        key_id: Option<String>,
        algorithm: Algorithm,
    ) -> Self {
        let x_b64 = URL_SAFE_NO_PAD.encode(x);
        let y_b64 = URL_SAFE_NO_PAD.encode(y);
        let key_id = key_id.unwrap_or_else(|| {
            let crv = ec_curve_name(algorithm).unwrap_or_else(|| {
                panic!("from_ec_parts called with non-EC algorithm {algorithm:?}")
            });
            thumbprint_kid(&format!(
                r#"{{"crv":"{crv}","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#
            ))
        });
        let jwk = build_ec_jwk(&key_id, algorithm, &x_b64, &y_b64);
        Self {
            encoding: EncodingKey::from_ec_der(&pkcs8_der),
            private_der: pkcs8_der,
            jwk,
            key_id,
            algorithm,
        }
    }

    /// Borrow the key id (`kid`); appears in both the JWK and the
    /// header of every JWT this key signs.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Borrow the JWS algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Borrow the public JWK, as the JWKS lists it.
    pub fn jwk(&self) -> &Jwk {
        &self.jwk
    }

    /// Return a copy of this key with the key id replaced.
    pub fn with_key_id(mut self, key_id: impl Into<String>) -> Self {
        let key_id = key_id.into();
        if let Some(jwk_common) = self.jwk.common.key_id.as_mut() {
            *jwk_common = key_id.clone();
        } else {
            self.jwk.common.key_id = Some(key_id.clone());
        }
        self.key_id = key_id;
        self
    }

    /// The signing key, built once when this value was constructed.
    pub(crate) fn encoding_key(&self) -> &EncodingKey {
        &self.encoding
    }
}

/// A curve the local IdP signs over.
enum EcCurve {
    P256,
    P384,
}

/// The curve of an EC algorithm the local IdP signs with, or
/// [`LocalIdpKeyError::UnsupportedAlgorithm`] for any other algorithm.
fn check_ec_alg(algorithm: Algorithm) -> Result<EcCurve, LocalIdpKeyError> {
    match algorithm {
        Algorithm::ES256 => Ok(EcCurve::P256),
        Algorithm::ES384 => Ok(EcCurve::P384),
        _ => Err(LocalIdpKeyError::UnsupportedAlgorithm(format!(
            "{algorithm:?} (EC constructors support ES256 and ES384)"
        ))),
    }
}

pub(crate) fn build_ec_jwk(key_id: &str, algorithm: Algorithm, x: &str, y: &str) -> Jwk {
    let alg_name = alg_jwk_name(algorithm).unwrap_or_else(|| {
        panic!(
            "build_ec_jwk called with unsupported algorithm {algorithm:?}; \
             only ES256 and ES384 are supported (check_ec_alg upstream)"
        )
    });
    let crv = ec_curve_name(algorithm).unwrap_or_else(|| {
        panic!(
            "build_ec_jwk called with non-EC algorithm {algorithm:?}; \
             only ES256 (P-256) and ES384 (P-384) are supported (check_ec_alg upstream)"
        )
    });
    let jwk_json = serde_json::json!({
        "kty": "EC",
        "use": "sig",
        "alg": alg_name,
        "kid": key_id,
        "crv": crv,
        "x": x,
        "y": y,
    });
    serde_json::from_value(jwk_json).expect("hand-constructed JWK JSON parses")
}

/// Returns the JWK `alg` field name for supported JWS algorithms, or
/// `None` for algorithms outside the RSA/EC subset axess accepts. Total
/// function; callers handle `None` with a clear panic or error.
fn alg_jwk_name(alg: Algorithm) -> Option<&'static str> {
    match alg {
        Algorithm::RS256 => Some("RS256"),
        Algorithm::RS384 => Some("RS384"),
        Algorithm::RS512 => Some("RS512"),
        Algorithm::ES256 => Some("ES256"),
        Algorithm::ES384 => Some("ES384"),
        _ => None,
    }
}

/// Returns the JWK `crv` field for EC algorithms, or `None` for any
/// non-EC algorithm.
fn ec_curve_name(alg: Algorithm) -> Option<&'static str> {
    match alg {
        Algorithm::ES256 => Some("P-256"),
        Algorithm::ES384 => Some("P-384"),
        _ => None,
    }
}

/// Map a JWK-declared algorithm (RFC 7517 `alg` field, surfaced by
/// `jsonwebtoken` as [`jsonwebtoken::jwk::KeyAlgorithm`]) into the
/// [`Algorithm`] used by [`jsonwebtoken::Validation`]. Returns `None`
/// for non-JWS algorithms (e.g. `RSA-OAEP*` encryption variants) so
/// they're silently skipped by
/// [`LocalIdpFixture::verifier_algorithms`](crate::testing::local_idp::LocalIdpFixture::verifier_algorithms).
pub(crate) fn key_algorithm_to_algorithm(ka: jsonwebtoken::jwk::KeyAlgorithm) -> Option<Algorithm> {
    match format!("{ka}").as_str() {
        "RS256" => Some(Algorithm::RS256),
        "RS384" => Some(Algorithm::RS384),
        "RS512" => Some(Algorithm::RS512),
        "ES256" => Some(Algorithm::ES256),
        "ES384" => Some(Algorithm::ES384),
        "EdDSA" => Some(Algorithm::EdDSA),
        "PS256" => Some(Algorithm::PS256),
        "PS384" => Some(Algorithm::PS384),
        "PS512" => Some(Algorithm::PS512),
        "HS256" => Some(Algorithm::HS256),
        "HS384" => Some(Algorithm::HS384),
        "HS512" => Some(Algorithm::HS512),
        _ => None,
    }
}

/// Error from constructing a [`LocalIdpSigningKey`] from
/// adopter-supplied key material.
#[derive(Debug, thiserror::Error)]
pub enum LocalIdpKeyError {
    /// PEM decode / parse failed.
    #[error("PEM parse failed: {0}")]
    PemParse(String),
    /// DER decode / parse failed.
    #[error("DER parse failed: {0}")]
    DerParse(String),
    /// The algorithm is not one this key type can sign with.
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
    /// The RSA modulus is shorter than the minimum accepted.
    #[error("RSA key is {bits} bits; at least {min} are required")]
    WeakKey {
        /// Modulus length of the rejected key.
        bits: usize,
        /// Minimum accepted modulus length.
        min: usize,
    },
    /// The keypair could not be generated (the RNG or the RSA library
    /// refused).
    #[error("key generation failed: {0}")]
    KeyGeneration(String),
}

#[cfg(any(test, feature = "testing"))]
pub(crate) fn rebuild_jwks(
    current: &LocalIdpSigningKey,
    historical: &[LocalIdpSigningKey],
    extra: &[Jwk],
) -> JwkSet {
    let mut keys = Vec::with_capacity(1 + historical.len() + extra.len());
    keys.push(current.jwk.clone());
    keys.extend(historical.iter().map(|k| k.jwk.clone()));
    keys.extend(extra.iter().cloned());
    JwkSet { keys }
}

mod claims;
mod issuance;

pub use claims::MintClaims;
pub(crate) use claims::build_claims_json;
#[cfg(any(test, feature = "testing"))]
pub(crate) use issuance::enforce_max_ttl;
pub use issuance::{IssuanceEvent, IssuanceListener};
pub(crate) use issuance::{TtlRefusal, enforce_max_ttl_fallible};

mod rng_adapter;
use rng_adapter::SecureRngAdapter;

#[cfg(feature = "local-idp-rsa")]
mod rsa_key;

#[cfg(test)]
mod primitives_tests;
