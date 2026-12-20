//! RSA keys for the local IdP (feature `local-idp-rsa`), the RSA half of
//! [`LocalIdpSigningKey`]: key generation and PKCS#1 / PKCS#8 parsing for
//! `RS256`, `RS384` and `RS512`.
//!
//! This is the one module of the crate that names the `rsa` crate. It uses
//! it to generate a key, to parse one and to read the public parts for the
//! JWK; none of these is a private-key operation. A signature is made by
//! `jsonwebtoken` from the DER bytes kept here: in `rsa` 0.10.0 under
//! `jwt-rust-crypto` alone, the release that fixes RUSTSEC-2023-0071, and in
//! aws-lc-rs under `jwt-aws-lc`.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey};
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
use rsa::pkcs8::der::pem::PemLabel as _;
use rsa::pkcs8::{PrivateKeyInfoRef, SecretDocument};
use rsa::traits::PublicKeyParts;
use zeroize::Zeroizing;

use super::{LocalIdpKeyError, LocalIdpSigningKey, SecureRngAdapter, alg_jwk_name, thumbprint_kid};

/// The modulus of a generated key: 3072 bits, the smallest NIST SP 800-57
/// accepts for use past 2030.
const RSA_KEY_BITS: usize = 3072;
/// Smallest RSA modulus accepted from imported key material.
const RSA_MIN_BITS: usize = 2048;

impl LocalIdpSigningKey {
    /// Generate a fresh RSA-3072 keypair under `RS256` with the
    /// default key id. Key generation takes a second or more in a debug
    /// build; expensive to run per-test, so reuse via `Clone` across cases.
    ///
    /// Prefer [`Self::generate_es256`]: it is faster and its tokens are
    /// smaller. Where an RSA signature is computed depends on the JWT
    /// backend: in `rsa` 0.10.0 under `jwt-rust-crypto` alone, and in
    /// aws-lc-rs under `jwt-aws-lc`. Use RSA when a verifier cannot take
    /// ES256.
    pub fn generate_rsa() -> Self {
        Self::generate_rsa_with_algorithm(Algorithm::RS256)
    }

    /// Generate a fresh RSA-3072 keypair under the given algorithm
    /// (`RS256` / `RS384` / `RS512`).
    ///
    /// # Panics
    ///
    /// On another algorithm, or if key generation fails; see
    /// [`Self::try_generate_rsa_with_algorithm`] for the fallible form.
    pub fn generate_rsa_with_algorithm(algorithm: Algorithm) -> Self {
        Self::generate_rsa_with_algorithm_and_rng(algorithm, &axess_rng::SystemRng)
    }

    /// Like [`Self::generate_rsa_with_algorithm`] but drives keygen with
    /// the supplied [`SecureRng`](axess_rng::SecureRng), enabling
    /// deterministic-simulation tests to reproduce key material.
    ///
    /// # Panics
    ///
    /// As [`Self::generate_rsa_with_algorithm`]; see
    /// [`Self::try_generate_rsa_with_algorithm_and_rng`] for the fallible form.
    pub fn generate_rsa_with_algorithm_and_rng(
        algorithm: Algorithm,
        rng: &dyn axess_rng::SecureRng,
    ) -> Self {
        Self::try_generate_rsa_with_algorithm_and_rng(algorithm, rng)
            .unwrap_or_else(|e| panic!("LocalIdpSigningKey RSA key generation: {e}"))
    }

    /// Like [`Self::generate_rsa_with_algorithm`] but returns
    /// [`LocalIdpKeyError::UnsupportedAlgorithm`] for an algorithm that is
    /// not `RS256`, `RS384` or `RS512` instead of panicking.
    pub fn try_generate_rsa_with_algorithm(algorithm: Algorithm) -> Result<Self, LocalIdpKeyError> {
        Self::try_generate_rsa_with_algorithm_and_rng(algorithm, &axess_rng::SystemRng)
    }

    /// Like [`Self::generate_rsa_with_algorithm_and_rng`] but returns an
    /// error instead of panicking.
    ///
    /// # Errors
    ///
    /// [`LocalIdpKeyError::UnsupportedAlgorithm`] for an algorithm that is
    /// not `RS256`, `RS384` or `RS512`; [`LocalIdpKeyError::KeyGeneration`]
    /// if the RSA keypair could not be generated.
    pub fn try_generate_rsa_with_algorithm_and_rng(
        algorithm: Algorithm,
        rng: &dyn axess_rng::SecureRng,
    ) -> Result<Self, LocalIdpKeyError> {
        check_rsa_alg(algorithm)?;
        let mut adapter = SecureRngAdapter(rng);
        let private_key = RsaPrivateKey::new(&mut adapter, RSA_KEY_BITS)
            .map_err(|e| LocalIdpKeyError::KeyGeneration(e.to_string()))?;
        let kid = thumbprint_kid(&format!(
            r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(private_key.e_bytes()),
            URL_SAFE_NO_PAD.encode(private_key.n_bytes()),
        ));
        Ok(Self::from_rsa_private_key(&private_key, kid, algorithm))
    }

    /// Load from a PEM-encoded RSA private key. Accepts both
    /// PKCS#1 (`-----BEGIN RSA PRIVATE KEY-----`) and PKCS#8
    /// (`-----BEGIN PRIVATE KEY-----`) wrappings; the choice is
    /// auto-detected from the PEM header. A PKCS#8 key must be marked
    /// rsaEncryption: one marked RSASSA-PSS is refused, as its holder
    /// restricted it to PSS signatures and this key signs PKCS#1 v1.5.
    ///
    /// Use this when the test fixture should reuse a key across
    /// runs (faster startup, stable signatures for cached
    /// expectations); check the key into the test tree or load
    /// from an environment variable.
    pub fn from_rsa_pem(
        pem: &str,
        key_id: impl Into<String>,
        algorithm: Algorithm,
    ) -> Result<Self, LocalIdpKeyError> {
        check_rsa_alg(algorithm)?;
        let pem_trimmed = pem.trim_start();
        let private_key = if pem_trimmed.starts_with("-----BEGIN RSA PRIVATE KEY-----") {
            RsaPrivateKey::from_pkcs1_pem(pem)
                .map_err(|e| LocalIdpKeyError::PemParse(e.to_string()))?
        } else {
            rsa_from_pkcs8_pem(pem).map_err(|e| LocalIdpKeyError::PemParse(e.to_string()))?
        };
        Self::from_imported_rsa_key(&private_key, key_id.into(), algorithm)
    }

    /// Load from a PKCS#1 DER-encoded RSA private key.
    pub fn from_rsa_pkcs1_der(
        der: &[u8],
        key_id: impl Into<String>,
        algorithm: Algorithm,
    ) -> Result<Self, LocalIdpKeyError> {
        check_rsa_alg(algorithm)?;
        let private_key = RsaPrivateKey::from_pkcs1_der(der)
            .map_err(|e| LocalIdpKeyError::DerParse(e.to_string()))?;
        Self::from_imported_rsa_key(&private_key, key_id.into(), algorithm)
    }

    /// Load from a PKCS#8 DER-encoded RSA private key, marked
    /// rsaEncryption: one marked RSASSA-PSS is refused, as its holder
    /// restricted it to PSS signatures and this key signs PKCS#1 v1.5.
    pub fn from_rsa_pkcs8_der(
        der: &[u8],
        key_id: impl Into<String>,
        algorithm: Algorithm,
    ) -> Result<Self, LocalIdpKeyError> {
        check_rsa_alg(algorithm)?;
        let private_key =
            rsa_from_pkcs8_der(der).map_err(|e| LocalIdpKeyError::DerParse(e.to_string()))?;
        Self::from_imported_rsa_key(&private_key, key_id.into(), algorithm)
    }

    /// Wrap imported RSA key material, refusing a modulus under
    /// [`RSA_MIN_BITS`]: an imported key is whatever the file held.
    fn from_imported_rsa_key(
        private_key: &RsaPrivateKey,
        key_id: String,
        algorithm: Algorithm,
    ) -> Result<Self, LocalIdpKeyError> {
        // A modulus whose length does not fit a `usize` is no weak key.
        let bits = usize::try_from(private_key.n().bit_width()).unwrap_or(usize::MAX);
        if bits < RSA_MIN_BITS {
            return Err(LocalIdpKeyError::WeakKey {
                bits,
                min: RSA_MIN_BITS,
            });
        }
        Ok(Self::from_rsa_private_key(private_key, key_id, algorithm))
    }

    fn from_rsa_private_key(
        private_key: &RsaPrivateKey,
        key_id: String,
        algorithm: Algorithm,
    ) -> Self {
        let public_key = private_key.to_public_key();
        let pkcs1_der = Zeroizing::new(
            private_key
                .to_pkcs1_der()
                .expect("PKCS#1 DER encode never fails on valid RSA key")
                .as_bytes()
                .to_vec(),
        );
        let n = URL_SAFE_NO_PAD.encode(public_key.n_bytes());
        let e = URL_SAFE_NO_PAD.encode(public_key.e_bytes());
        let jwk = build_rsa_jwk(&key_id, algorithm, &n, &e);
        Self {
            encoding: EncodingKey::from_rsa_der(&pkcs1_der),
            private_der: pkcs1_der,
            jwk,
            key_id,
            algorithm,
        }
    }
}

/// Decode a PKCS#8 RSA private key whose algorithm is rsaEncryption.
///
/// `rsa` decodes a key marked id-RSASSA-PSS as well, and that marking is
/// its holder's restriction of the key to RSASSA-PSS signatures (RFC 4055,
/// section 1.2). The local IdP signs RSASSA-PKCS1-v1_5 (`RS256`, `RS384`,
/// `RS512`) with what it loads, so any algorithm but rsaEncryption is
/// refused here, as one the decoder does not know, before `rsa` reads the
/// key.
fn rsa_from_pkcs8_der(der: &[u8]) -> rsa::pkcs8::Result<RsaPrivateKey> {
    let info = PrivateKeyInfoRef::try_from(der)?;
    if info.algorithm.oid != rsa::pkcs1::ALGORITHM_OID {
        return Err(rsa::pkcs8::spki::Error::OidUnknown {
            oid: info.algorithm.oid,
        }
        .into());
    }
    RsaPrivateKey::try_from(info)
}

/// [`rsa_from_pkcs8_der`] for a `PRIVATE KEY` PEM block.
fn rsa_from_pkcs8_pem(pem: &str) -> rsa::pkcs8::Result<RsaPrivateKey> {
    let (label, doc) = SecretDocument::from_pem(pem)?;
    PrivateKeyInfoRef::validate_pem_label(label)?;
    rsa_from_pkcs8_der(doc.as_bytes())
}

fn check_rsa_alg(algorithm: Algorithm) -> Result<(), LocalIdpKeyError> {
    if matches!(
        algorithm,
        Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512
    ) {
        Ok(())
    } else {
        Err(LocalIdpKeyError::UnsupportedAlgorithm(format!(
            "{algorithm:?} (RSA constructors support RS256, RS384, RS512)"
        )))
    }
}

fn build_rsa_jwk(key_id: &str, algorithm: Algorithm, n: &str, e: &str) -> Jwk {
    let alg_name = alg_jwk_name(algorithm).unwrap_or_else(|| {
        panic!(
            "build_rsa_jwk called with unsupported algorithm {algorithm:?}; \
             only RS256/RS384/RS512 are supported (check_rsa_alg upstream)"
        )
    });
    let jwk_json = serde_json::json!({
        "kty": "RSA",
        "use": "sig",
        "alg": alg_name,
        "kid": key_id,
        "n": n,
        "e": e,
    });
    serde_json::from_value(jwk_json).expect("hand-constructed JWK JSON parses")
}

#[cfg(test)]
mod tests;
