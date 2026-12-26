//! RFC 7523 client assertions: the signed JWT a client presents to a token
//! endpoint in place of a shared secret (`private_key_jwt`, OpenID Connect
//! Core section 9; `oauth` or `outbound-oauth` feature).
//!
//! One signer serves the outbound `client_credentials` client, the user
//! login's token requests and a tenant's stored provider (through
//! [`SignerSpec`]), so the claims, the headers, the `jti` and the clock are
//! decided in one place. Nothing here reads the wall clock or the system
//! random source: the caller passes both, and a test injects a `MockClock`
//! and a seeded RNG to reproduce an assertion byte for byte.
//!
//! An RSA key (`RS*`, `PS*`) signs on either backend, in whichever
//! `jsonwebtoken` crypto provider the process installed: in aws-lc-rs where
//! that is `jsonwebtoken`'s aws-lc provider, which axess installs on the
//! `jwt-aws-lc` backend unless another provider was installed first, and in
//! `rsa` 0.10.0 where it is RustCrypto's.

use crate::jwt::policy::MIN_RSA_BITS;
use axess_clock::Clock;
use axess_rng::SecureRng;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Builder as UuidBuilder;

/// The default lifetime of one assertion. RFC 7523 section 3 wants it short;
/// an IdP that sees an `exp` far in the future may refuse it.
pub const DEFAULT_ASSERTION_TTL: Duration = Duration::from_secs(60);

/// RFC 7523 client-assertion JWT body.
#[derive(Serialize)]
struct ClientAssertionClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    exp: i64,
    iat: i64,
    jti: String,
}

/// Why a [`ClientAssertionSigner`] could not be built, or could not sign.
/// No variant carries key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientAssertionError {
    /// The text does not start with a PEM block.
    #[error("not a PEM block")]
    NotPem,
    /// The PEM block has an encryption header; decrypt the key where it is
    /// stored.
    #[error("an encrypted PEM key is not supported")]
    Encrypted,
    /// The PEM block has no `-----END` line.
    #[error("the PEM block is not closed")]
    Unclosed,
    /// The PEM body is not base64.
    #[error("the PEM body is not base64")]
    NotBase64,
    /// A PKCS#8 `PRIVATE KEY` whose structure does not parse.
    #[error("the PKCS#8 key is malformed")]
    MalformedPkcs8,
    /// The PEM label does not suit the algorithm (an EC algorithm needs a
    /// PKCS#8 `PRIVATE KEY`, an RSA algorithm a PKCS#1 or PKCS#8 key).
    #[error("{algorithm:?} cannot use a `{label}` PEM")]
    LabelMismatch {
        /// The algorithm asked for.
        algorithm: Algorithm,
        /// The label of the PEM block given.
        label: String,
    },
    /// `private_key_jwt` signs with an asymmetric algorithm only: `RS*`,
    /// `PS*`, `ES256`, `ES384` or `EdDSA`. An `HS*` assertion would be
    /// `client_secret_jwt`, keyed by a secret the IdP also holds.
    #[error(
        "private_key_jwt needs an asymmetric algorithm (RS*, PS*, ES256, ES384 or EdDSA), \
         not {0:?}"
    )]
    Symmetric(Algorithm),
    /// The key does not sign under the algorithm (an EC key for `RS256`).
    #[error("the key does not sign under {algorithm:?}: {reason}")]
    KeyMismatch {
        /// The algorithm asked for.
        algorithm: Algorithm,
        /// What the signer reported.
        reason: String,
    },
    /// The RSA key's modulus is shorter than [`MIN_RSA_BITS`]: NIST
    /// SP 800-131A disallows signing with it, and a verifier that holds the
    /// floor refuses the assertion.
    #[error("the RSA key is {bits} bits, under the {min_bits}-bit minimum for a client assertion")]
    WeakRsaKey {
        /// The length of the key's modulus, in bits.
        bits: u32,
        /// The minimum, in bits.
        min_bits: u32,
    },
    /// Signing one assertion failed after the signer was built.
    #[error("signing the client assertion failed: {0}")]
    Signing(String),
    /// The assertion lifetime is no time, or has a fraction of a second: the
    /// `exp` it sets is a whole count of seconds after `iat` (RFC 7519
    /// NumericDate), and an assertion is not accepted on or after its `exp`.
    #[error(
        "the assertion lifetime of {0:?} is refused: `assertion_ttl` is a whole, non-zero \
         number of seconds, since `exp` is whole seconds after `iat`"
    )]
    AssertionTtl(Duration),
}

/// `ttl`, when an assertion can be given it: a whole, non-zero number of
/// seconds.
fn checked_ttl(ttl: Duration) -> Result<Duration, ClientAssertionError> {
    if ttl.is_zero() || ttl.subsec_nanos() != 0 {
        return Err(ClientAssertionError::AssertionTtl(ttl));
    }
    Ok(ttl)
}

/// How a `private_key_jwt` signer shapes its assertions, apart from the key
/// and the client id: what a stored configuration (a tenant's provider
/// record) keeps beside the sealed key, and turns into a signer with
/// [`ClientAssertionSigner::from_spec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerSpec {
    /// JWA algorithm: `RS256`, `PS256` or `ES256` are the usual. `EdDSA`
    /// is taken when named, for an IdP that verifies Ed25519 assertions.
    pub algorithm: Algorithm,
    /// `kid` header, when the IdP selects the key by it.
    #[serde(default)]
    pub key_id: Option<String>,
    /// `x5t#S256` header (certificate SHA-256 thumbprint, base64url);
    /// Microsoft Entra requires it or `x5t`.
    #[serde(default)]
    pub x5t_s256: Option<String>,
    /// `x5t` header (certificate SHA-1 thumbprint, base64url).
    #[serde(default)]
    pub x5t: Option<String>,
    /// Fixed `aud`; by default the endpoint called, or the issuer under the
    /// FAPI profile.
    #[serde(default)]
    pub audience: Option<String>,
    /// Lifetime of one assertion, a whole, non-zero number of seconds; by
    /// default [`DEFAULT_ASSERTION_TTL`].
    /// [`from_spec`](ClientAssertionSigner::from_spec) refuses another.
    /// Stored as a count of seconds under `assertion_ttl_secs`, as before.
    #[serde(
        rename = "assertion_ttl_secs",
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::whole_seconds::option_u64_seconds"
    )]
    pub assertion_ttl: Option<Duration>,
}

impl SignerSpec {
    /// A spec for `algorithm` with no headers beyond it, the default
    /// audience and lifetime.
    #[must_use]
    pub fn new(algorithm: Algorithm) -> Self {
        Self {
            algorithm,
            key_id: None,
            x5t_s256: None,
            x5t: None,
            audience: None,
            assertion_ttl: None,
        }
    }
}

/// A client's signing identity for `private_key_jwt`: the client id, the
/// private key, and how its assertions are shaped.
///
/// The one representation of `private_key_jwt` in axess: hand it to
#[cfg_attr(
    feature = "oauth",
    doc = " [`OAuthProviderBuilder::with_private_key_jwt`](crate::oauth::OAuthProviderBuilder::with_private_key_jwt)"
)]
#[cfg_attr(
    not(feature = "oauth"),
    doc = " `OAuthProviderBuilder::with_private_key_jwt`"
)]
/// (`oauth` feature) to
/// authenticate a user login's code exchange, refresh, PAR, revocation
/// and `client_credentials` requests, or to the outbound client as
/// `ClientAuthMethod::PrivateKeyJwt`; a stored configuration keeps a
/// [`SignerSpec`] and builds one with [`from_spec`](Self::from_spec).
#[derive(Clone)]
pub struct ClientAssertionSigner {
    client_id: String,
    key: EncodingKey,
    header: Header,
    audience: Option<String>,
    ttl: Duration,
    rsa_bits: Option<u32>,
}

impl std::fmt::Debug for ClientAssertionSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAssertionSigner")
            .field("client_id", &self.client_id)
            .field("algorithm", &self.header.alg)
            .field("key_id", &self.header.kid)
            .field("audience", &self.audience)
            .field("ttl", &self.ttl)
            .field("rsa_bits", &self.rsa_bits)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Whether `algorithm` is one `private_key_jwt` signs with.
fn is_asymmetric(algorithm: Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

impl ClientAssertionSigner {
    /// A signer for `client_id` with `key` under `algorithm`, no `kid`, the
    /// default audience (see [`with_audience`](Self::with_audience)) and a
    /// 60 second lifetime.
    ///
    /// One throw-away assertion is signed here, so a key that does not suit
    /// the algorithm fails at startup rather than at the first request. An
    /// RSA signature is as long as the key's modulus (RFC 8017 sections
    /// 8.1.1 and 8.2.1), so that signature also gives an RSA key's size, in
    /// whole bytes.
    ///
    /// # Errors
    ///
    /// [`ClientAssertionError::Symmetric`] for an algorithm that is not
    /// asymmetric, before the key is used,
    /// [`ClientAssertionError::KeyMismatch`] when the key does not sign under
    /// it, and [`ClientAssertionError::WeakRsaKey`] for an RSA key whose
    /// probe signature is shorter than 2048 bits.
    ///
    /// Which of the two an RSA key under 2048 bits gives depends on the
    /// backend. On `jwt-aws-lc`, aws-lc-rs will not sign with it, so the
    /// probe fails and the error is
    /// [`ClientAssertionError::KeyMismatch`]. On `jwt-rust-crypto` the probe
    /// is signed and measured in whole bytes: a modulus of 2040 bits or fewer
    /// is [`ClientAssertionError::WeakRsaKey`], and one of 2041 to 2047 bits
    /// reads as 2048 and is accepted. [`from_pem`](Self::from_pem) reads the
    /// modulus exactly and refuses every RSA key under 2048 bits with
    /// [`ClientAssertionError::WeakRsaKey`] on either backend, before the key
    /// is used.
    pub fn new(
        client_id: impl Into<String>,
        key: EncodingKey,
        algorithm: Algorithm,
    ) -> Result<Self, ClientAssertionError> {
        if !is_asymmetric(algorithm) {
            return Err(ClientAssertionError::Symmetric(algorithm));
        }
        let signer = Self {
            client_id: client_id.into(),
            key,
            header: Header::new(algorithm),
            audience: None,
            ttl: DEFAULT_ASSERTION_TTL,
            rsa_bits: None,
        };
        let probe = signer
            .sign("probe", 0, [0; 16])
            .map_err(|reason| ClientAssertionError::KeyMismatch { algorithm, reason })?;
        let rsa_bits = if is_rsa(algorithm) {
            signature_bits(&probe)
        } else {
            None
        };
        check_rsa_bits(rsa_bits)?;
        Ok(Self { rsa_bits, ..signer })
    }

    /// A signer from a PEM private key, the form a key is usually kept in.
    ///
    /// Accepted: `RSA PRIVATE KEY` (PKCS#1) and `PRIVATE KEY` (PKCS#8) for
    /// the RSA algorithms (`RS*`, `PS*`), and PKCS#8 `PRIVATE KEY` for
    /// `ES256`, `ES384` and `EdDSA`. An encrypted key is not: decrypt it
    /// where it is stored. An RSA key's size is read from its modulus
    /// before the key is used.
    ///
    /// # Errors
    ///
    /// A [`ClientAssertionError`] (never containing key material) when
    /// `algorithm` is a symmetric one (before the text is read), the text is
    /// not PEM, the label does not suit the algorithm, an RSA key is under
    /// 2048 bits ([`ClientAssertionError::WeakRsaKey`]), or the key does not
    /// sign under it.
    pub fn from_pem(
        client_id: impl Into<String>,
        pem: &str,
        algorithm: Algorithm,
    ) -> Result<Self, ClientAssertionError> {
        if !is_asymmetric(algorithm) {
            return Err(ClientAssertionError::Symmetric(algorithm));
        }
        let (label, der) = decode_pem(pem)?;
        let mismatch = |label: &str| ClientAssertionError::LabelMismatch {
            algorithm,
            label: label.to_string(),
        };
        let key = match algorithm {
            Algorithm::ES256 | Algorithm::ES384 | Algorithm::EdDSA => {
                if label != "PRIVATE KEY" {
                    return Err(mismatch(&label));
                }
                if algorithm == Algorithm::EdDSA {
                    EncodingKey::from_ed_der(&der)
                } else {
                    EncodingKey::from_ec_der(&der)
                }
            }
            _ => {
                let pkcs1 = match label.as_str() {
                    "RSA PRIVATE KEY" => der.as_slice(),
                    "PRIVATE KEY" => {
                        pkcs8_private_key(&der).ok_or(ClientAssertionError::MalformedPkcs8)?
                    }
                    other => return Err(mismatch(other)),
                };
                let bits = pkcs1_modulus_bits(pkcs1);
                check_rsa_bits(bits)?;
                return Ok(Self {
                    rsa_bits: bits,
                    ..Self::new(client_id, EncodingKey::from_rsa_der(pkcs1), algorithm)?
                });
            }
        };
        Self::new(client_id, key, algorithm)
    }

    /// The signer a stored configuration describes: the key from `pem`, the
    /// headers, audience and lifetime from `spec`.
    ///
    /// # Errors
    ///
    /// As [`from_pem`](Self::from_pem), and
    /// [`ClientAssertionError::AssertionTtl`] for a lifetime that is no time
    /// or has a fraction of a second.
    pub fn from_spec(
        client_id: impl Into<String>,
        pem: &str,
        spec: &SignerSpec,
    ) -> Result<Self, ClientAssertionError> {
        let mut signer = Self::from_pem(client_id, pem, spec.algorithm)?;
        signer.header.kid.clone_from(&spec.key_id);
        signer.header.x5t_s256.clone_from(&spec.x5t_s256);
        signer.header.x5t.clone_from(&spec.x5t);
        signer.audience.clone_from(&spec.audience);
        if let Some(ttl) = spec.assertion_ttl {
            signer.ttl = checked_ttl(ttl)?;
        }
        Ok(signer)
    }

    /// Put `kid` in the assertion's header, so the IdP picks the matching
    /// key from the JWKS or certificate set it holds for this client.
    #[must_use]
    pub fn with_key_id(mut self, key_id: impl Into<String>) -> Self {
        self.header.kid = Some(key_id.into());
        self
    }

    /// Put the certificate's SHA-256 thumbprint (`x5t#S256`, base64url
    /// without padding) in the assertion's header. Microsoft Entra finds a
    /// registered certificate credential by this header (or by `x5t`, its
    /// SHA-1 form), so a client authenticating there sets it.
    #[must_use]
    pub fn with_x5t_s256(mut self, thumbprint: impl Into<String>) -> Self {
        self.header.x5t_s256 = Some(thumbprint.into());
        self
    }

    /// Put the certificate's SHA-1 thumbprint (`x5t`, base64url without
    /// padding) in the assertion's header; see
    /// [`with_x5t_s256`](Self::with_x5t_s256).
    #[must_use]
    pub fn with_x5t(mut self, thumbprint: impl Into<String>) -> Self {
        self.header.x5t = Some(thumbprint.into());
        self
    }

    /// Fix the `aud` claim. Without it the audience is chosen per request:
    /// the endpoint being called (the token endpoint, for the outbound
    /// client), or the issuer under the FAPI profile. Set it for an IdP that
    /// accepts only one value (Microsoft Entra takes the token endpoint,
    /// Keycloak takes the issuer or the token endpoint).
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Change how long one assertion lives (default 60 seconds).
    ///
    /// # Errors
    ///
    /// [`ClientAssertionError::AssertionTtl`] for a lifetime that is no time
    /// or has a fraction of a second: the `exp` it sets is a whole count of
    /// seconds after `iat`.
    pub fn with_assertion_ttl(mut self, ttl: Duration) -> Result<Self, ClientAssertionError> {
        self.ttl = checked_ttl(ttl)?;
        Ok(self)
    }

    /// The client id the assertions name as `iss` and `sub`.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// The audience fixed by [`with_audience`](Self::with_audience), if any.
    pub fn audience(&self) -> Option<&str> {
        self.audience.as_deref()
    }

    /// The algorithm the assertions are signed with.
    pub fn algorithm(&self) -> Algorithm {
        self.header.alg
    }

    /// The size of the RSA key in bits, for the `RS*` and `PS*` algorithms:
    /// exact for a key read from PEM, and the probe signature's length in
    /// whole bytes for one given as an `EncodingKey`. `None` for the other
    /// algorithms.
    pub fn rsa_bits(&self) -> Option<u32> {
        self.rsa_bits
    }

    /// Sign one assertion for a request to `default_audience`, unless an
    /// audience was fixed.
    ///
    /// `iss` and `sub` are the client id (RFC 7523 section 3), `iat` is the
    /// clock's now, `exp` is the lifetime later, and `jti` is a version-4
    /// UUID built from 16 bytes of `rng`, so a replayed assertion is
    /// distinguishable. Nothing here reads the wall clock or the system
    /// random source.
    ///
    /// # Errors
    ///
    /// [`ClientAssertionError::Signing`] when the signature fails, which a
    /// signer that built does not do in practice.
    pub fn mint(
        &self,
        default_audience: &str,
        clock: &dyn Clock,
        rng: &dyn SecureRng,
    ) -> Result<String, ClientAssertionError> {
        let mut jti = [0u8; 16];
        rng.fill_bytes(&mut jti);
        self.sign(
            self.audience.as_deref().unwrap_or(default_audience),
            clock.now().unix_seconds(),
            jti,
        )
        .map_err(ClientAssertionError::Signing)
    }

    /// One assertion for `audience`, issued at `iat`, with the `jti` built
    /// from `jti_bytes`.
    fn sign(&self, audience: &str, iat: i64, jti_bytes: [u8; 16]) -> Result<String, String> {
        let ttl = i64::try_from(self.ttl.as_secs()).unwrap_or(i64::MAX);
        let claims = ClientAssertionClaims {
            iss: &self.client_id,
            sub: &self.client_id,
            aud: audience,
            exp: iat.saturating_add(ttl),
            iat,
            // RFC 4122 v4 from random bytes (sets version + variant bits).
            jti: UuidBuilder::from_random_bytes(jti_bytes)
                .into_uuid()
                .to_string(),
        };
        crate::jwt::encode(&self.header, &claims, &self.key).map_err(|e| e.to_string())
    }
}

/// The `client_assertion_type` form value for a JWT assertion (RFC 7523
/// section 2.2).
pub const CLIENT_ASSERTION_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// The label and DER bytes of the first PEM block in `pem`.
fn decode_pem(pem: &str) -> Result<(String, Vec<u8>), ClientAssertionError> {
    use base64::Engine as _;
    let mut lines = pem.lines().map(str::trim).filter(|l| !l.is_empty());
    let label = lines
        .next()
        .and_then(|l| l.strip_prefix("-----BEGIN "))
        .and_then(|l| l.strip_suffix("-----"))
        .ok_or(ClientAssertionError::NotPem)?
        .to_string();
    let end = format!("-----END {label}-----");
    let mut body = String::new();
    let mut closed = false;
    for line in lines {
        if line == end {
            closed = true;
            break;
        }
        if line.contains(':') {
            return Err(ClientAssertionError::Encrypted);
        }
        body.push_str(line);
    }
    if !closed {
        return Err(ClientAssertionError::Unclosed);
    }
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| ClientAssertionError::NotBase64)?;
    Ok((label, der))
}

/// One DER element with `tag` at the start of `bytes`: its content and the
/// bytes after it.
fn der_take(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    if first != tag {
        return None;
    }
    let (&len_byte, rest) = rest.split_first()?;
    let (len, rest) = if len_byte < 0x80 {
        (usize::from(len_byte), rest)
    } else {
        // The long form: how many bytes the length is written in, at most
        // four here, then the length, big-endian.
        let n = usize::from(len_byte & 0x7f);
        if n == 0 {
            return None;
        }
        let (written, rest) = rest.split_at_checked(n)?;
        let mut len = [0; 4];
        len.get_mut(4_usize.checked_sub(n)?..)?
            .copy_from_slice(written);
        (usize::try_from(u32::from_be_bytes(len)).ok()?, rest)
    };
    rest.split_at_checked(len)
}

/// Whether `algorithm` signs with an RSA key.
fn is_rsa(algorithm: Algorithm) -> bool {
    matches!(algorithm.family(), jsonwebtoken::AlgorithmFamily::Rsa)
}

/// The length in bits of the signature a compact JWT ends with.
fn signature_bits(jwt: &str) -> Option<u32> {
    use base64::Engine as _;
    let (_, signature) = jwt.rsplit_once('.')?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .ok()?;
    u32::try_from(bytes.len()).ok()?.checked_mul(8)
}

/// [`ClientAssertionError::WeakRsaKey`] for an RSA key under
/// [`MIN_RSA_BITS`]; any other key, and one of unknown size, passes here
/// (the backend refuses a key it cannot sign with).
fn check_rsa_bits(bits: Option<u32>) -> Result<(), ClientAssertionError> {
    match bits {
        Some(bits) if bits < MIN_RSA_BITS => Err(ClientAssertionError::WeakRsaKey {
            bits,
            min_bits: MIN_RSA_BITS,
        }),
        _ => Ok(()),
    }
}

/// The length in bits of the modulus of a PKCS#1 `RSAPrivateKey`, the
/// integer after its version (RFC 8017 appendix A.1.2).
fn pkcs1_modulus_bits(der: &[u8]) -> Option<u32> {
    let (key, _) = der_take(der, 0x30)?;
    let (_, rest) = der_take(key, 0x02)?;
    let (modulus, _) = der_take(rest, 0x02)?;
    crate::jwt::policy::unsigned_bits(modulus)
}

/// The `privateKey` octets of a PKCS#8 `PrivateKeyInfo`: for an RSA key, its
/// PKCS#1 `RSAPrivateKey`.
fn pkcs8_private_key(der: &[u8]) -> Option<&[u8]> {
    let (info, _) = der_take(der, 0x30)?;
    let (_, rest) = der_take(info, 0x02)?;
    let (_, rest) = der_take(rest, 0x30)?;
    der_take(rest, 0x04).map(|(key, _)| key)
}

#[cfg(test)]
pub(crate) mod tests;
