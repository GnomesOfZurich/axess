//! The key a DPoP-bound token is tied to (RFC 9449).
//!
//! A sender-constrained access token carries the thumbprint of one key
//! (`cnf.jkt`), and every proof presented with that token must be signed by
//! the same key. [`DpopKey`] is that key: generated once per session, kept for
//! the life of the token, and handed to the proof functions by reference.

use zeroize::Zeroizing;

use super::dpop_algorithm::DpopAlgorithm;
use super::error::OAuthError;
use crate::jwk_ec::EcPublicKey;

/// The first byte of [`DpopKey::to_bytes`] for a P-256 key.
const TAG_P256: u8 = 0x01;
/// The first byte of [`DpopKey::to_bytes`] for a P-384 key.
const TAG_P384: u8 = 0x02;

/// A DPoP signing key: a private scalar on P-256 (`ES256`) or P-384
/// (`ES384`).
///
/// Generate one with [`DpopKey::generate_for`] when a session starts, in the
/// algorithm the provider signs with, keep it next to the token it binds
/// (it exports through [`to_bytes`](Self::to_bytes), and
/// [`from_bytes`](Self::from_bytes) reads it back), and pass it to every
/// proof made for that token. Two proofs from one key for different URLs
/// report the same [`thumbprint`](Self::thumbprint), which is the value the
/// authorization server echoes as `cnf.jkt`.
///
/// `Debug` shows the algorithm and the thumbprint only, never the scalar,
/// and the scalar is zeroed on drop. It has no `Serialize` impl: a key
/// reaches a log or a response only through an explicit export.
pub struct DpopKey {
    scalar: Scalar,
}

/// The private scalar, big-endian, on the curve its variant names. Each is
/// a valid scalar of its curve: every constructor checks it. A copy zeroes
/// itself on drop as the original does.
#[derive(Clone)]
enum Scalar {
    P256(Zeroizing<[u8; 32]>),
    P384(Zeroizing<[u8; 48]>),
}

impl DpopKey {
    /// A fresh `ES256` key from `rng`; [`generate_for`](Self::generate_for)
    /// with [`DpopAlgorithm::Es256`].
    pub fn generate(rng: &dyn axess_rng::SecureRng) -> Self {
        Self::generate_for(DpopAlgorithm::Es256, rng)
    }

    /// A fresh key for `algorithm` from `rng`.
    ///
    /// The bytes are read as a big-endian scalar of the algorithm's curve;
    /// in the rare case that they are not a valid scalar, they are hashed
    /// again until they are, so the result is a pure function of what the
    /// rng returned and a seeded rng reproduces the key.
    pub fn generate_for(algorithm: DpopAlgorithm, rng: &dyn axess_rng::SecureRng) -> Self {
        match algorithm {
            DpopAlgorithm::Es256 => {
                let mut seed = Zeroizing::new([0u8; 32]);
                rng.fill_bytes(&mut *seed);
                Self::from_seed(*seed)
            }
            DpopAlgorithm::Es384 => {
                use sha2::Digest;
                let mut seed = Zeroizing::new([0u8; 48]);
                rng.fill_bytes(&mut *seed);
                while p384::SecretKey::from_slice(&*seed).is_err() {
                    *seed = sha2::Sha384::digest(*seed).into();
                }
                Self {
                    scalar: Scalar::P384(seed),
                }
            }
        }
    }

    /// The P-256 key whose scalar is `seed` (or, when `seed` is not a valid
    /// scalar, the hash of it, repeated until one is): how a key stored by
    /// 0.20 and earlier, which held only P-256 keys as their bare scalar, is
    /// read back. Store new keys with [`to_bytes`](Self::to_bytes), which
    /// keeps the curve; this reader goes in 0.22.
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        use sha2::Digest;
        loop {
            if p256::SecretKey::from_slice(&seed).is_ok() {
                let key = Self {
                    scalar: Scalar::P256(Zeroizing::new(seed)),
                };
                zeroize::Zeroize::zeroize(&mut seed);
                return key;
            }
            seed = sha2::Sha256::digest(seed).into();
        }
    }

    /// The key for storage beside the token it binds: one byte naming the
    /// curve, then the scalar (33 bytes for P-256, 49 for P-384).
    /// [`from_bytes`](Self::from_bytes) reads it back. Zeroed on drop; treat
    /// it like the token's refresh secret.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let (tag, scalar): (u8, &[u8]) = match &self.scalar {
            Scalar::P256(scalar) => (TAG_P256, scalar.as_slice()),
            Scalar::P384(scalar) => (TAG_P384, scalar.as_slice()),
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(1 + scalar.len()));
        bytes.push(tag);
        bytes.extend_from_slice(scalar);
        bytes
    }

    /// The key [`to_bytes`](Self::to_bytes) wrote, or `None` for anything
    /// else: an unknown curve byte, a scalar of the wrong length, or one
    /// outside its curve's order. Nothing is rehashed here: bytes that are
    /// not a stored key are refused, never read as some other key.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (tag, scalar) = bytes.split_first()?;
        let scalar = match *tag {
            TAG_P256 => {
                let scalar = Zeroizing::new(<[u8; 32]>::try_from(scalar).ok()?);
                p256::SecretKey::from_slice(&*scalar).ok()?;
                Scalar::P256(scalar)
            }
            TAG_P384 => {
                let scalar = Zeroizing::new(<[u8; 48]>::try_from(scalar).ok()?);
                p384::SecretKey::from_slice(&*scalar).ok()?;
                Scalar::P384(scalar)
            }
            _ => return None,
        };
        Some(Self { scalar })
    }

    /// A second value holding the same key, for a result that hands it on.
    pub(crate) fn duplicate(&self) -> Self {
        Self {
            scalar: self.scalar.clone(),
        }
    }

    /// The algorithm the key signs with: that of its curve.
    pub fn algorithm(&self) -> DpopAlgorithm {
        match self.scalar {
            Scalar::P256(_) => DpopAlgorithm::Es256,
            Scalar::P384(_) => DpopAlgorithm::Es384,
        }
    }

    /// The private key as PKCS#8 DER, the form `jsonwebtoken` signs with.
    /// A stored scalar was validated when the key was built, so this fails
    /// only for a `DpopKey` that could not have been constructed; the error
    /// is returned rather than assumed away.
    pub(crate) fn pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, OAuthError> {
        use p256::pkcs8::EncodePrivateKey as _;
        let der = match &self.scalar {
            Scalar::P256(scalar) => p256::SecretKey::from_slice(&**scalar)
                .map_err(invalid)?
                .to_pkcs8_der(),
            Scalar::P384(scalar) => p384::SecretKey::from_slice(&**scalar)
                .map_err(invalid)?
                .to_pkcs8_der(),
        }
        .map_err(|e| OAuthError::Config(format!("DPoP key encoding failed: {e}")))?;
        Ok(Zeroizing::new(der.as_bytes().to_vec()))
    }

    /// The public half of the key.
    pub(crate) fn public_key(&self) -> Result<EcPublicKey, OAuthError> {
        use p256::elliptic_curve::sec1::ToSec1Point as _;
        let (x, y) = match &self.scalar {
            Scalar::P256(scalar) => {
                let point = p256::SecretKey::from_slice(&**scalar)
                    .map_err(invalid)?
                    .public_key()
                    .to_sec1_point(false);
                (point.x().map(|x| x.to_vec()), point.y().map(|y| y.to_vec()))
            }
            Scalar::P384(scalar) => {
                let point = p384::SecretKey::from_slice(&**scalar)
                    .map_err(invalid)?
                    .public_key()
                    .to_sec1_point(false);
                (point.x().map(|x| x.to_vec()), point.y().map(|y| y.to_vec()))
            }
        };
        let (x, y) = x.zip(y).ok_or_else(|| {
            OAuthError::Config("DPoP: failed to extract the EC coordinates".to_string())
        })?;
        EcPublicKey::from_coordinates(self.algorithm().curve(), &x, &y)
            .ok_or_else(|| OAuthError::Config("DPoP: the public key is no point".to_string()))
    }

    /// The RFC 7638 JWK thumbprint of the public key: base64url (no
    /// padding) of the SHA-256 of the canonical `{"crv","kty","x","y"}`
    /// JSON, with the `crv` of the key's curve. This is the value an
    /// authorization server binds a token to as `cnf.jkt`.
    ///
    /// # Errors
    ///
    /// [`OAuthError::Config`] when the public key cannot be derived, which a
    /// validly constructed key never hits.
    pub fn thumbprint(&self) -> Result<String, OAuthError> {
        Ok(self.public_key()?.thumbprint_text())
    }
}

fn invalid(e: impl std::fmt::Display) -> OAuthError {
    OAuthError::Config(format!("DPoP key invalid: {e}"))
}

impl std::fmt::Debug for DpopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("DpopKey");
        s.field("algorithm", &self.algorithm());
        if let Ok(jkt) = self.thumbprint() {
            s.field("thumbprint", &jkt);
        }
        s.field("scalar", &"<redacted>").finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_scalar() {
        let key = DpopKey::from_seed([0x42; 32]);
        let shown = format!("{key:?}");
        assert!(shown.contains("redacted"), "{shown}");
        assert!(shown.contains(&key.thumbprint().unwrap()), "{shown}");
        // 0x42 is 66; a derived Debug would print the array.
        assert!(!shown.contains("66, 66"), "{shown}");
    }

    /// A seed stored by 0.20 reads as the P-256 key whose tagged bytes hold
    /// that seed, so a key read from its seed is stored again with
    /// `to_bytes` and reads back the same.
    #[test]
    fn a_legacy_seed_stores_again_as_the_same_key() {
        let key = DpopKey::from_seed([0x07; 32]);
        let bytes = key.to_bytes();
        assert_eq!(bytes[0], TAG_P256);
        assert_eq!(bytes[1..], [0x07; 32]);
        let back = DpopKey::from_bytes(&bytes).expect("reads back");
        assert_eq!(key.thumbprint().unwrap(), back.thumbprint().unwrap());
    }

    #[test]
    fn a_key_of_either_curve_round_trips_through_its_tagged_bytes() {
        let rng = axess_rng::testing::MockRng::new(11);
        for (algorithm, len) in [(DpopAlgorithm::Es256, 33), (DpopAlgorithm::Es384, 49)] {
            let key = DpopKey::generate_for(algorithm, &rng);
            assert_eq!(key.algorithm(), algorithm);
            let bytes = key.to_bytes();
            assert_eq!(bytes.len(), len, "{algorithm:?}");
            let back = DpopKey::from_bytes(&bytes).expect("reads back");
            assert_eq!(back.algorithm(), algorithm);
            assert_eq!(back.thumbprint().unwrap(), key.thumbprint().unwrap());
        }
    }

    /// The tagged bytes are read strictly: an unknown tag, a scalar of the
    /// other curve's length and a scalar outside the curve's order are each
    /// refused, never rehashed into some other key.
    #[test]
    fn from_bytes_refuses_what_to_bytes_cannot_have_written() {
        let p384 =
            DpopKey::generate_for(DpopAlgorithm::Es384, &axess_rng::testing::MockRng::new(12));
        let mut unknown_tag = p384.to_bytes().to_vec();
        unknown_tag[0] = 0x7f;
        let mut short = p384.to_bytes().to_vec();
        short.truncate(33);
        let mut out_of_range = vec![0xffu8; 49];
        out_of_range[0] = p384.to_bytes()[0];
        for bytes in [&[][..], &unknown_tag, &short, &out_of_range, &[0x07; 32]] {
            assert!(
                DpopKey::from_bytes(bytes).is_none(),
                "{} bytes",
                bytes.len()
            );
        }
    }

    #[test]
    fn a_legacy_seed_is_a_p256_key() {
        assert_eq!(
            DpopKey::from_seed([0x07; 32]).algorithm(),
            DpopAlgorithm::Es256
        );
        assert_eq!(
            DpopKey::generate(&axess_rng::testing::MockRng::new(13)).algorithm(),
            DpopAlgorithm::Es256
        );
    }

    #[test]
    fn an_out_of_range_seed_is_rehashed_not_rejected() {
        // The all-ones scalar is above the P-256 group order.
        let key = DpopKey::from_seed([0xff; 32]);
        assert_ne!(key.to_bytes()[1..], [0xff; 32]);
        assert_eq!(key.thumbprint().unwrap().len(), 43);
    }
}
