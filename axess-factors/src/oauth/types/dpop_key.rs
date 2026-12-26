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
/// The length of the bare P-256 seed 0.20 and earlier stored.
const UNTAGGED_LEN: usize = 32;

/// Why stored bytes are not read as a [`DpopKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StoredDpopKeyError {
    /// The bytes are a bare 32-byte seed, which names no curve: what 0.20
    /// and earlier stored. [`DpopKey::tag_stored_seed`] gives the bytes to
    /// store in its place.
    #[error(
        "the stored DPoP key is a bare 32-byte seed of 0.20 or earlier, which this release does \
         not read; carry it over with DpopKey::tag_stored_seed"
    )]
    Untagged,
    /// The bytes are no stored key in any form.
    #[error("the stored bytes are not a DPoP key")]
    Malformed,
}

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
                Self::p256_of_seed(seed)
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

    /// The P-256 key whose scalar is `seed` or, when `seed` is not a valid
    /// scalar, the hash of it, repeated until one is.
    pub(crate) fn p256_of_seed(mut seed: Zeroizing<[u8; 32]>) -> Self {
        use sha2::Digest;
        while p256::SecretKey::from_slice(&*seed).is_err() {
            *seed = sha2::Sha256::digest(*seed).into();
        }
        Self {
            scalar: Scalar::P256(seed),
        }
    }

    /// The bytes to store in place of `stored`, or `None` when `stored` is
    /// already what [`to_bytes`](Self::to_bytes) writes.
    ///
    /// The one step of a sweep over the keys an application stored. 0.20 and
    /// earlier held a key as its bare 32-byte P-256 seed, which names no
    /// curve and which [`from_bytes`](Self::from_bytes) refuses; this gives
    /// the tagged bytes of the same key, so a token bound to it stays usable.
    /// A sweep calls it for each row and writes the answer on the condition
    /// that the row still holds `stored`. It can be stopped at any row and
    /// run again: a row already moved answers `None`.
    ///
    /// ```
    /// use axess_factors::oauth::{DpopKey, StoredDpopKeyError};
    ///
    /// let stored_by_0_20 = [7u8; 32];
    /// let refused = DpopKey::from_bytes(&stored_by_0_20).unwrap_err();
    /// assert_eq!(refused, StoredDpopKeyError::Untagged);
    ///
    /// let moved = DpopKey::tag_stored_seed(&stored_by_0_20)?.expect("a bare seed");
    /// assert!(DpopKey::from_bytes(&moved).is_ok());
    /// assert!(DpopKey::tag_stored_seed(&moved)?.is_none());
    /// # Ok::<(), StoredDpopKeyError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`StoredDpopKeyError::Malformed`] for bytes that are neither a bare
    /// seed nor a tagged key.
    pub fn tag_stored_seed(
        stored: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StoredDpopKeyError> {
        match Self::from_bytes(stored) {
            Ok(_) => Ok(None),
            Err(StoredDpopKeyError::Untagged) => {
                let mut seed = Zeroizing::new([0u8; UNTAGGED_LEN]);
                seed.copy_from_slice(stored);
                Ok(Some(Self::p256_of_seed(seed).to_bytes()))
            }
            Err(refused @ StoredDpopKeyError::Malformed) => Err(refused),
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

    /// The key [`to_bytes`](Self::to_bytes) wrote. Nothing is rehashed here:
    /// bytes that are not a stored key are refused, never read as some other
    /// key.
    ///
    /// A refusal is not an absent key. A token bound to the stored key is of
    /// no use without it, so a caller reports the error or has its user sign
    /// in again, and never goes on as if no key had been stored.
    ///
    /// # Errors
    ///
    /// [`StoredDpopKeyError::Untagged`] for 32 bytes, the bare seed 0.20 and
    /// earlier stored ([`tag_stored_seed`](Self::tag_stored_seed) carries it
    /// over), and [`StoredDpopKeyError::Malformed`] for anything else: an
    /// unknown curve byte, a scalar of the wrong length, or one outside its
    /// curve's order.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StoredDpopKeyError> {
        // A tagged key is 33 or 49 bytes, so no tagged key has this length.
        if bytes.len() == UNTAGGED_LEN {
            return Err(StoredDpopKeyError::Untagged);
        }
        Self::from_tagged(bytes).ok_or(StoredDpopKeyError::Malformed)
    }

    /// The key of a curve byte and a scalar of that curve.
    fn from_tagged(bytes: &[u8]) -> Option<Self> {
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
        let key = DpopKey::p256_of_seed(Zeroizing::new([0x42; 32]));
        let shown = format!("{key:?}");
        assert!(shown.contains("redacted"), "{shown}");
        assert!(shown.contains(&key.thumbprint().unwrap()), "{shown}");
        // 0x42 is 66; a derived Debug would print the array.
        assert!(!shown.contains("66, 66"), "{shown}");
    }

    /// A seed as 0.20 and earlier stored it: the bare scalar of a P-256 key.
    const STORED_BY_0_20: [u8; 32] = [0x07; 32];

    /// The thumbprint of the key 0.20 and 0.21 read [`STORED_BY_0_20`] as:
    /// what the tokens bound to it carry as `cnf.jkt`.
    const ITS_THUMBPRINT: &str = "gWjt7nmB1udyFpLYVp0SxJnI8lJEvl7q8AFYZRqnGV8";

    /// A bare seed was read as a P-256 key through 0.21; it is refused, by
    /// an error that says what it is and what to do.
    #[test]
    fn a_bare_seed_is_refused_by_name() {
        let refused = DpopKey::from_bytes(&STORED_BY_0_20).expect_err("a bare seed");
        assert_eq!(refused, StoredDpopKeyError::Untagged);
        let said = refused.to_string();
        assert!(said.contains("0.20 or earlier"), "{said}");
        assert!(said.contains("DpopKey::tag_stored_seed"), "{said}");
        // Whatever its first byte is, a curve's tag included.
        for first in [TAG_P256, TAG_P384, 0x00, 0xff] {
            let mut seed = STORED_BY_0_20;
            seed[0] = first;
            assert_eq!(
                DpopKey::from_bytes(&seed).err(),
                Some(StoredDpopKeyError::Untagged)
            );
        }
    }

    /// The sweep's step gives the tagged bytes of the key the seed was read
    /// as, so the tokens bound to it stay usable, and leaves them alone when
    /// it meets them again.
    #[test]
    fn a_bare_seed_is_carried_over_as_the_same_key_once() {
        let moved = DpopKey::tag_stored_seed(&STORED_BY_0_20)
            .expect("a seed")
            .expect("moved");
        assert_eq!(moved[0], TAG_P256);
        assert_eq!(moved[1..], STORED_BY_0_20);
        let key = DpopKey::from_bytes(&moved).expect("reads");
        assert_eq!(key.algorithm(), DpopAlgorithm::Es256);
        assert_eq!(key.thumbprint().unwrap(), ITS_THUMBPRINT);
        assert_eq!(DpopKey::tag_stored_seed(&moved), Ok(None));
    }

    /// A seed outside the curve's order was read as the hash of it, so it is
    /// carried over as that key too.
    #[test]
    fn a_seed_outside_the_order_is_carried_over_as_the_key_it_was_read_as() {
        use sha2::Digest;
        // The all-ones scalar is above the P-256 group order.
        let moved = DpopKey::tag_stored_seed(&[0xff; 32])
            .expect("a seed")
            .expect("moved");
        assert_eq!(moved[1..], *sha2::Sha256::digest([0xff; 32]));
        assert_eq!(
            DpopKey::from_bytes(&moved)
                .unwrap()
                .thumbprint()
                .unwrap()
                .len(),
            43
        );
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
        for bytes in [&[][..], &unknown_tag, &short, &out_of_range, &[0x07; 31]] {
            let malformed = StoredDpopKeyError::Malformed;
            assert_eq!(
                DpopKey::from_bytes(bytes).err(),
                Some(malformed),
                "{} bytes",
                bytes.len()
            );
            assert_eq!(DpopKey::tag_stored_seed(bytes), Err(malformed));
        }
    }

    #[test]
    fn a_generated_key_is_a_p256_key_unless_asked_otherwise() {
        assert_eq!(
            DpopKey::generate(&axess_rng::testing::MockRng::new(13)).algorithm(),
            DpopAlgorithm::Es256
        );
    }
}
