//! The JWS algorithms a verifier accepts, and the smallest RSA key it
//! trusts, as one typed value.
//!
//! A [`JwsPolicy`] is what [`verify_jwt`](super::validation::verify_jwt) and
//! [`JwtVerifier`](super::verifier::JwtVerifier) verify under. It holds a
//! non-empty set of asymmetric algorithms and a minimum RSA modulus. It cannot
//! hold an `HS*` algorithm: a key set is public, so a shared-secret key in it
//! verifies for anyone who can read the set. It cannot accept nothing: every
//! constructor and every narrowing that would leave no algorithm is an error.
//! Its RSA floor is never under [`MIN_RSA_BITS`].
//!
//! Three presets cover the usual cases:
//!
//! - [`JwsPolicy::default()`]: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`,
//!   `PS512`, `ES256` and `ES384`, with RSA keys of at least 2048 bits. These
//!   are the algorithms mainstream identity providers sign with. `EdDSA` is
//!   not in it: a deployment that wants Ed25519 names it.
//! - [`JwsPolicy::cnsa_transition()`]: `ES384`, `PS384`, `PS512`, `RS384` and
//!   `RS512`, with RSA keys of at least 3072 bits: the SHA-384 and stronger
//!   algorithms, and the key sizes, that the NSA's CNSA suite names for
//!   systems on their way to it.
//! - [`JwsPolicy::fapi2()`]: `PS256`, `ES256` and `EdDSA`, the algorithms FAPI
//!   2.0 permits, with RSA keys of at least 2048 bits.
//!
//! ```
//! use axess_factors::jwt::policy::JwsPolicy;
//! use jsonwebtoken::Algorithm;
//!
//! // The FAPI profile, narrowed to the one algorithm an IdP signs with and
//! // to RSA keys of 3072 bits or more.
//! let policy = JwsPolicy::fapi2()
//!     .restrict_to([Algorithm::PS256])?
//!     .with_min_rsa_bits(3072)?;
//! assert!(policy.allows(Algorithm::PS256));
//! assert!(!policy.allows(Algorithm::ES256));
//! assert_eq!(policy.min_rsa_bits(), 3072);
//!
//! // A symmetric algorithm and an empty set are refused.
//! assert!(JwsPolicy::new([Algorithm::HS256]).is_err());
//! assert!(JwsPolicy::new([]).is_err());
//! # Ok::<(), axess_factors::jwt::policy::JwsPolicyError>(())
//! ```

use jsonwebtoken::Algorithm;

/// The smallest RSA modulus, in bits, that any [`JwsPolicy`] accepts: the
/// floor of [`JwsPolicy::default()`], and the least that
/// [`JwsPolicy::with_min_rsa_bits`] takes. NIST SP 800-131A disallows
/// signing with a smaller RSA key.
pub const MIN_RSA_BITS: u32 = 2048;

/// The largest RSA floor, in bits, that [`JwsPolicy::with_min_rsa_bits`]
/// takes. Neither crypto backend verifies under a larger key, so a higher
/// floor would refuse every RSA key while its algorithms stayed listed.
///
/// The ID tokens of an OAuth or OIDC login have a lower ceiling: they are
/// verified by `openidconnect` on `rsa` 0.9, which reads no RSA key over
/// 4096 bits, whichever backend is named. Such a key of the IdP's set is
/// dropped from the ID-token verifier with a warning, and building a
/// provider whose ID-token policy is above 4096 bits while it leaves an RSA
/// algorithm for ID tokens is refused (`OAuthProviderBuilder::with_id_token_policy`).
/// Logout tokens and JARM responses verify RSA keys up to this ceiling.
pub const MAX_RSA_BITS: u32 = 8192;

/// Every algorithm a policy can hold, in the order
/// [`JwsPolicy::algorithms`] lists them.
const ALGORITHMS: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// The bit that stands for `algorithm` in a policy's set; zero for one no
/// policy can hold (`HS*`, and any algorithm `jsonwebtoken` adds later).
const fn bit(algorithm: Algorithm) -> u16 {
    match algorithm {
        Algorithm::RS256 => 1 << 0,
        Algorithm::RS384 => 1 << 1,
        Algorithm::RS512 => 1 << 2,
        Algorithm::PS256 => 1 << 3,
        Algorithm::PS384 => 1 << 4,
        Algorithm::PS512 => 1 << 5,
        Algorithm::ES256 => 1 << 6,
        Algorithm::ES384 => 1 << 7,
        Algorithm::EdDSA => 1 << 8,
        _ => 0,
    }
}

/// The set of `algorithms`, as a policy holds it.
const fn mask_of(algorithms: &[Algorithm]) -> u16 {
    let mut mask = 0;
    let mut i = 0;
    while i < algorithms.len() {
        mask |= bit(algorithms[i]);
        i += 1;
    }
    mask
}

/// Why a [`JwsPolicy`] could not be built or narrowed. A policy that would
/// accept nothing, or accept a key or algorithm this crate never verifies
/// under, is refused by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JwsPolicyError {
    /// No algorithm was given: a policy that accepts no token is refused.
    #[error("a JWS policy needs at least one algorithm: one with none would accept no token")]
    Empty,

    /// The algorithm is not an asymmetric signature algorithm, so a public
    /// key set cannot verify it: `HS256`, `HS384` and `HS512` are keyed by a
    /// secret, and a key set is public.
    #[error(
        "{0:?} is not an asymmetric signature algorithm: a JWS policy holds RS*, PS*, \
         ES256, ES384 and EdDSA only, since a key set is public"
    )]
    NotAsymmetric(Algorithm),

    /// Narrowing left no algorithm: the two sets share none. A policy that
    /// accepts nothing is refused rather than built.
    #[error("the algorithms share none: narrowing would leave a JWS policy that accepts no token")]
    NoCommonAlgorithm,

    /// The RSA floor is under [`MIN_RSA_BITS`].
    #[error("an RSA floor of {0} bits is under the least a JWS policy takes, {MIN_RSA_BITS} bits")]
    RsaFloorTooLow(u32),

    /// The RSA floor is above [`MAX_RSA_BITS`], past every key either
    /// backend verifies under.
    #[error(
        "an RSA floor of {0} bits is above {MAX_RSA_BITS} bits, the largest key either \
         crypto backend verifies under"
    )]
    RsaFloorTooHigh(u32),
}

/// The JWS algorithms a verifier accepts, and the smallest RSA modulus it
/// trusts. See the [module](self) for the presets.
///
/// Always non-empty, never symmetric, and its RSA floor is between
/// [`MIN_RSA_BITS`] and [`MAX_RSA_BITS`]: no constructor or narrowing
/// builds one that is not.
///
/// Serialised as its algorithms by JOSE name and its floor,
/// `{"algorithms": ["PS256", "EdDSA"], "min_rsa_bits": 3072}`, and read back
/// through [`new`](Self::new) and [`with_min_rsa_bits`](Self::with_min_rsa_bits),
/// so a stored policy either constructor refuses does not read. A stored
/// policy without `min_rsa_bits` reads with [`MIN_RSA_BITS`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(into = "StoredPolicy", try_from = "StoredPolicy")]
pub struct JwsPolicy {
    /// One bit per algorithm, as [`bit`] assigns them. Never zero.
    algorithms: u16,
    /// The smallest RSA modulus a key may have, in bits.
    min_rsa_bits: u32,
}

/// The serialised form of a [`JwsPolicy`].
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredPolicy {
    algorithms: Vec<Algorithm>,
    #[serde(default = "min_rsa_bits_default")]
    min_rsa_bits: u32,
}

/// [`MIN_RSA_BITS`], for a stored policy that names no floor.
fn min_rsa_bits_default() -> u32 {
    MIN_RSA_BITS
}

impl From<JwsPolicy> for StoredPolicy {
    fn from(policy: JwsPolicy) -> Self {
        Self {
            algorithms: policy.algorithms().collect(),
            min_rsa_bits: policy.min_rsa_bits,
        }
    }
}

impl TryFrom<StoredPolicy> for JwsPolicy {
    type Error = JwsPolicyError;

    fn try_from(stored: StoredPolicy) -> Result<Self, Self::Error> {
        JwsPolicy::new(stored.algorithms)?.with_min_rsa_bits(stored.min_rsa_bits)
    }
}

impl std::fmt::Debug for JwsPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwsPolicy")
            .field("algorithms", &self.algorithms().collect::<Vec<_>>())
            .field("min_rsa_bits", &self.min_rsa_bits)
            .finish()
    }
}

impl std::fmt::Display for JwsPolicy {
    /// The algorithms in order, then the RSA floor:
    /// `PS256, ES256 (RSA keys of at least 2048 bits)`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, algorithm) in self.algorithms().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{algorithm:?}")?;
        }
        write!(f, " (RSA keys of at least {} bits)", self.min_rsa_bits)
    }
}

impl Default for JwsPolicy {
    /// `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256` and
    /// `ES384`, with RSA keys of at least [`MIN_RSA_BITS`].
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl JwsPolicy {
    /// [`JwsPolicy::default()`] as a constant.
    const DEFAULT: Self = Self::from_parts(
        &[
            Algorithm::RS256,
            Algorithm::RS384,
            Algorithm::RS512,
            Algorithm::PS256,
            Algorithm::PS384,
            Algorithm::PS512,
            Algorithm::ES256,
            Algorithm::ES384,
        ],
        MIN_RSA_BITS,
    );

    /// A policy of `algorithms` with the floor `min_rsa_bits`, for this
    /// crate's constants: each list is asymmetric and non-empty, which the
    /// tests hold every constant to.
    pub(crate) const fn from_parts(algorithms: &[Algorithm], min_rsa_bits: u32) -> Self {
        Self {
            algorithms: mask_of(algorithms),
            min_rsa_bits,
        }
    }

    /// A policy of `algorithms`, with RSA keys of at least [`MIN_RSA_BITS`].
    ///
    /// # Errors
    ///
    /// [`JwsPolicyError::Empty`] when no algorithm is given, and
    /// [`JwsPolicyError::NotAsymmetric`] for `HS256`, `HS384` or `HS512`.
    pub fn new(algorithms: impl IntoIterator<Item = Algorithm>) -> Result<Self, JwsPolicyError> {
        let mut mask = 0;
        for algorithm in algorithms {
            match bit(algorithm) {
                0 => return Err(JwsPolicyError::NotAsymmetric(algorithm)),
                b => mask |= b,
            }
        }
        if mask == 0 {
            return Err(JwsPolicyError::Empty);
        }
        Ok(Self {
            algorithms: mask,
            min_rsa_bits: MIN_RSA_BITS,
        })
    }

    /// `ES384`, `PS384`, `PS512`, `RS384` and `RS512`, with RSA keys of at
    /// least 3072 bits: the SHA-384 and stronger algorithms and the key
    /// sizes the CNSA suite names, for a deployment on its way to it.
    pub const fn cnsa_transition() -> Self {
        Self::from_parts(
            &[
                Algorithm::ES384,
                Algorithm::PS384,
                Algorithm::PS512,
                Algorithm::RS384,
                Algorithm::RS512,
            ],
            3072,
        )
    }

    /// `PS256`, `ES256` and `EdDSA`, the algorithms the FAPI 2.0 Security
    /// Profile permits for signatures, with RSA keys of at least
    /// [`MIN_RSA_BITS`]. Narrow it with [`restrict_to`](Self::restrict_to)
    /// to the ones an identity provider uses.
    pub const fn fapi2() -> Self {
        Self::from_parts(
            &[Algorithm::PS256, Algorithm::ES256, Algorithm::EdDSA],
            MIN_RSA_BITS,
        )
    }

    /// This policy with RSA keys of at least `bits`.
    ///
    /// # Errors
    ///
    /// [`JwsPolicyError::RsaFloorTooLow`] under [`MIN_RSA_BITS`], and
    /// [`JwsPolicyError::RsaFloorTooHigh`] above [`MAX_RSA_BITS`].
    pub fn with_min_rsa_bits(self, bits: u32) -> Result<Self, JwsPolicyError> {
        if bits < MIN_RSA_BITS {
            return Err(JwsPolicyError::RsaFloorTooLow(bits));
        }
        if bits > MAX_RSA_BITS {
            return Err(JwsPolicyError::RsaFloorTooHigh(bits));
        }
        Ok(Self {
            min_rsa_bits: bits,
            ..self
        })
    }

    /// This policy with only those of its algorithms that `algorithms`
    /// names; the RSA floor stays. An algorithm the policy does not hold
    /// adds nothing.
    ///
    /// # Errors
    ///
    /// [`JwsPolicyError::NoCommonAlgorithm`] when none of `algorithms` is in
    /// the policy.
    pub fn restrict_to(
        self,
        algorithms: impl IntoIterator<Item = Algorithm>,
    ) -> Result<Self, JwsPolicyError> {
        let named = algorithms.into_iter().fold(0, |mask, a| mask | bit(a));
        self.with_algorithms_masked(named)
    }

    /// The algorithms both policies hold, under the higher of the two RSA
    /// floors.
    ///
    /// # Errors
    ///
    /// [`JwsPolicyError::NoCommonAlgorithm`] when the two share no
    /// algorithm.
    pub fn intersect(&self, other: &Self) -> Result<Self, JwsPolicyError> {
        Ok(Self {
            min_rsa_bits: self.min_rsa_bits.max(other.min_rsa_bits),
            ..self.with_algorithms_masked(other.algorithms)?
        })
    }

    /// This policy's algorithms that are also in `mask`.
    fn with_algorithms_masked(self, mask: u16) -> Result<Self, JwsPolicyError> {
        match self.algorithms & mask {
            0 => Err(JwsPolicyError::NoCommonAlgorithm),
            algorithms => Ok(Self { algorithms, ..self }),
        }
    }

    /// Whether a token signed under `algorithm` may verify. Never true for
    /// `HS*`.
    pub fn allows(&self, algorithm: Algorithm) -> bool {
        self.algorithms & bit(algorithm) != 0
    }

    /// The algorithms in the policy: `RS*`, then `PS*`, then `ES256`,
    /// `ES384` and `EdDSA`, each that the policy holds.
    pub fn algorithms(&self) -> impl Iterator<Item = Algorithm> + use<> {
        let mask = self.algorithms;
        ALGORITHMS.into_iter().filter(move |a| mask & bit(*a) != 0)
    }

    /// The smallest RSA modulus, in bits, a key may have.
    pub fn min_rsa_bits(&self) -> u32 {
        self.min_rsa_bits
    }
}

/// The length in bits of the RSA modulus a JWK's `n` member carries
/// (base64url without padding, big-endian, RFC 7518 section 6.3.1.1),
/// leading zero bytes not counted, so a padded encoding of a short key does
/// not pass for a long one. `None` when `n` is not base64url.
pub(crate) fn rsa_modulus_bits(n: &str) -> Option<u32> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(n)
        .ok()?;
    unsigned_bits(&bytes)
}

/// The length in bits of the unsigned big-endian integer `bytes`, leading
/// zero bytes not counted; `None` past `u32::MAX` bits.
pub(crate) fn unsigned_bits(bytes: &[u8]) -> Option<u32> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let significant = &bytes[start..];
    let unused = significant.first().map_or(0, |top| top.leading_zeros());
    let bits = u32::try_from(significant.len()).ok()?.checked_mul(8)?;
    Some(bits - unused)
}

#[cfg(test)]
mod tests;
