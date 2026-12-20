//! The JWS algorithms a DPoP proof (RFC 9449) is signed with here, and the
//! set of them a resource server accepts.

use crate::jwk_ec::EcCurve;

/// A JWS algorithm a DPoP proof is signed with: ECDSA over a NIST curve.
///
/// The client signs with the algorithm of its [`DpopKey`](super::DpopKey)'s
/// curve, and a verifier accepts the algorithms its [`DpopAlgorithms`] name.
/// serde writes and reads it by its JWS [`name`](Self::name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum DpopAlgorithm {
    /// `ES256`: ECDSA over P-256 with SHA-256. Every FAPI 2.0 server
    /// accepts it.
    #[serde(rename = "ES256")]
    Es256,
    /// `ES384`: ECDSA over P-384 with SHA-384, the curve CNSA 2.0 names.
    #[serde(rename = "ES384")]
    Es384,
}

impl DpopAlgorithm {
    /// Both algorithms, the stronger first.
    pub const ALL: [Self; 2] = [Self::Es384, Self::Es256];

    /// The algorithm's JWS name, as a proof's `alg` header and a server's
    /// `dpop_signing_alg_values_supported` spell it.
    pub const fn name(self) -> &'static str {
        self.curve().jws_algorithm()
    }

    /// The algorithm whose JWS name is `name`, or `None` for any other.
    pub fn from_name(name: &str) -> Option<Self> {
        EcCurve::from_jws_algorithm(name).map(Self::for_curve)
    }

    /// The curve the algorithm signs over.
    pub const fn curve(self) -> EcCurve {
        match self {
            Self::Es256 => EcCurve::P256,
            Self::Es384 => EcCurve::P384,
        }
    }

    /// The algorithm that signs over `curve`.
    pub const fn for_curve(curve: EcCurve) -> Self {
        match curve {
            EcCurve::P256 => Self::Es256,
            EcCurve::P384 => Self::Es384,
        }
    }

    /// The algorithm as `jsonwebtoken` names it.
    pub(crate) const fn jws(self) -> jsonwebtoken::Algorithm {
        match self {
            Self::Es256 => jsonwebtoken::Algorithm::ES256,
            Self::Es384 => jsonwebtoken::Algorithm::ES384,
        }
    }
}

/// The algorithms a DPoP verifier accepts: never empty.
///
/// The default is `ES256` alone, the algorithm every DPoP client signs
/// with. A server that takes P-384 proofs names `ES384` as well
/// (`DpopAlgorithms::only(DpopAlgorithm::Es256).with(DpopAlgorithm::Es384)`),
/// or alone. The set is built only by naming algorithms, so no value of it
/// accepts nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DpopAlgorithms {
    es256: bool,
    es384: bool,
}

impl Default for DpopAlgorithms {
    /// `ES256` alone.
    fn default() -> Self {
        Self::only(DpopAlgorithm::Es256)
    }
}

impl DpopAlgorithms {
    /// The set that holds `algorithm` and nothing else.
    pub const fn only(algorithm: DpopAlgorithm) -> Self {
        Self {
            es256: false,
            es384: false,
        }
        .with(algorithm)
    }

    /// This set with `algorithm` added.
    pub const fn with(self, algorithm: DpopAlgorithm) -> Self {
        match algorithm {
            DpopAlgorithm::Es256 => Self {
                es256: true,
                ..self
            },
            DpopAlgorithm::Es384 => Self {
                es384: true,
                ..self
            },
        }
    }

    /// Whether the set holds `algorithm`.
    pub const fn contains(self, algorithm: DpopAlgorithm) -> bool {
        match algorithm {
            DpopAlgorithm::Es256 => self.es256,
            DpopAlgorithm::Es384 => self.es384,
        }
    }

    /// The algorithms of the set, the stronger first.
    pub fn iter(self) -> impl Iterator<Item = DpopAlgorithm> {
        DpopAlgorithm::ALL
            .into_iter()
            .filter(move |algorithm| self.contains(*algorithm))
    }

    /// The set's algorithms as the `algs` parameter of a
    /// `WWW-Authenticate: DPoP` challenge spells them (RFC 9449 section
    /// 7.1): their names, the stronger first, separated by a space.
    pub fn challenge_algs(self) -> String {
        self.iter()
            .map(DpopAlgorithm::name)
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Every algorithm the client half signs with and a verifier may be told to
/// accept: `ES384` and `ES256`.
pub const DPOP_SIGNING_ALGS: DpopAlgorithms =
    DpopAlgorithms::only(DpopAlgorithm::Es384).with(DpopAlgorithm::Es256);
