//! The rustls cryptography provider: passed by value to the mTLS and SPIRE
//! configurations, and installed for the process for the HTTP and LDAP
//! clients.
//!
//! rustls keeps one provider for the whole process: the one an application
//! installs at start, which a configuration built without one reads. Where
//! none is installed, rustls installs the provider its crate features name
//! when they name exactly one, and panics when they name both aws-lc-rs and
//! ring.
//!
//! The mTLS and SPIRE configurations read no such slot. Each takes the
//! provider it is built with as an argument: with the `outbound-mtls`
//! feature, `OutboundMtlsClient::rustls_client_config`, and, with `spire`
//! beside it, the client and server configurations of
//! an X.509 source and the SPIFFE verifiers. The SPIRE client's check that
//! an SVID's private key is its certificate's loads the key with the
//! provider the client's builder is given,
//! [`crate::tls::default_provider`] unless told otherwise. What the process
//! installed, or did not install, changes none of them, and none of them
//! installs a provider.
//!
//! The other TLS clients axess builds run on the process's provider, and
//! on no other: the HTTP clients (OIDC discovery and key sets, the OAuth
//! and social-login token requests, the outbound OAuth client, token
//! exchange, stored delegation, the cloud STS adapters) and the LDAP
//! factor's TLS connection (`ldaps://` or STARTTLS). With none installed,
//! an HTTP client is not built (`ClientBuildError::NoCryptoProvider`) and a
//! TLS connection to the directory is refused (`LdapError::Config`); none
//! of them falls back to a provider of its own choosing, and no build of
//! axess names ring. So an application installs one at start, before it
//! builds a client: [`install_default_provider`] installs the default
//! provider and says when the process runs on another one, and a process
//! that runs on another provider on purpose installs that one with rustls.
//!
//! # Key exchange
//!
//! [`default_provider`] is aws-lc-rs with its key exchange groups set by
//! axess: the post-quantum hybrids X25519MLKEM768 and SecP256r1MLKEM768
//! (ML-KEM-768 beside a classical exchange, so the session stays secret
//! unless both are broken), then SECP384R1, in that order. The order is
//! axess's own, so it does not change with the rustls release or with the
//! rustls features another crate in the build turns on. A peer that
//! offers only X25519 or P-256 key exchange does not complete a handshake
//! on it; a deployment that must reach such a peer passes a provider with
//! the groups it needs. The hybrids are TLS 1.3 groups, so a TLS 1.2
//! handshake agrees SECP384R1.
//! Its cipher suites are rustls's aws-lc-rs defaults.
//!
//! The default provider's hybrid costs bytes and time on every full
//! handshake: against X25519 alone, its client hello is about 1.3 KB
//! larger, the P-384 key share rustls sends beside X25519MLKEM768's
//! included, and a server's first flight about 1.1 KB larger. The
//! security-posture chapter of the book gives a measurement.
//!
//! [`cnsa_transition_provider`] is the strict provider, held to the CNSA 2.0
//! transition set: ML-KEM-1024, then the hybrid SecP384r1MLKEM1024
//! (ML-KEM-1024 beside P-384), then SECP384R1, the one cipher suite
//! TLS13_AES_256_GCM_SHA384, so TLS 1.3 only, and certificate and handshake
//! signatures by ECDSA P-384 with SHA-384 or by ML-DSA-87 alone. It reaches
//! the HTTP and LDAP clients when it is the process's provider:
//! [`install_cnsa_transition_provider`] installs it.

use std::sync::{Arc, LazyLock};

use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{AlgorithmIdentifier, SignatureVerificationAlgorithm, alg_id};

/// aws-lc-rs as a rustls `CryptoProvider`, offering the key exchange
/// groups X25519MLKEM768, SecP256r1MLKEM768 and SECP384R1, in that order,
/// with rustls's default aws-lc-rs cipher suites: the provider axess is
/// built and tested with, for every configuration that takes one. See the
/// [module documentation](self) for what a peer must offer.
///
/// Each call makes a new value. It is not installed as the process's
/// provider: a configuration that takes a provider builds with the one it
/// is passed.
pub fn default_provider() -> Arc<CryptoProvider> {
    Arc::new(hybrid())
}

/// Installs the [default provider](default_provider) as the process's
/// rustls provider, and answers whether the process runs on it.
///
/// Call it once at start, before building an HTTP or LDAP client: each of
/// them runs on the process's provider and is refused while there is none
/// (see the [module documentation](self)).
///
/// A process keeps the first provider installed in it, and rustls installs
/// its own aws-lc-rs provider, without the hybrid groups in this order, the
/// first time any crate builds a configuration while none is installed: a
/// database driver or a gRPC client built before this call is enough. The
/// call is `Ok` when the process's provider offers the default provider's
/// groups, cipher suites and signature algorithms, in the same order,
/// whether this call installed it or an earlier one did, and
/// [`OtherProviderInstalled`] when it is another: the HTTP and LDAP clients
/// then run on that one.
///
/// ```
/// axess_core::tls::install_default_provider()
///     .expect("the HTTP and LDAP clients run on the default provider");
/// ```
///
/// # Errors
///
/// [`OtherProviderInstalled`] when the process runs on another provider,
/// installed before this call.
pub fn install_default_provider() -> Result<(), OtherProviderInstalled> {
    install(hybrid())
}

/// The default provider's value: aws-lc-rs with axess's key exchange
/// groups.
fn hybrid() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    }
}

/// aws-lc-rs as a rustls `CryptoProvider` held to the CNSA 2.0 transition
/// set: key exchange by ML-KEM-1024, then SecP384r1MLKEM1024, then
/// SECP384R1, the one cipher suite TLS13_AES_256_GCM_SHA384, so it speaks
/// TLS 1.3 only, and signatures by ECDSA P-384 with SHA-384 or by
/// ML-DSA-87 alone.
///
/// ML-KEM-1024 comes first because the CNSA 2.0 profile of TLS 1.3, an
/// IETF draft, requires it as the most preferred group and its key share
/// as the first a client sends. The hybrid pairs ML-KEM-1024 with P-384,
/// so its session keys stay secret unless both are broken; P-384 alone
/// reaches a server that has no ML-KEM.
///
/// A rustls client on this provider sends, in its first hello to a server,
/// a key share for ML-KEM-1024 first and one for another of its groups.
/// Once a full handshake has agreed a group, rustls's session store
/// remembers it, and the client's later hellos to that server send that
/// group's share alone, ML-KEM-1024 or not; a client with session
/// resumption turned off keeps no such memory. A server that agrees a group
/// the client sent no share for asks for it with a hello retry request,
/// which costs a round trip. A rustls server on it agrees ML-KEM-1024 or
/// the hybrid whenever the client offers either; with a client that offers
/// neither, such as one on the default provider, whose hybrids hold
/// ML-KEM-768, it agrees SECP384R1. A peer with none of the three groups,
/// or without AES-256-GCM over TLS 1.3, does not complete a handshake.
///
/// The signature limit holds for every certificate in the peer's chain
/// and for the peer's own handshake signature. A peer whose key, or whose
/// chain's signatures, are ECDSA on another curve or with another hash,
/// Ed25519 or RSA does not complete a handshake: the P-256 SVIDs that
/// SPIRE issues by default before 1.17 among them. rustls's aws-lc-rs
/// verifiers hold RSA to no key size floor above 2048 bits, so the strict
/// provider verifies no RSA signature.
///
/// Each call makes a new value. Pass it to a configuration that takes a
/// provider, or install it for the HTTP and LDAP clients with
/// [`install_cnsa_transition_provider`].
pub fn cnsa_transition_provider() -> Arc<CryptoProvider> {
    Arc::new(cnsa_transition())
}

/// Installs the [strict provider](cnsa_transition_provider) as the
/// process's rustls provider, and answers whether the process runs on it.
///
/// The HTTP and LDAP clients run on the process's provider, so this is how
/// the strict provider reaches discovery, key sets, token requests, token
/// exchange, the cloud STS adapters and the directory. Call it once at
/// start, in place of [`install_default_provider`], and stop when it
/// fails.
///
/// A process keeps the first provider installed in it, and rustls installs
/// its own aws-lc-rs provider the first time any crate builds a
/// configuration while none is installed: a database driver or a gRPC
/// client built before this call is enough. The call is `Ok` when the
/// process's provider offers the strict provider's groups, cipher suite and
/// signature algorithms, in the same order, whether this call installed it
/// or an earlier one did, and [`OtherProviderInstalled`] when it is
/// another.
///
/// ```
/// axess_core::tls::install_cnsa_transition_provider()
///     .expect("the HTTP and LDAP clients run on the strict provider");
/// ```
///
/// # Errors
///
/// [`OtherProviderInstalled`] when the process runs on another provider,
/// installed before this call.
pub fn install_cnsa_transition_provider() -> Result<(), OtherProviderInstalled> {
    install(cnsa_transition())
}

/// Installs `provider` as the process's rustls provider, and answers
/// whether the process runs on one that makes its choices.
fn install(provider: CryptoProvider) -> Result<(), OtherProviderInstalled> {
    let choices = provider.clone();
    if provider.install_default().is_ok() {
        return Ok(());
    }
    // A provider is installed: the process's first, or one another thread
    // installed since.
    match CryptoProvider::get_default() {
        Some(installed) if same_choices(installed, &choices) => Ok(()),
        _ => Err(OtherProviderInstalled),
    }
}

/// The process runs on another rustls provider than the one an installer
/// of this module was called for, installed before the call: the HTTP and
/// LDAP clients run on that provider, not on the one asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the process runs on another rustls provider than the one asked for")]
pub struct OtherProviderInstalled;

/// Whether `one` and `other` offer the same cipher suites, key exchange
/// groups and signature algorithms, in the same order.
fn same_choices(one: &CryptoProvider, other: &CryptoProvider) -> bool {
    let suites = |provider: &CryptoProvider| {
        provider
            .cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .collect::<Vec<_>>()
    };
    let groups = |provider: &CryptoProvider| {
        provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect::<Vec<_>>()
    };
    let chains = |provider: &CryptoProvider| {
        provider
            .signature_verification_algorithms
            .all
            .iter()
            .map(|verifier| (verifier.public_key_alg_id(), verifier.signature_alg_id()))
            .collect::<Vec<_>>()
    };
    suites(one) == suites(other)
        && groups(one) == groups(other)
        && chains(one) == chains(other)
        && one.signature_verification_algorithms.supported_schemes()
            == other.signature_verification_algorithms.supported_schemes()
}

/// The strict provider's value: aws-lc-rs with ML-KEM-1024,
/// SecP384r1MLKEM1024 and P-384 key exchange, AES-256-GCM over TLS 1.3,
/// and ECDSA P-384 with SHA-384 and ML-DSA-87 signatures.
fn cnsa_transition() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        // ML-KEM-1024 first, as the CNSA 2.0 profile of TLS 1.3 requires:
        // the most preferred group, and the first key share. rustls sends
        // its key shares in this order, so the first is ML-KEM-1024 whichever
        // second share it picks. The hybrid, the stronger, stands before
        // SECP384R1.
        kx_groups: vec![
            kx_group::MLKEM1024,
            kx_group::SECP384R1MLKEM1024,
            kx_group::SECP384R1,
        ],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: CNSA_SIGNATURES.as_slice(),
            mapping: CNSA_SIGNATURE_SCHEMES.as_slice(),
        },
        ..aws_lc_rs::default_provider()
    }
}

/// Verifiers of one kind of signature.
type Verifiers = Vec<&'static dyn SignatureVerificationAlgorithm>;

/// The strict provider's verifiers of ECDSA P-384 with SHA-384.
static ECDSA_P384_SHA384: LazyLock<Verifiers> =
    LazyLock::new(|| aws_lc_rs_verifiers(alg_id::ECDSA_P384, alg_id::ECDSA_SHA384));

/// The strict provider's verifiers of ML-DSA-87.
static ML_DSA_87: LazyLock<Verifiers> =
    LazyLock::new(|| aws_lc_rs_verifiers(alg_id::ML_DSA_87, alg_id::ML_DSA_87));

/// Every verifier of the strict provider, for certificate chains.
static CNSA_SIGNATURES: LazyLock<Verifiers> = LazyLock::new(|| {
    ECDSA_P384_SHA384
        .iter()
        .chain(ML_DSA_87.iter())
        .copied()
        .collect()
});

/// A handshake signature scheme and its verifiers.
type Scheme = (
    SignatureScheme,
    &'static [&'static dyn SignatureVerificationAlgorithm],
);

/// The handshake signature schemes of the strict provider, in its order of
/// preference, each with its verifiers.
static CNSA_SIGNATURE_SCHEMES: LazyLock<Vec<Scheme>> = LazyLock::new(|| {
    vec![
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            ECDSA_P384_SHA384.as_slice(),
        ),
        (SignatureScheme::ML_DSA_87, ML_DSA_87.as_slice()),
    ]
});

/// rustls's aws-lc-rs verifiers of signatures by the public key algorithm
/// `key` with the signature algorithm `signature`.
fn aws_lc_rs_verifiers(key: AlgorithmIdentifier, signature: AlgorithmIdentifier) -> Verifiers {
    aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .all
        .iter()
        .copied()
        .filter(|verifier| {
            verifier.public_key_alg_id() == key && verifier.signature_alg_id() == signature
        })
        .collect()
}
