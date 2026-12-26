//! Whom a client the egress policy builds believes: the certificate
//! authorities a server's certificate must chain to, and the rustls
//! configuration that holds the client to them.

use std::sync::Arc;

use rustls::ClientConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::platform;

/// The certificate authorities a client the egress policy builds believes:
/// one of three, chosen on the policy
/// ([`EgressPolicy::with_trust_anchors`](super::EgressPolicy::with_trust_anchors))
/// or for one client
/// ([`ClientSettings::trust_anchors`](super::ClientSettings::trust_anchors)).
///
/// - [`platform`](Self::platform), the default: the roots of the operating
///   system's trust store (the system keychain on macOS, the certificate
///   store on Windows, the CA bundle the system installs on Linux), read
///   when a client is built. A deployment that adds or removes a root in the
///   system store changes whom a client built after it believes. When the
///   environment sets `SSL_CERT_FILE` (a PEM file) or `SSL_CERT_DIR` (a
///   list of directories), the certificates there are read in place of the
///   system's, on every operating system: whoever sets either variable for
///   the process decides whom these clients believe.
/// - `bundled` (`bundled-roots` feature): the Mozilla root program's
///   authorities, compiled into the binary from the `webpki-roots` crate,
///   the same on every host and in a container with no CA bundle.
/// - [`from_pem`](Self::from_pem): the deployment's own set, and no other
///   authority, for an identity provider under a private certificate
///   authority.
///
/// Whichever the choice, rustls checks a server's certificate against the
/// anchors itself, and the operating system's verifier is not asked: a
/// handshake makes no request of its own (no fetch of an issuer or a
/// revocation list the certificate names), so it reaches no address beside
/// the one the policy checked. No revocation is checked, and a server must
/// send the intermediates its certificate needs.
///
/// A set with no certificate in it trusts no server and is refused when it
/// is made ([`TrustAnchorsError::NoCertificate`]). A platform store that
/// holds no certificate, as on a Linux host or in a container with no CA
/// bundle installed, or that cannot be read, is refused when a client is
/// built ([`ClientBuildError::Tls`](super::ClientBuildError::Tls)); see
/// [`platform`](Self::platform).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrustAnchors {
    source: Source,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
enum Source {
    #[default]
    Platform,
    #[cfg(feature = "bundled-roots")]
    Bundled,
    Own(Arc<[CertificateDer<'static>]>),
}

impl TrustAnchors {
    /// The roots of the operating system's trust store, read when a client
    /// is built, or of the files `SSL_CERT_FILE` and `SSL_CERT_DIR` name in
    /// its place when either is set. The default.
    ///
    /// Which roots that is differs by system:
    ///
    /// - On macOS, the roots the trust settings trust for TLS: the user's
    ///   settings stand over the administrator's, and those over the
    ///   system's, so a root one of them marks as never to be trusted is
    ///   left out. If a domain or the settings of one certificate cannot be
    ///   read, the reading is made again up to three times, after pauses of
    ///   350 ms in all, and then the client is refused with what failed: the
    ///   unread settings may distrust a root the others trust. A domain with no
    ///   settings is not a failure.
    /// - On Windows, the certificates of the current user's `ROOT` store
    ///   that are in their validity period and may be used for server
    ///   authentication. Windows' list of untrusted certificates (the
    ///   `Disallowed` store) is **not** read: a root distrusted only there
    ///   is trusted here, until it is removed from `ROOT`. A store that
    ///   cannot be opened is tried again and refused as on macOS.
    /// - On Linux and other Unix systems, and on every system where one of
    ///   the two variables is set, the certificates of the files. A file
    ///   cannot say that a root is distrusted; a root is distrusted by its
    ///   absence. A file or directory that cannot be read is a warning
    ///   (`axess::egress`) while another certificate was found, and refuses
    ///   the client otherwise.
    ///
    /// The reading holds the calling thread: see
    /// [`EgressPolicy::build_client`](super::EgressPolicy::build_client).
    #[must_use]
    pub const fn platform() -> Self {
        Self {
            source: Source::Platform,
        }
    }

    /// The Mozilla root program's authorities, bundled into the binary
    /// (`bundled-roots` feature): the same on every host, whatever its own
    /// store holds.
    #[cfg(feature = "bundled-roots")]
    #[must_use]
    pub const fn bundled() -> Self {
        Self {
            source: Source::Bundled,
        }
    }

    /// The certificates in `pem` (every `CERTIFICATE` section; anything
    /// else in it is passed over), and no other authority.
    ///
    /// # Errors
    ///
    /// [`TrustAnchorsError::NoCertificate`] when `pem` holds no
    /// certificate, [`TrustAnchorsError::Malformed`] when a section does not
    /// decode, and [`TrustAnchorsError::NotATrustAnchor`] when a certificate
    /// cannot serve as a root.
    pub fn from_pem(pem: &[u8]) -> Result<Self, TrustAnchorsError> {
        let certificates = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| TrustAnchorsError::Malformed)?;
        if certificates.is_empty() {
            return Err(TrustAnchorsError::NoCertificate);
        }
        root_store(Vec::new(), &certificates).map_err(|_| TrustAnchorsError::NotATrustAnchor)?;
        Ok(Self {
            source: Source::Own(certificates.into()),
        })
    }

    /// The rustls configuration of a client that believes these anchors and
    /// `extra_roots` beside them, on `provider`, presenting `identity` when
    /// it is given. HTTP/1.1 is the protocol offered, as the HTTP client
    /// speaks no other.
    pub(super) fn client_config(
        &self,
        provider: Arc<CryptoProvider>,
        extra_roots: Vec<CertificateDer<'static>>,
        identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    ) -> Result<ClientConfig, rustls::Error> {
        let versions =
            ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()?;
        let verified = match &self.source {
            Source::Platform => {
                // The store is read as roots, and rustls's own verifier checks
                // the server against them here. The operating system's
                // verifier is not asked: on some systems it fetches what a
                // server's certificate names (a missing issuer, a revocation
                // list), and those requests would pass outside the policy.
                versions.with_root_certificates(platform::roots(&platform::Host, extra_roots)?)
            }
            #[cfg(feature = "bundled-roots")]
            Source::Bundled => versions.with_root_certificates(root_store(
                webpki_roots::TLS_SERVER_ROOTS.to_vec(),
                &extra_roots,
            )?),
            Source::Own(certificates) => versions.with_root_certificates(root_store(
                Vec::new(),
                &[&certificates[..], &extra_roots[..]].concat(),
            )?),
        };
        let mut config = match identity {
            Some((chain, key)) => verified.with_client_auth_cert(chain, key)?,
            None => verified.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

/// A root store of `anchors` with `certificates` added.
fn root_store(
    anchors: Vec<rustls::pki_types::TrustAnchor<'static>>,
    certificates: &[CertificateDer<'static>],
) -> Result<rustls::RootCertStore, rustls::Error> {
    let mut store = rustls::RootCertStore { roots: anchors };
    for certificate in certificates {
        store.add(certificate.clone())?;
    }
    Ok(store)
}

/// A set of trust anchors could not be made from the PEM given. The error
/// names the reason, never a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TrustAnchorsError {
    /// The PEM holds no certificate: a set with none in it trusts no
    /// server.
    #[error("trust anchors refused: the PEM holds no certificate")]
    NoCertificate,
    /// A section of the PEM does not decode.
    #[error("trust anchors refused: the PEM does not decode")]
    Malformed,
    /// A certificate in the PEM cannot serve as a root.
    #[error("trust anchors refused: a certificate cannot serve as a root")]
    NotATrustAnchor,
}
