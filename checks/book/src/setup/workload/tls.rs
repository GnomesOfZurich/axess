//! A certificate authority, and a TLS server on loopback that asks its
//! clients for a certificate and hands it to the stack.

use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axess::client_address::TrustedProxies;
use axess::federation::mtls::{CertificateDer, CertifiedPeer, MtlsResolver};
use axess::stack::{IpPeer, Peer};
use axess::workload::{AuthWorkloadPrincipal, TrustDomain};
use axess::{AuthStack, Edge, Presented, WorkloadSteps};
use axum::extract::connect_info::Connected;
use axum::http::header::{HeaderValue, InvalidHeaderValue};
use axum::serve::{IncomingStream, Listener};
use axum::{Router, routing::get};
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, SanType,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, pem::PemObject as _};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

/// A certificate authority: that of a trust domain, or a private one.
pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    certificate: rcgen::Certificate,
}

/// A certificate an [`Authority`] issued, and its key.
pub struct Leaf {
    /// The certificate.
    pub certificate: CertificateDer<'static>,
    /// The certificate, PEM.
    pub certificate_pem: String,
    /// The private key, PKCS#8 PEM.
    pub key_pem: String,
    /// The private key, PKCS#8 DER.
    pub key_der: Vec<u8>,
}

impl Authority {
    /// An authority with a key of its own.
    pub fn new() -> Result<Self, rcgen::Error> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(Vec::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let certificate = params.self_signed(&key)?;
        Ok(Self {
            issuer: Issuer::new(params, key),
            certificate,
        })
    }

    /// The authority's certificate, PEM.
    pub fn pem(&self) -> String {
        self.certificate.pem()
    }

    /// The authority's certificate.
    pub fn der(&self) -> &CertificateDer<'static> {
        self.certificate.der()
    }

    /// The X.509-SVID of `spiffe_id`.
    pub fn svid(&self, spiffe_id: &str) -> Result<Leaf, rcgen::Error> {
        self.leaf(SanType::URI(spiffe_id.try_into()?))
    }

    /// The certificate of the server `localhost`.
    fn server(&self) -> Result<Leaf, rcgen::Error> {
        self.leaf(SanType::DnsName("localhost".try_into()?))
    }

    fn leaf(&self, name: SanType) -> Result<Leaf, rcgen::Error> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(Vec::new())?;
        params.subject_alt_names = vec![name];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let certificate = params.signed_by(&key, &self.issuer)?;
        Ok(Leaf {
            certificate: certificate.der().clone(),
            certificate_pem: certificate.pem(),
            key_pem: key.serialize_pem(),
            key_der: key.serialize_der(),
        })
    }

    /// The configuration of the server `localhost`, which admits the clients
    /// this authority issued a certificate for.
    pub fn server_config(&self) -> Result<Arc<ServerConfig>, Box<dyn Error>> {
        let mut clients = RootCertStore::empty();
        clients.add(self.der().clone())?;
        let provider = axess::tls::default_provider();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(clients.into(), provider.clone())
                .build()?;
        let server = self.server()?;
        let key = PrivateKeyDer::from_pem_slice(server.key_pem.as_bytes())?;
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server.certificate], key)?;
        Ok(Arc::new(config))
    }
}

/// The header in which Envoy passes the client's certificate: `Cert=` and the
/// PEM, percent-encoded.
pub fn forwarded(client: &Leaf) -> Result<HeaderValue, InvalidHeaderValue> {
    let encoded: String = client
        .certificate_pem
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => char::from(byte).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect();
    HeaderValue::from_str(&format!("Cert=\"{encoded}\""))
}

/// The chain in a header [`forwarded`] wrote.
pub fn extract_cert_from_terminator(value: &HeaderValue) -> Option<Vec<CertificateDer<'static>>> {
    let encoded = value
        .to_str()
        .ok()?
        .strip_prefix("Cert=\"")?
        .strip_suffix('"')?;
    let mut parts = encoded.split('%');
    let mut pem = parts.next()?.as_bytes().to_vec();
    for part in parts {
        pem.push(u8::from_str_radix(part.get(..2)?, 16).ok()?);
        pem.extend_from_slice(&part.as_bytes()[2..]);
    }
    CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .ok()
}

/// The connection of a client that finished the TLS handshake.
#[derive(Clone)]
struct TlsPeer {
    address: SocketAddr,
    chain: Option<Arc<[CertificateDer<'static>]>>,
}

impl Peer for TlsPeer {
    fn ip(&self) -> Option<IpAddr> {
        Some(self.peer_ip())
    }
}

impl IpPeer for TlsPeer {
    fn peer_ip(&self) -> IpAddr {
        self.address.ip()
    }
}

impl CertifiedPeer for TlsPeer {
    fn certificates(&self) -> Option<Arc<[CertificateDer<'static>]>> {
        self.chain.clone()
    }
}

impl Connected<IncomingStream<'_, TlsListener>> for TlsPeer {
    fn connect_info(stream: IncomingStream<'_, TlsListener>) -> Self {
        let (_, session) = stream.io().get_ref();
        Self {
            address: *stream.remote_addr(),
            chain: session.peer_certificates().map(Arc::from),
        }
    }
}

/// A TCP listener that answers the connections whose TLS handshake succeeds.
struct TlsListener {
    tcp: TcpListener,
    tls: TlsAcceptor,
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            if let Ok((stream, address)) = self.tcp.accept().await
                && let Ok(stream) = self.tls.accept(stream).await
            {
                return (stream, address);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

/// Serves `/data` over TLS on loopback until the process ends, and answers the
/// base of its URLs. The route is one of axess for the workloads of the tenant
/// `acme` under the trust domain `prod.example.com`: it answers the SPIFFE ID
/// in the client's certificate.
pub async fn serve(config: Arc<ServerConfig>) -> Result<String, Box<dyn Error>> {
    async fn data(caller: AuthWorkloadPrincipal) -> String {
        caller.workload_id.to_string()
    }

    let trust_domain = TrustDomain::new("prod.example.com")?;
    let edge = Edge::with_peer::<TlsPeer>(TrustedProxies::default()).peer_certificates();
    let stack = AuthStack::new((), edge);
    let svid = WorkloadSteps::with_certificates(move |_: &Presented<'_>, chain| {
        let tenants = super::tenants("acme");
        MtlsResolver::from_chain(chain, trust_domain.clone(), move |slug| {
            tenants.get(slug).copied()
        })
        .ok()
    });
    let routes = stack.workloads(svid, Router::new().route("/data", get(data)));
    let service = stack.edge(routes).serve().into_make_service();

    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("https://localhost:{}", tcp.local_addr()?.port());
    let listener = TlsListener {
        tcp,
        tls: TlsAcceptor::from(config),
    };
    tokio::spawn(async move { axum::serve(listener, service).await });
    Ok(base)
}
