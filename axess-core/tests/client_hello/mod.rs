//! One request from an egress client to a TLS server on a loopback port,
//! and what the client offered in its hello and agreed with the server.
//! The server offers every group and cipher suite rustls's aws-lc-rs
//! provider has, so what is agreed is what the client asked for, and
//! presents an ECDSA P-384 certificate signed with SHA-384, which every
//! provider in `axess_core::tls` verifies.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use axess_factors::egress::EgressPolicy;
use rcgen::{CertificateParams, KeyPair};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::Acceptor;
use rustls::{CipherSuite, NamedGroup, ServerConfig, SignatureScheme};

/// What the client offered and what the two ends agreed.
#[derive(Debug)]
pub struct Hello {
    /// The groups in the client's hello, in its order of preference.
    pub offered_groups: Vec<NamedGroup>,
    /// The cipher suites in the client's hello, in its order of preference.
    pub offered_suites: Vec<CipherSuite>,
    /// The signature schemes in the client's hello, in its order of
    /// preference.
    pub offered_signature_schemes: Vec<SignatureScheme>,
    /// The group the handshake agreed.
    pub agreed_group: Option<NamedGroup>,
    /// The cipher suite the handshake agreed.
    pub agreed_suite: Option<CipherSuite>,
}

/// Send one request through a client built by the unscreened egress policy,
/// on the process's installed provider, and return what its handshake
/// offered and agreed.
pub async fn of_an_egress_client() -> Hello {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("a key");
    let certificate = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .expect("certificate parameters")
        .self_signed(&key)
        .expect("a certificate");
    let root = certificate.der().clone();
    let every = CryptoProvider {
        cipher_suites: aws_lc_rs::ALL_CIPHER_SUITES.to_vec(),
        kx_groups: aws_lc_rs::ALL_KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    };
    let config = ServerConfig::builder_with_provider(Arc::new(every))
        .with_safe_default_protocol_versions()
        .expect("the server's protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .expect("the server's certificate");
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let port = listener.local_addr().expect("the port").port();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().map_err(|error| error.to_string())?;
        serve(stream, Arc::new(config))
    });

    let client = EgressPolicy::unscreened()
        .build_client(|settings| {
            settings
                .root_certificate(root)
                .timeout(Duration::from_secs(10))
        })
        .expect("a client on the installed provider");
    let answer = client
        .inner()
        .get(format!("https://127.0.0.1:{port}/"))
        .send()
        .await
        .expect("an answer");
    assert!(answer.status().is_success(), "{}", answer.status());

    server
        .join()
        .expect("the server thread")
        .expect("the server's side of the request")
}

/// Read the hello on `stream`, finish the handshake on `config`, answer the
/// request and return what the hello offered and the handshake agreed.
fn serve(mut stream: TcpStream, config: Arc<ServerConfig>) -> Result<Hello, String> {
    let mut acceptor = Acceptor::default();
    let accepted = loop {
        let read = acceptor
            .read_tls(&mut stream)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("the client closed before its hello".to_owned());
        }
        if let Some(accepted) = acceptor.accept().map_err(|(error, _)| error.to_string())? {
            break accepted;
        }
    };
    let hello = accepted.client_hello();
    let offered_groups = hello.named_groups().unwrap_or_default().to_vec();
    let offered_suites = hello.cipher_suites().to_vec();
    let offered_signature_schemes = hello.signature_schemes().to_vec();
    let mut connection = accepted
        .into_connection(config)
        .map_err(|(error, _)| error.to_string())?;
    let mut tls = rustls::Stream::new(&mut connection, &mut stream);
    let mut request = [0_u8; 4096];
    let read = tls.read(&mut request).map_err(|error| error.to_string())?;
    if read == 0 {
        return Err("the client sent no request".to_owned());
    }
    tls.write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n")
        .map_err(|error| error.to_string())?;
    tls.flush().map_err(|error| error.to_string())?;
    let agreed_group = connection
        .negotiated_key_exchange_group()
        .map(|group| group.name());
    let agreed_suite = connection
        .negotiated_cipher_suite()
        .map(|suite| suite.suite());
    connection.send_close_notify();
    // The client may have closed already; its answer is read.
    connection.complete_io(&mut stream).ok();
    Ok(Hello {
        offered_groups,
        offered_suites,
        offered_signature_schemes,
        agreed_group,
        agreed_suite,
    })
}
