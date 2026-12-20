#![cfg(feature = "egress")]
//! Whom a client the egress policy builds believes: the trust anchors are a
//! choice on the policy (the platform's store by default, the bundled web
//! roots behind `bundled-roots`, or a set of the deployment's own), and a
//! client's settings may replace them or add a root beside them. Each choice
//! accepts a server whose certificate chains to its own store and refuses
//! one that chains elsewhere; a set with no certificate in it is refused
//! when it is made, and a handshake fetches nothing.

use std::time::Duration;

use axess_factors::egress::{EgressClient, EgressPolicy, TrustAnchors, TrustAnchorsError};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// A private certificate authority: its certificate as PEM and DER, and the
/// issuer that signs a server certificate under it.
struct Authority {
    pem: String,
    der: CertificateDer<'static>,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

fn authority(name: &str) -> Authority {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let certificate = params.self_signed(&key).unwrap();
    Authority {
        pem: certificate.pem(),
        der: certificate.der().clone(),
        issuer: rcgen::Issuer::new(params, key),
    }
}

/// A server certificate for `localhost` under `authority`, and its key.
fn server_certificate(authority: &Authority) -> (CertificateDer<'static>, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let certificate = params.signed_by(&key, &authority.issuer).unwrap();
    (certificate.der().clone(), key.serialize_der())
}

/// Answer every request on a loopback port with `200 ok`, over TLS under a
/// certificate `authority` issued. Returns the port.
async fn serve_under(authority: &Authority) -> u16 {
    let (certificate, key) = server_certificate(authority);
    serve(vec![certificate, authority.der.clone()], key).await
}

/// Answer every request on a loopback port with `200 ok`, over TLS,
/// presenting `chain` (the server's certificate first) and holding `key`.
/// Returns the port.
async fn serve(chain: Vec<CertificateDer<'static>>, key: Vec<u8>) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let provider = std::sync::Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(chain, PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))
        .expect("server certificate");
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut request = [0u8; 2048];
                if tls.read(&mut request).await.is_err() {
                    return;
                }
                let response =
                    "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
                if tls.write_all(response.as_bytes()).await.is_ok() {
                    tls.shutdown().await.ok();
                }
            });
        }
    });
    port
}

/// Whether `client` completes a request to the server on `port`: a client
/// that does not believe the server's certificate fails the handshake.
async fn reaches(client: &EgressClient, port: u16) -> bool {
    client
        .inner()
        .get(format!("https://localhost:{port}/"))
        .send()
        .await
        .is_ok_and(|response| response.status().is_success())
}

/// The policy for these tests: unscreened, so a loopback server over HTTPS
/// is reachable and the trust anchors alone decide.
fn policy() -> EgressPolicy {
    EgressPolicy::unscreened()
}

fn client(policy: &EgressPolicy) -> EgressClient {
    policy
        .build_client(|settings| settings.timeout(Duration::from_secs(5)))
        .expect("a client")
}

#[test]
fn a_set_of_anchors_with_no_certificate_in_it_is_refused() {
    assert_eq!(
        TrustAnchors::from_pem(b""),
        Err(TrustAnchorsError::NoCertificate)
    );
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    assert_eq!(
        TrustAnchors::from_pem(key.serialize_pem().as_bytes()),
        Err(TrustAnchorsError::NoCertificate),
        "a private key is no trust anchor"
    );
    assert_eq!(
        TrustAnchors::from_pem(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"),
        Err(TrustAnchorsError::Malformed)
    );
}

#[test]
fn the_policy_trusts_the_platform_store_until_told_otherwise() {
    let own = TrustAnchors::from_pem(authority("own root").pem.as_bytes()).unwrap();
    assert_eq!(
        EgressPolicy::screened().trust_anchors(),
        &TrustAnchors::platform()
    );
    assert_eq!(
        EgressPolicy::default().trust_anchors(),
        &TrustAnchors::default()
    );
    assert_eq!(TrustAnchors::default(), TrustAnchors::platform());
    assert_eq!(
        EgressPolicy::unscreened()
            .with_trust_anchors(own.clone())
            .trust_anchors(),
        &own
    );
}

#[tokio::test]
async fn the_deployment_s_own_anchors_accept_a_server_under_them_and_no_other() {
    install_provider();
    let ours = authority("our root");
    let theirs = authority("their root");
    let port = serve_under(&ours).await;

    let trusting =
        policy().with_trust_anchors(TrustAnchors::from_pem(ours.pem.as_bytes()).unwrap());
    let other = policy().with_trust_anchors(TrustAnchors::from_pem(theirs.pem.as_bytes()).unwrap());

    assert!(
        reaches(&client(&trusting), port).await,
        "our own root was not trusted"
    );
    assert!(
        !reaches(&client(&other), port).await,
        "a server under a root outside the set was trusted"
    );
}

#[tokio::test]
async fn the_platform_store_refuses_a_private_root_until_it_is_named_beside_it() {
    install_provider();
    let ours = authority("our root");
    let port = serve_under(&ours).await;
    let platform = policy().with_trust_anchors(TrustAnchors::platform());

    assert!(
        !reaches(&client(&platform), port).await,
        "the platform store trusted a private root"
    );
    let beside = platform
        .build_client(|settings| {
            settings
                .timeout(Duration::from_secs(5))
                .root_certificate(ours.der.clone())
        })
        .unwrap();
    assert!(
        reaches(&beside, port).await,
        "the root named beside the store was not trusted"
    );
}

#[cfg(feature = "bundled-roots")]
#[tokio::test]
async fn the_bundled_roots_refuse_a_private_root_until_it_is_named_beside_them() {
    install_provider();
    let ours = authority("our root");
    let port = serve_under(&ours).await;
    let bundled = policy().with_trust_anchors(TrustAnchors::bundled());

    assert!(
        !reaches(&client(&bundled), port).await,
        "the bundled roots trusted a private root"
    );
    let beside = bundled
        .build_client(|settings| {
            settings
                .timeout(Duration::from_secs(5))
                .root_certificate(ours.der.clone())
        })
        .unwrap();
    assert!(
        reaches(&beside, port).await,
        "the root named beside the bundle was not trusted"
    );
}

#[tokio::test]
async fn a_client_s_own_anchors_replace_the_policy_s() {
    install_provider();
    let ours = authority("our root");
    let theirs = authority("their root");
    let port = serve_under(&ours).await;
    let other = policy().with_trust_anchors(TrustAnchors::from_pem(theirs.pem.as_bytes()).unwrap());

    let replaced = other
        .build_client(|settings| {
            settings
                .timeout(Duration::from_secs(5))
                .trust_anchors(TrustAnchors::from_pem(ours.pem.as_bytes()).unwrap())
        })
        .unwrap();
    assert!(
        reaches(&replaced, port).await,
        "the client's own anchors were not used"
    );
    assert!(
        !reaches(&client(&other), port).await,
        "the policy's anchors trusted a server outside them"
    );
}

#[tokio::test]
async fn a_root_that_is_not_a_certificate_is_refused_when_the_client_is_built() {
    install_provider();
    let refused = policy().build_client(|settings| {
        settings.root_certificate(CertificateDer::from(b"not a certificate".to_vec()))
    });
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.to_string().contains("TLS")),
        "{refused:?}"
    );
}

/// A certificate that names where its issuer and its revocation list may
/// be fetched gives each handshake a URL of the server's choosing. Whom a
/// client believes is decided in process, from the anchors it was built
/// with: the handshake requests nothing, whatever the anchors are, so a
/// screened client reaches no address beside the one its policy checked.
#[tokio::test]
async fn a_handshake_fetches_nothing_the_server_s_certificate_names() {
    install_provider();
    let root = authority("our root");
    let intermediate = intermediate_under(&root);

    // Whatever reaches this listener was fetched by the verification.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    probe.set_nonblocking(true).unwrap();
    let fetch_url = format!(
        "http://127.0.0.1:{}/issuer.cer",
        probe.local_addr().unwrap().port()
    );

    // The server presents its own certificate without the intermediate, so
    // a verifier that completes a chain by fetching would fetch it.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
        &[1, 3, 6, 1, 5, 5, 7, 1, 1],
        ca_issuers_access(&fetch_url),
    )];
    params.crl_distribution_points = vec![rcgen::CrlDistributionPoint {
        uris: vec![fetch_url.clone()],
    }];
    let leaf = params.signed_by(&key, &intermediate).unwrap();
    let port = serve(vec![leaf.der().clone()], key.serialize_der()).await;

    let mut anchors = vec![TrustAnchors::from_pem(root.pem.as_bytes()).unwrap()];
    anchors.push(TrustAnchors::platform());
    #[cfg(feature = "bundled-roots")]
    anchors.push(TrustAnchors::bundled());
    for trust in anchors {
        let client = policy()
            .with_trust_anchors(trust.clone())
            .build_client(|settings| {
                settings
                    .timeout(Duration::from_secs(15))
                    .root_certificate(root.der.clone())
            })
            .expect("a client");
        let _ = reaches(&client, port).await;
        assert!(
            probe.accept().is_err(),
            "verifying under {trust:?} fetched a URL the server's certificate names"
        );
    }
}

/// An intermediate authority under `root`, as the issuer of a server
/// certificate.
fn intermediate_under(root: &Authority) -> rcgen::Issuer<'static, rcgen::KeyPair> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "our intermediate");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.use_authority_key_identifier_extension = true;
    params.signed_by(&key, &root.issuer).unwrap();
    rcgen::Issuer::new(params, key)
}

/// The DER of an authority information access extension that names `url`
/// as where the certificate's issuer may be fetched (RFC 5280, 4.2.2.1).
fn ca_issuers_access(url: &str) -> Vec<u8> {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let length = u8::try_from(content.len()).expect("a short value");
        assert!(length < 0x80, "a short value");
        [&[tag, length][..], content].concat()
    }
    let ca_issuers = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02];
    let access = tlv(
        0x30,
        &[&ca_issuers[..], &tlv(0x86, url.as_bytes())].concat(),
    );
    tlv(0x30, &access)
}

const CERT_FILE_PROBE_FLAG: &str = "AXESS_TRUST_ANCHORS_CERT_FILE_PROBE";
const CERT_FILE_PROBE: &str = "ssl_cert_file_replaces_the_platform_store";

/// `SSL_CERT_FILE`, when set, is the platform store: its certificates are
/// the roots, and the system's are not read. A file with no certificate in
/// it leaves no root at all, so the client is refused when it is built.
///
/// The variable is read when a client is built, and setting one in this
/// process is not safe beside other threads, so each case runs in a child
/// process that this binary starts with the variable set.
#[test]
fn ssl_cert_file_replaces_the_platform_store() {
    if let Ok(case) = std::env::var(CERT_FILE_PROBE_FLAG) {
        probe_cert_file(&case);
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "axess-factors-trust-anchors-cert-file-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    for case in ["named", "empty"] {
        let file = dir.join(format!("{case}.pem"));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                CERT_FILE_PROBE,
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CERT_FILE_PROBE_FLAG, case)
            .env("SSL_CERT_FILE", &file)
            .env_remove("SSL_CERT_DIR")
            .status()
            .unwrap();
        assert!(status.success(), "the {case} case failed");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// One case of [`ssl_cert_file_replaces_the_platform_store`], in the child.
/// The file `SSL_CERT_FILE` names is written here, before any client is
/// built, so it holds a root this process can serve under.
fn probe_cert_file(case: &str) {
    install_provider();
    let file = std::env::var_os("SSL_CERT_FILE").expect("the file is named");
    let platform = policy().with_trust_anchors(TrustAnchors::platform());
    if case == "empty" {
        std::fs::write(&file, b"").unwrap();
        let refused = platform.build_client(|settings| settings);
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.to_string().contains("holds no certificate")),
            "a platform store read from an empty file was not refused: {refused:?}"
        );
        return;
    }
    let ours = authority("our root");
    std::fs::write(&file, ours.pem.as_bytes()).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let port = serve_under(&ours).await;
        assert!(
            reaches(&client(&platform), port).await,
            "the root in the file SSL_CERT_FILE names was not trusted"
        );
    });
}

/// Install the process's rustls crypto provider, as an application does at
/// start: every client the egress policy builds runs on it.
fn install_provider() {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
}
