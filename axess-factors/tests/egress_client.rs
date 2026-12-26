#![cfg(feature = "oidc")]
//! A client the policy built keeps the policy whatever settings the caller
//! adds to it: the settings on offer are named (timeouts, a `User-Agent`, a
//! trusted root certificate, a client certificate), and none of them can
//! route a name past the connect-time address screen. That a caller cannot
//! pin a name to an address of its own is a compile-time property, shown on
//! `ClientSettings`; this file shows that the settings on offer leave the
//! screen in place, and that a root named in the settings is trusted.

use axess_factors::egress::EgressPolicy;
use std::net::TcpListener;
use std::time::Duration;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// A self-signed client certificate and its key.
fn client_identity() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["client.example".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// A self-signed certificate for `localhost`, as the root a client is told
/// to trust, with the certificate and its key as a TLS server presents them.
fn private_root() -> (CertificateDer<'static>, CertificateDer<'static>, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (cert.der().clone(), cert.der().clone(), key.serialize_der())
}

/// Serve `body` as the answer to every request on a loopback port, over TLS
/// under `certificate`. Returns the port. A client that does not trust the
/// certificate never gets past the handshake.
async fn serve_over_tls(
    certificate: CertificateDer<'static>,
    key: Vec<u8>,
    body: impl Fn(u16) -> String + Send + 'static,
) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let provider = std::sync::Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .expect("server certificate");
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let body = body(port);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, body) = (acceptor.clone(), body.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut request = [0u8; 2048];
                if tls.read(&mut request).await.is_err() {
                    return;
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                if tls.write_all(response.as_bytes()).await.is_ok() {
                    tls.shutdown().await.ok();
                }
            });
        }
    });
    port
}

/// Every message in an error's chain, outermost first.
fn messages(err: &dyn std::error::Error) -> Vec<String> {
    let mut out = vec![err.to_string()];
    let mut next = err.source();
    while let Some(e) = next {
        out.push(e.to_string());
        next = e.source();
    }
    out
}

/// With every setting the surface offers in place, a name that resolves to
/// loopback is still refused at connect time, by the name of the range.
#[tokio::test]
async fn every_setting_on_offer_leaves_the_resolver_screen_in_place() {
    install_provider();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (chain, key) = client_identity();
    let client = EgressPolicy::screened()
        .build_client(|settings| {
            settings
                .timeout(Duration::from_secs(3))
                .connect_timeout(Duration::from_secs(2))
                .user_agent("egress-test/1.0")
                .root_certificate(private_root().0)
                .client_certificate(chain, key)
        })
        .unwrap();

    let err = client
        .inner()
        .get(format!("http://localhost:{port}/"))
        .send()
        .await
        .expect_err("a screened client reached a loopback name");

    let chain = messages(&err);
    assert!(
        chain.iter().any(|m| m.contains("loopback")),
        "the refusal does not name the range: {chain:?}"
    );
    assert!(
        listener.accept().is_err(),
        "the screened client connected to loopback"
    );
}

/// The client carries the policy it was built under.
#[test]
fn a_screened_client_reports_its_policy() {
    install_provider();
    let client = EgressPolicy::unscreened()
        .build_client(|settings| settings.timeout(Duration::from_secs(1)))
        .unwrap();

    assert_eq!(client.policy(), &EgressPolicy::unscreened());
}

/// An identity provider whose certificate chains to a private root is
/// reached by a client that names the root in its settings, and by no
/// other: the discovery document arrives through the first and the second
/// fails the handshake. The root widens whom the client believes; the
/// policy it was built under is unchanged.
#[tokio::test]
async fn a_private_root_named_in_the_settings_is_trusted_and_only_then() {
    install_provider();
    use axess_factors::oidc::{DiscoveryDocument, OidcError};
    let (root, certificate, key) = private_root();
    let port = serve_over_tls(certificate, key, |port| {
        axess_testing::oauth_wiremock::oauth_discovery_document(&format!(
            "https://localhost:{port}"
        ))
        .to_string()
    })
    .await;
    let issuer = format!("https://localhost:{port}");
    let trusting = EgressPolicy::unscreened()
        .build_client(|settings| {
            settings
                .timeout(Duration::from_secs(5))
                .root_certificate(root)
        })
        .unwrap();
    let plain = EgressPolicy::unscreened()
        .build_client(|settings| settings.timeout(Duration::from_secs(5)))
        .unwrap();

    let document = DiscoveryDocument::fetch(&issuer, &trusting)
        .await
        .expect("the client was told to trust this root");
    assert_eq!(document.issuer, issuer);
    assert_eq!(trusting.policy(), &EgressPolicy::unscreened());

    let refused = DiscoveryDocument::fetch(&issuer, &plain)
        .await
        .expect_err("a certificate from an unknown root was trusted");
    assert!(
        matches!(refused, OidcError::DiscoveryFetch(_)),
        "{refused:?}"
    );
}

/// A client the policy built hands a redirect back as the answer and does
/// not follow it, whichever trust anchors it believes: the second endpoint
/// is never asked.
#[tokio::test]
async fn a_redirect_is_handed_back_and_not_followed() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    install_provider();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/elsewhere", server.uri())),
        )
        .mount(&server)
        .await;
    Mock::given(path("/elsewhere"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    for policy in [
        EgressPolicy::screened_allowing_loopback_http(),
        EgressPolicy::unscreened(),
    ] {
        let client = policy.build_credential_client(|settings| settings).unwrap();
        let answer = client
            .inner()
            .post(format!("{}/token", server.uri()))
            .body("grant_type=client_credentials")
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status().as_u16(), 307, "{policy:?}");
    }
}

/// A server that stalls is given up on at the client's request timeout.
#[tokio::test]
async fn a_stalled_answer_ends_at_the_request_timeout() {
    use wiremock::{Mock, MockServer, ResponseTemplate};
    install_provider();
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(10)))
        .mount(&server)
        .await;
    let client = EgressPolicy::screened_allowing_loopback_http()
        .build_client(|settings| settings.timeout(Duration::from_millis(300)))
        .unwrap();

    let err = client
        .inner()
        .get(server.uri())
        .send()
        .await
        .expect_err("a stalled answer was waited out");

    assert!(err.is_timeout(), "{err:?}");
}

/// The client certificate a caller names reaches the TLS settings: its own
/// key builds a client, and another key's is refused by name.
#[test]
fn a_client_certificate_is_taken_with_its_own_key_alone() {
    install_provider();
    let ((chain, key), (_, other)) = (client_identity(), client_identity());
    let build = |chain, key| {
        EgressPolicy::screened().build_client(|settings| {
            settings
                .timeout(Duration::from_secs(1))
                .client_certificate(chain, key)
        })
    };
    assert!(build(chain.clone(), key).is_ok());
    let refused = build(chain, other).expect_err("a key of another certificate");
    assert!(
        matches!(refused, axess_factors::egress::ClientBuildError::Tls(_)),
        "{refused:?}"
    );
}

/// Install the process's rustls crypto provider, as an application does at
/// start: every client the egress policy builds runs on it.
fn install_provider() {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
}
