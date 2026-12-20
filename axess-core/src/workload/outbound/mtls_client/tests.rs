//! Tests for the outbound mTLS client.
//!
//! Cert generation uses `rcgen` (dev-dep) so each test owns its
//! cert/key material. End-to-end TLS handshake testing is out of
//! scope: that's rustls's own test surface; here we exercise the
//! construction API + error cases. No test installs a process
//! provider: each configuration takes the one it is given.

use super::*;
use rcgen::{CertificateParams, KeyPair};

fn self_signed_pem() -> (String, String) {
    let params = CertificateParams::new(vec!["axess-test.example".to_string()])
        .expect("CertificateParams::new");
    let key_pair =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("KeyPair::generate_for");
    let cert = params.self_signed(&key_pair).expect("self_signed");
    (cert.pem(), key_pair.serialize_pem())
}

#[test]
fn new_from_pem_parses_valid_pair() {
    let (cert_pem, key_pem) = self_signed_pem();
    let client = OutboundMtlsClient::new_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
        .expect("must parse a valid self-signed cert + key");
    assert_eq!(client.cert_chain().len(), 1);
}

#[test]
fn new_from_pem_rejects_empty_cert_chain() {
    let (_, key_pem) = self_signed_pem();
    let err = OutboundMtlsClient::new_from_pem(b"", key_pem.as_bytes())
        .expect_err("empty cert PEM must reject");
    assert!(
        matches!(err, MtlsClientError::CertParse(_)),
        "expected CertParse, got {err:?}"
    );
}

#[test]
fn new_from_pem_rejects_missing_key() {
    let (cert_pem, _) = self_signed_pem();
    let err = OutboundMtlsClient::new_from_pem(cert_pem.as_bytes(), b"")
        .expect_err("empty key PEM must reject");
    assert!(
        matches!(err, MtlsClientError::KeyParse(_)),
        "expected KeyParse, got {err:?}"
    );
}

#[test]
fn new_from_pem_rejects_wrong_block_type_for_cert() {
    // A PRIVATE KEY block where the caller swapped cert + key by
    // mistake. `CertificateDer::pem_slice_iter` filters by section
    // type, so this yields zero items and surfaces as CertParse.
    let (_, key_pem) = self_signed_pem();
    let err = OutboundMtlsClient::new_from_pem(key_pem.as_bytes(), key_pem.as_bytes())
        .expect_err("PRIVATE KEY in cert slot must reject");
    assert!(
        matches!(err, MtlsClientError::CertParse(_)),
        "expected CertParse, got {err:?}"
    );
}

#[test]
fn with_server_roots_pem_populates_root_store() {
    let (cert_pem, key_pem) = self_signed_pem();
    let client = OutboundMtlsClient::new_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
        .expect("parse client material");

    // The same cert serves as a root in tests; adopters would supply
    // the IdP / counterparty CA bundle here.
    let client = client
        .with_server_roots_pem(cert_pem.as_bytes())
        .expect("roots PEM must parse");
    assert!(client.server_roots().is_some(), "roots must be set");
}

#[test]
fn with_server_roots_pem_rejects_empty_bundle() {
    let (cert_pem, key_pem) = self_signed_pem();
    let client = OutboundMtlsClient::new_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
        .expect("parse client material");
    let err = client
        .with_server_roots_pem(b"")
        .expect_err("empty roots PEM must reject");
    assert!(
        matches!(err, MtlsClientError::RootsParse(_)),
        "expected RootsParse, got {err:?}"
    );
}

#[test]
fn rustls_client_config_requires_server_roots() {
    let (cert_pem, key_pem) = self_signed_pem();
    let client = OutboundMtlsClient::new_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
        .expect("parse client material");

    let err = client
        .rustls_client_config(crate::tls::default_provider())
        .expect_err("missing server roots must reject");
    assert!(
        matches!(err, MtlsClientError::ClientConfig(_)),
        "expected ClientConfig, got {err:?}"
    );
}

#[test]
fn rustls_client_config_builds_with_cert_chain_and_roots() {
    let (cert_pem, key_pem) = self_signed_pem();
    let client = OutboundMtlsClient::new_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
        .expect("parse client material")
        .with_server_roots_pem(cert_pem.as_bytes())
        .expect("roots parse");

    drop(
        client
            .rustls_client_config(crate::tls::default_provider())
            .expect("ClientConfig must build with valid material + roots"),
    );
    // `ClientConfig` exposes very little for direct inspection; the
    // fact that `with_client_auth_cert` accepted the pair is the
    // contract we care about here (key matches cert, signature
    // algorithm is supported by the provider passed).
}

#[test]
fn rustls_client_config_is_built_with_the_provider_it_is_given() {
    let (cert_pem, key_pem) = self_signed_pem();
    let client = OutboundMtlsClient::new_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
        .expect("parse client material")
        .with_server_roots_pem(cert_pem.as_bytes())
        .expect("roots parse");
    let provider = crate::tls::default_provider();

    let config = client
        .rustls_client_config(Arc::clone(&provider))
        .expect("a configuration");
    assert!(Arc::ptr_eq(config.crypto_provider(), &provider));
}

#[test]
fn a_provider_that_serves_no_tls_version_is_an_error_and_no_panic() {
    let (cert_pem, key_pem) = self_signed_pem();
    let client = OutboundMtlsClient::new_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
        .expect("parse client material")
        .with_server_roots_pem(cert_pem.as_bytes())
        .expect("roots parse");
    let no_suites = rustls::crypto::CryptoProvider {
        cipher_suites: Vec::new(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    };

    let err = client
        .rustls_client_config(Arc::new(no_suites))
        .expect_err("a provider with no cipher suite builds nothing");
    assert!(
        matches!(err, MtlsClientError::ClientConfig(_)),
        "expected ClientConfig, got {err:?}"
    );
}

#[test]
fn new_from_der_round_trips_pem_input() {
    let (cert_pem, key_pem) = self_signed_pem();
    let pem_built = OutboundMtlsClient::new_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
        .expect("parse from pem");

    // Re-build from the DER bytes the PEM-parse extracted.
    let cert_chain_der: Vec<CertificateDer<'static>> = pem_built.cert_chain().to_vec();
    let key_der = pem_built.private_key().clone_key();

    let der_built = OutboundMtlsClient::new_from_der(cert_chain_der, key_der)
        .expect("new_from_der accepts the same material");
    assert_eq!(der_built.cert_chain().len(), 1);
}

#[test]
fn new_from_der_rejects_empty_chain() {
    let (cert_pem, key_pem) = self_signed_pem();
    let pem_built =
        OutboundMtlsClient::new_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).expect("parse");
    let key_der = pem_built.private_key().clone_key();

    let err = OutboundMtlsClient::new_from_der(Vec::new(), key_der)
        .expect_err("empty DER cert chain must reject");
    assert!(
        matches!(err, MtlsClientError::CertParse(_)),
        "expected CertParse, got {err:?}"
    );
}
