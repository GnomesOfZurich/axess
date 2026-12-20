#![cfg(feature = "outbound-mtls")]
//! A TLS configuration axess builds takes its rustls provider as an
//! argument: with no provider installed in the process it neither panics
//! nor installs one. Its own test binary, so that no other test installs a
//! provider first.

use std::sync::Arc;

use axess_core::workload::outbound::mtls_client::OutboundMtlsClient;
use rcgen::{CertificateParams, KeyPair};
use rustls::crypto::CryptoProvider;

#[test]
fn a_client_configuration_takes_the_provider_passed_and_installs_none() {
    assert!(
        CryptoProvider::get_default().is_none(),
        "no provider is installed before the configuration is built"
    );
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = CertificateParams::new(vec!["downstream.example".to_owned()])
        .expect("certificate parameters")
        .self_signed(&key)
        .expect("a certificate")
        .pem();
    let client =
        OutboundMtlsClient::new_from_pem(certificate.as_bytes(), key.serialize_pem().as_bytes())
            .expect("the client material")
            .with_server_roots_pem(certificate.as_bytes())
            .expect("the server roots");
    let provider = axess_core::tls::default_provider();

    let config = client
        .rustls_client_config(Arc::clone(&provider))
        .expect("a configuration with no provider installed");

    assert!(Arc::ptr_eq(config.crypto_provider(), &provider));
    assert!(
        CryptoProvider::get_default().is_none(),
        "building the configuration installed a process provider"
    );
}

#[test]
fn the_default_provider_is_aws_lc_with_its_default_cipher_suites() {
    let named = axess_core::tls::default_provider();
    let aws_lc = rustls::crypto::aws_lc_rs::default_provider();
    let suites = |provider: &CryptoProvider| -> Vec<rustls::CipherSuite> {
        provider
            .cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .collect()
    };
    assert_eq!(suites(&named), suites(&aws_lc));
    assert_eq!(
        format!("{:?}", named.signature_verification_algorithms),
        format!("{:?}", aws_lc.signature_verification_algorithms)
    );
    assert_eq!(
        format!("{:?}", named.key_provider),
        format!("{:?}", aws_lc.key_provider)
    );
    assert_eq!(
        format!("{:?}", named.secure_random),
        format!("{:?}", aws_lc.secure_random)
    );
}
