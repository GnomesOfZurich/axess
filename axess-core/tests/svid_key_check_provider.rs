#![cfg(all(
    unix,
    feature = "spire",
    feature = "outbound-mtls",
    feature = "testing"
))]
//! The SPIRE client checks that an SVID's private key is its certificate's
//! with the provider it is given, `axess_core::tls::default_provider()`
//! unless told otherwise, whatever the process installed, and an SVID's
//! client configuration takes the provider it is passed. Its own test
//! binary, since it installs a process provider that loads no key.

use std::sync::Arc;

use axess_core::testing::MockClock;
use axess_core::testing::spire_agent::{FakeSpireAgent, FakeX509Svid};
use axess_core::workload::spire::{SpireClient, SpireError};
use axess_identity::TrustDomain;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::RootCertStore;
use rustls::crypto::{CryptoProvider, KeyProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::SigningKey;

const BILLING: &str = "spiffe://example.org/billing/acme";

/// A key provider that loads no key.
#[derive(Debug)]
struct NoKeys;

impl KeyProvider for NoKeys {
    fn load_private_key(
        &self,
        _: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        Err(rustls::Error::General(
            "this provider loads no key".to_owned(),
        ))
    }
}

static NO_KEYS: NoKeys = NoKeys;

/// aws-lc-rs with a key provider that loads no key.
fn loading_no_key() -> CryptoProvider {
    CryptoProvider {
        key_provider: &NO_KEYS,
        ..rustls::crypto::aws_lc_rs::default_provider()
    }
}

/// The trust domain's authority, DER, and an X.509 SVID it signed for
/// `BILLING`, as the agent serves it.
fn minted() -> (Vec<u8>, FakeX509Svid) {
    let authority_key =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("an authority key");
    let mut authority = CertificateParams::new(Vec::<String>::new()).expect("authority parameters");
    authority
        .distinguished_name
        .push(DnType::CommonName, "example.org authority");
    authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    authority.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let authority_der = authority
        .self_signed(&authority_key)
        .expect("an authority certificate")
        .der()
        .to_vec();
    let issuer = Issuer::new(authority, authority_key);

    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a workload key");
    let mut leaf = CertificateParams::new(Vec::<String>::new()).expect("leaf parameters");
    leaf.distinguished_name.push(DnType::CommonName, "workload");
    leaf.subject_alt_names = vec![SanType::URI(BILLING.try_into().expect("an IA5 string"))];
    leaf.is_ca = IsCa::NoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let leaf_der = leaf
        .signed_by(&key, &issuer)
        .expect("a leaf certificate")
        .der()
        .to_vec();
    let svid = FakeX509Svid {
        spiffe_id: BILLING.to_owned(),
        cert_chain_der: leaf_der,
        private_key_der: key.serialize_der(),
        bundle_der: authority_der.clone(),
        hint: String::new(),
    };
    (authority_der, svid)
}

#[tokio::test]
async fn an_svid_is_checked_with_the_provider_axess_names_whatever_the_process_installed() {
    loading_no_key()
        .install_default()
        .expect("the first provider this process installs");
    let (authority, served) = minted();
    let agent = FakeSpireAgent::start_tcp().expect("a fake agent");
    agent.set_x509_svids(&[served], &[]);
    let client = SpireClient::builder(
        agent.endpoint(),
        TrustDomain::new("example.org").expect("a trust domain"),
    )
    .with_clock(Arc::new(MockClock::at_reference()))
    .build();

    let context = client
        .fetch_x509_context()
        .await
        .expect("the SVID's key is checked with the provider axess names");
    assert_eq!(context.svid().spiffe_id().as_str(), BILLING);

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(authority))
        .expect("the authority as a root");
    let mtls = context
        .svid()
        .outbound_mtls_client()
        .expect("the SVID as a client certificate")
        .with_server_roots(roots);
    let provider = axess_core::tls::default_provider();
    let config = mtls
        .rustls_client_config(Arc::clone(&provider))
        .expect("a configuration whose provider loads the key");
    assert!(Arc::ptr_eq(config.crypto_provider(), &provider));
}

#[tokio::test]
async fn an_svid_is_checked_with_the_provider_the_client_is_given() {
    let (_, served) = minted();
    let agent = FakeSpireAgent::start_tcp().expect("a fake agent");
    agent.set_x509_svids(&[served], &[]);
    let client = SpireClient::builder(
        agent.endpoint(),
        TrustDomain::new("example.org").expect("a trust domain"),
    )
    .with_clock(Arc::new(MockClock::at_reference()))
    .with_crypto_provider(Arc::new(loading_no_key()))
    .build();

    match client.fetch_x509_context().await {
        Err(SpireError::Refused(text)) => assert!(
            text.contains("its private key is not usable") && text.contains("loads no key"),
            "{text}"
        ),
        other => panic!("expected the SVID refused, got {other:?}"),
    }
}
