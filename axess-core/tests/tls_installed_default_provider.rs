#![cfg(feature = "outbound-oauth")]
//! The HTTP clients run on the provider the process installed:
//! `install_default_provider` installs the default provider's key exchange
//! groups, and an egress client offers them in its hello. Its own test
//! binary, so that no other test installs a provider first.

mod client_hello;

use rustls::{CipherSuite, NamedGroup, SignatureScheme};

#[tokio::test]
async fn an_egress_client_on_the_installed_default_provider_offers_its_hybrid_groups() {
    assert_eq!(axess_core::tls::install_default_provider(), Ok(()));
    assert_eq!(
        axess_core::tls::install_default_provider(),
        Ok(()),
        "a second call finds the provider the first installed"
    );

    let hello = client_hello::of_an_egress_client().await;

    assert_eq!(
        hello.offered_groups,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::secp384r1,
        ]
    );
    assert_eq!(hello.agreed_group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(
        hello.offered_suites.first(),
        Some(&CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    assert_eq!(
        hello.agreed_suite,
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    // The default provider verifies the signatures rustls's does, P-256
    // among them.
    assert!(
        hello
            .offered_signature_schemes
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256),
        "{:?}",
        hello.offered_signature_schemes
    );
}
