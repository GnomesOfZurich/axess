#![cfg(feature = "outbound-oauth")]
//! The HTTP clients run on the provider the process installed:
//! `install_cnsa_transition_provider` installs the strict provider, and an
//! egress client offers its groups, its one cipher suite and its signature
//! schemes and no others.
//! Its own test binary, so that no other test installs a provider first.

mod client_hello;

use rustls::{CipherSuite, NamedGroup, SignatureScheme};

#[tokio::test]
async fn an_egress_client_on_the_installed_strict_provider_offers_only_its_groups() {
    assert_eq!(axess_core::tls::install_cnsa_transition_provider(), Ok(()));

    let hello = client_hello::of_an_egress_client().await;

    assert_eq!(
        hello.offered_groups,
        [
            NamedGroup::MLKEM1024,
            NamedGroup::secp384r1MLKEM1024,
            NamedGroup::secp384r1
        ]
    );
    assert_eq!(hello.agreed_group, Some(NamedGroup::MLKEM1024));
    assert_eq!(
        hello.offered_suites,
        [CipherSuite::TLS13_AES_256_GCM_SHA384]
    );
    assert_eq!(
        hello.agreed_suite,
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    assert_eq!(
        hello.offered_signature_schemes,
        [
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ML_DSA_87
        ]
    );
}
