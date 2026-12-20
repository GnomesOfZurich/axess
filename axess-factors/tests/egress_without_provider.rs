#![cfg(feature = "egress")]
//! An HTTP client the egress policy builds runs on the rustls provider the
//! process installed. With none installed the build is refused, naming the
//! missing provider, rather than made on a provider reqwest picks, and the
//! refusal installs none, whichever trust anchors the client is to believe.
//! Its own test binary, so that no other test installs a provider first.

use axess_factors::egress::{EgressPolicy, TrustAnchors};
use tokio_rustls::rustls::crypto::CryptoProvider;

/// Every choice of trust anchors this build offers.
fn every_choice_of_anchors() -> Vec<TrustAnchors> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let root = rcgen::CertificateParams::new(vec!["root.example".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let choices = vec![
        TrustAnchors::platform(),
        TrustAnchors::from_pem(root.pem().as_bytes()).unwrap(),
    ];
    #[cfg(feature = "bundled-roots")]
    let choices = [choices, vec![TrustAnchors::bundled()]].concat();
    choices
}

#[test]
fn a_client_with_no_installed_provider_is_refused_and_installs_none() {
    assert!(
        CryptoProvider::get_default().is_none(),
        "no provider is installed before the clients are built"
    );
    for anchors in every_choice_of_anchors() {
        for policy in [
            EgressPolicy::screened(),
            EgressPolicy::screened_allowing_loopback_http(),
            EgressPolicy::unscreened(),
        ] {
            let policy = policy.with_trust_anchors(anchors.clone());
            let refused = policy
                .build_client(|settings| settings)
                .err()
                .map(|e| e.to_string());
            assert!(
                refused
                    .as_deref()
                    .is_some_and(|text| text.contains("crypto provider")),
                "{policy:?}: {refused:?}"
            );
        }
    }
    assert!(
        CryptoProvider::get_default().is_none(),
        "a refused build installed a provider"
    );
}
