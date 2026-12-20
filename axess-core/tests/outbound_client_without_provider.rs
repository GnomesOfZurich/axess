#![cfg(feature = "aws-sts")]
//! The HTTP client of a credential-bearing outbound client (the cloud STS
//! adapters, token exchange, stored delegation) runs on the rustls
//! provider the process installed. With none installed it is not built,
//! and the error names the missing provider. Its own test binary, so that
//! no other test installs a provider first.

use axess_core::workload::outbound::cloud_sts::aws::AwsStsClient;
use rustls::crypto::CryptoProvider;

#[test]
fn a_credential_bearing_client_with_no_installed_provider_is_refused() {
    assert!(
        CryptoProvider::get_default().is_none(),
        "no provider is installed before the client is built"
    );
    let refused = AwsStsClient::new().err().map(|e| e.to_string());
    assert!(
        refused
            .as_deref()
            .is_some_and(|text| text.contains("crypto provider")),
        "{refused:?}"
    );
    assert!(
        CryptoProvider::get_default().is_none(),
        "a refused build installed a provider"
    );
}
