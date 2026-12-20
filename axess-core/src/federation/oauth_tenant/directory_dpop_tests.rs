//! The algorithm a tenant's DPoP proofs are signed with: the record's pin,
//! or, without one, the choice the provider makes from what its IdP lists,
//! reaches the provider the directory builds.

use super::directory_tests::{directory, record, secret};
use super::*;
use crate::authn::ids::testing::tenant;
use axess_factors::oauth::{DpopAlgorithm, OAuthError};
use axess_testing::oauth_wiremock::{oauth_discovery_document, oauth_generate_rsa_keypair};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// An IdP that lists `algs` in `dpop_signing_alg_values_supported`, and its
/// issuer.
async fn idp_listing(algs: &[&str]) -> (MockServer, String) {
    // A directory discovers its providers with an HTTP client, which needs a
    // process-wide rustls provider that no other test is relied on for.
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    let issuer = server.uri();
    let mut document = oauth_discovery_document(&issuer);
    document["dpop_signing_alg_values_supported"] = json!(algs);
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(document))
        .mount(&server)
        .await;
    let (_, jwk, _) = oauth_generate_rsa_keypair();
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(&server)
        .await;
    (server, issuer)
}

/// The directory of [`directory`].
type Directory = StoredTenantOAuthProviders<MemoryTenantOAuthProviderStore>;

/// The algorithm `label`'s provider signs its DPoP proofs with.
async fn signs_with(directory: &Directory, label: &str) -> DpopAlgorithm {
    let provider = directory
        .provider(&tenant(label), "sso")
        .await
        .expect("built")
        .expect("a record");
    assert!(provider.binds_to_dpop(), "{label} binds its tokens");
    provider.dpop_algorithm()
}

/// Without a pin, a tenant's proofs are signed `ES384` where the IdP lists
/// it and `ES256` where it lists only that; a pin to either, where the IdP
/// lists both, is the algorithm the proofs are signed with.
#[tokio::test]
async fn a_tenant_record_pins_the_dpop_algorithm_or_takes_the_stronger_one_listed() {
    let (both, both_issuer) = idp_listing(&["ES256", "ES384"]).await;
    let (es256, es256_issuer) = idp_listing(&["ES256"]).await;
    let directory = directory();
    directory
        .upsert(record("acme", &both_issuer, "client-a", secret()))
        .await
        .unwrap();
    directory
        .upsert(record("beta", &es256_issuer, "client-b", secret()))
        .await
        .unwrap();
    for (label, client_id, pin) in [
        ("gamma", "client-c", DpopAlgorithm::Es256),
        ("delta", "client-d", DpopAlgorithm::Es384),
    ] {
        let mut pinned = record(label, &both_issuer, client_id, secret());
        pinned.dpop_algorithm = Some(pin);
        directory.upsert(pinned).await.unwrap();
    }

    assert_eq!(signs_with(&directory, "acme").await, DpopAlgorithm::Es384);
    assert_eq!(signs_with(&directory, "beta").await, DpopAlgorithm::Es256);
    assert_eq!(signs_with(&directory, "gamma").await, DpopAlgorithm::Es256);
    assert_eq!(signs_with(&directory, "delta").await, DpopAlgorithm::Es384);
    drop((both, es256));
}

/// A pin the IdP does not list is refused when the provider is built,
/// rather than signing proofs the IdP does not take.
#[tokio::test]
async fn a_tenant_record_pinned_to_an_algorithm_the_idp_does_not_list_is_refused() {
    let (server, issuer) = idp_listing(&["ES256"]).await;
    let directory = directory();
    let mut pinned = record("acme", &issuer, "client-a", secret());
    pinned.dpop_algorithm = Some(DpopAlgorithm::Es384);
    directory.upsert(pinned).await.unwrap();

    match directory.provider(&tenant("acme"), "sso").await {
        Err(OAuthError::Config(message)) => assert!(message.contains("ES384"), "{message}"),
        Err(other) => panic!("expected a Config refusal, got {other:?}"),
        Ok(_) => panic!("a pin the IdP does not list builds"),
    }
    drop(server);
}
