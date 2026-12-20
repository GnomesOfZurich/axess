//! What a tenant's ID tokens verify under: the record's JWS policy and its
//! choice on ID tokens keyed by the client secret reach the provider the
//! directory builds.

use super::directory_tests::{directory, record, secret};
use super::*;
use crate::authn::ids::testing::tenant;
use axess_factors::jwt::policy::JwsPolicy;
use axess_factors::oauth::OAuthError;
use axess_testing::oauth_wiremock::oauth_discovery_document;
use jsonwebtoken::Algorithm;
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// An IdP that advertises `algs` for ID tokens and publishes an Ed25519 key,
/// and its issuer.
async fn idp_advertising(algs: &[&str]) -> (MockServer, String) {
    // A directory discovers its providers with an HTTP client, which needs a
    // process-wide rustls provider that no other test is relied on for.
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    let issuer = server.uri();
    let mut document = oauth_discovery_document(&issuer);
    document["id_token_signing_alg_values_supported"] = json!(algs);
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(document))
        .mount(&server)
        .await;
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "kid": "ed-key",
        "x": "GX9rI-FshTLGq8g4-s1ep4m-DHaykgM0A5v6iz02jWE",
    });
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(&server)
        .await;
    (server, issuer)
}

/// The directory of [`directory`].
type Directory = StoredTenantOAuthProviders<MemoryTenantOAuthProviderStore>;

/// The refusal text of building `label`'s provider, or `None` when it
/// builds.
async fn refusal(directory: &Directory, label: &str) -> Option<String> {
    match directory.provider(&tenant(label), "sso").await {
        Ok(Some(_)) => None,
        Ok(None) => panic!("{label} has a record"),
        Err(OAuthError::Config(message)) => Some(message),
        Err(other) => panic!("expected a Config refusal for {label}, got {other:?}"),
    }
}

/// An IdP that advertises only `EdDSA` shares no algorithm with the default
/// policy: a record without a policy of its own is refused, and one whose
/// policy names `EdDSA` builds.
#[tokio::test]
async fn a_tenant_record_names_an_id_token_algorithm_the_default_policy_lacks() {
    let (server, issuer) = idp_advertising(&["EdDSA"]).await;
    let directory = directory();
    directory
        .upsert(record("acme", &issuer, "client-a", secret()))
        .await
        .unwrap();
    let mut named = record("beta", &issuer, "client-b", secret());
    named.id_tokens.policy = Some(JwsPolicy::new([Algorithm::EdDSA]).unwrap());
    directory.upsert(named).await.unwrap();

    let message = refusal(&directory, "acme").await.expect("refused");
    assert!(message.contains("EdDSA"), "{message}");
    assert_eq!(refusal(&directory, "beta").await, None);
    drop(server);
}

/// An IdP that advertises only `HS256` for ID tokens keys them by the client
/// secret: a record that does not allow that is refused, and one that does
/// builds.
#[tokio::test]
async fn a_tenant_record_allows_id_tokens_keyed_by_its_client_secret() {
    let (server, issuer) = idp_advertising(&["HS256"]).await;
    let directory = directory();
    directory
        .upsert(record("acme", &issuer, "client-a", secret()))
        .await
        .unwrap();
    let mut keyed = record("beta", &issuer, "client-b", secret());
    keyed.id_tokens.client_secret = true;
    directory.upsert(keyed).await.unwrap();

    let message = refusal(&directory, "acme").await.expect("refused");
    assert!(message.contains("HS256"), "{message}");
    assert_eq!(refusal(&directory, "beta").await, None);
    drop(server);
}
