#![cfg(feature = "oauth")]
//! What the builder of a provider reports before it builds, and the client
//! secret it drops when the client proves itself with a key.

use axess_clock::testing::MockClock;
use axess_factors::client_assertion::ClientAssertionSigner;
use axess_factors::egress::EgressPolicy;
use axess_factors::oauth::{OAuthError, OAuthProviderBuilder, OAuthProviderConfig};
use rsa::pkcs1::EncodeRsaPrivateKey as _;
use serde_json::json;
use std::sync::Arc;
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

const SECRET: &str = "the-client-secret";

/// A builder over a loopback identity provider that signs ID tokens under
/// RS256 or HS256.
async fn discovered(clock: &MockClock) -> OAuthProviderBuilder {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = MockServer::start().await;
    let mut document = axess_testing::oauth_wiremock::oauth_discovery_document(&server.uri());
    document["id_token_signing_alg_values_supported"] = json!(["RS256", "HS256"]);
    for (at, body) in [
        ("/.well-known/openid-configuration", document),
        ("/jwks", json!({ "keys": [] })),
    ] {
        Mock::given(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    OAuthProviderConfig::discover_screened(
        "idp",
        &server.uri(),
        "client-1",
        SECRET,
        "https://rp.example/callback",
        EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery")
    .with_clock(Arc::new(clock.clone()))
}

fn signer() -> ClientAssertionSigner {
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("rsa key");
    let pem = key.to_pkcs1_pem(Default::default()).expect("a PEM");
    ClientAssertionSigner::from_pem("client-1", &pem, jsonwebtoken::Algorithm::RS256)
        .expect("a signer")
}

#[tokio::test]
async fn the_builder_reports_the_logout_rule_and_never_the_secret() {
    let clock = MockClock::at_reference();
    let builder = discovered(&clock).await;
    assert!(!builder.requires_logout_typ());
    let builder = builder.with_required_logout_typ();
    assert!(builder.requires_logout_typ());

    let rendered = format!("{:?}", builder.with_private_key_jwt(signer()));
    assert!(rendered.starts_with("OAuthProviderBuilder"), "{rendered}");
    assert!(rendered.contains("private_key_jwt: true"), "{rendered}");
    assert!(!rendered.contains(SECRET), "{rendered}");
}

/// A signer alone, with no FAPI profile, takes the secret's place, so ID
/// tokens keyed by the secret are refused when the provider is built.
#[tokio::test]
async fn a_signer_drops_the_secret_that_hs256_id_tokens_need() {
    let clock = MockClock::at_reference();
    let with_secret = discovered(&clock).await.with_client_secret_id_tokens();
    with_secret.build().expect("the secret is held");

    let refused = discovered(&clock)
        .await
        .with_client_secret_id_tokens()
        .with_private_key_jwt(signer())
        .build()
        .err()
        .expect("no secret is left");
    assert!(
        matches!(&refused, OAuthError::Config(text) if text.contains("holds no client secret")),
        "{refused:?}"
    );
}
