//! What [`add_client_auth`](OAuthProviderConfig::add_client_auth) puts in a
//! form: the client's id, and with a signer the assertion pair.

use super::*;
use crate::client_assertion::{ClientAssertionSigner, tests::EC_PKCS8};
use crate::egress::EgressPolicy;
use crate::oauth::OAuthProviderBuilder;
use axess_clock::testing::MockClock;
use axess_rng::testing::MockRng;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use std::sync::Arc;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A provider discovered from a loopback identity provider, with `secret`
/// or a `private_key_jwt` signer, on a mock clock and generator.
async fn provider(signs: bool) -> OAuthProviderConfig {
    builder(signs).await.build().expect("build")
}

/// The builder of [`provider`].
pub(in crate::oauth::provider) async fn builder(signs: bool) -> OAuthProviderBuilder {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = MockServer::start().await;
    let document = axess_testing::oauth_wiremock::oauth_discovery_document(&server.uri());
    for (at, body) in [
        ("/.well-known/openid-configuration", document),
        ("/jwks", json!({ "keys": [] })),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    let builder = OAuthProviderConfig::discover_screened(
        "idp",
        &server.uri(),
        "client-1",
        "a secret",
        "https://rp.example/callback",
        EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery")
    .with_clock(Arc::new(MockClock::at_reference()))
    .with_rng(Arc::new(MockRng::new(7)))
    .without_dpop();
    if signs {
        builder.with_private_key_jwt(
            ClientAssertionSigner::from_pem("client-1", EC_PKCS8, jsonwebtoken::Algorithm::ES256)
                .expect("an EC PEM"),
        )
    } else {
        builder
    }
}

fn claims(assertion: &str) -> serde_json::Value {
    let payload = assertion.split('.').nth(1).expect("a payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("JSON")
}

/// Without a signer the form gains the client's id alone, never the secret:
/// that travels in the header.
#[tokio::test]
async fn a_client_without_a_signer_adds_its_id_and_no_secret() {
    let provider = provider(false).await;
    let mut form = vec![("grant_type".to_string(), "refresh_token".to_string())];
    provider
        .add_client_auth(&mut form, "https://idp.example/token")
        .expect("a form");
    let expected = [("grant_type", "refresh_token"), ("client_id", "client-1")]
        .map(|(name, value)| (name.to_string(), value.to_string()));
    assert_eq!(form, expected);
}

/// With a signer the form gains the id, then the assertion pair: the type
/// of RFC 7523 and a token of this client for the endpoint, a new one for
/// every request.
#[tokio::test]
async fn a_client_with_a_signer_adds_its_id_and_a_fresh_assertion() {
    let provider = provider(true).await;
    let mut ids = Vec::new();
    for endpoint in ["https://idp.example/token", "https://idp.example/par"] {
        let mut form = Vec::new();
        provider
            .add_client_auth(&mut form, endpoint)
            .expect("a form");
        let names: Vec<&str> = form.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            ["client_id", "client_assertion_type", "client_assertion"]
        );
        assert_eq!(form[0].1, "client-1");
        assert_eq!(form[1].1, CLIENT_ASSERTION_TYPE_JWT_BEARER);
        let claims = claims(&form[2].1);
        assert_eq!(claims["iss"], "client-1");
        assert_eq!(claims["sub"], "client-1");
        assert_eq!(claims["aud"], endpoint);
        ids.push(claims["jti"].as_str().expect("a jti").to_string());
    }
    assert_ne!(ids[0], ids[1], "an assertion is never repeated");
}

/// A client that holds a secret hands it back for the header, beside a form
/// that names the client only. A signer takes the secret's place: the form
/// carries the assertion and there is no header.
#[tokio::test]
async fn a_request_proves_the_client_by_header_or_by_assertion() {
    let endpoint = "https://idp.example/token";
    let (by_secret, by_key) = (provider(false).await, provider(true).await);

    let mut form = Vec::new();
    let header = by_secret.token_grant_auth(&mut form, endpoint).unwrap();
    assert_eq!(header, Some(("client-1", "a secret")));
    assert_eq!(form, [("client_id".to_string(), "client-1".to_string())]);

    let mut form = Vec::new();
    let header = by_key.token_grant_auth(&mut form, endpoint).unwrap();
    assert_eq!(header, None);
    assert_eq!(form.len(), 3, "{form:?}");
}

/// Each half of the header is form-urlencoded, so a `:` in either does not
/// move the border between them.
#[test]
fn the_two_halves_of_a_basic_header_are_encoded_apart() {
    assert_eq!(
        basic_credentials("a:b", "c+d%e f"),
        ("a%3Ab".to_string(), "c%2Bd%25e+f".to_string())
    );
}
