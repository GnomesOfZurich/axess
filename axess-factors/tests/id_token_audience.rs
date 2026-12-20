#![cfg(feature = "oauth")]
//! The audience of a login's ID token: `aud` must name this client and no
//! other, and a present `azp` (the party the token was issued to) must be
//! this client, though `aud` names only it (OpenID Connect Core 1.0 section
//! 3.1.3.7).

use axess_clock::Clock as _;
use axess_clock::testing::MockClock;
use axess_factors::egress::EgressPolicy;
use axess_factors::oauth::{OAuthError, OAuthProvider, OAuthProviderConfig};
use axess_testing::oauth_wiremock::{oauth_generate_rsa_keypair, oauth_mount_oidc_endpoints};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use std::sync::Arc;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CLIENT_ID: &str = "example-api";

/// Exchange a code at a loopback identity provider whose ID token carries
/// `aud` and, when given, `azp`; the provider and the token run on `clock`.
async fn exchange(clock: &MockClock, aud: Value, azp: Option<&str>) -> Result<(), OAuthError> {
    install_provider();
    let server = MockServer::start().await;
    let issuer = server.uri();
    let (private_der, jwk, kid) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    let provider = OAuthProviderConfig::discover_screened(
        "idp",
        &issuer,
        CLIENT_ID,
        "secret",
        "https://rp.example/callback",
        EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery")
    .with_clock(Arc::new(clock.clone()))
    .without_dpop()
    .build()
    .expect("build");

    let now = clock.now().unix_seconds();
    let mut claims = json!({
        "iss": issuer,
        "sub": "user-1",
        "aud": aud,
        "iat": now,
        "exp": now + 300,
        "nonce": "n-1",
    });
    if let Some(azp) = azp {
        claims["azp"] = json!(azp);
    }
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid);
    let token =
        axess_factors::jwt::encode(&header, &claims, &EncodingKey::from_rsa_der(&private_der))
            .expect("JWT encode");
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": token,
        })))
        .mount(&server)
        .await;

    provider
        .exchange_code("code", "verifier".to_string(), "n-1".to_string(), None)
        .await
        .map(|claims| assert_eq!(claims.subject, "user-1"))
}

#[tokio::test]
async fn an_id_token_for_this_client_alone_is_accepted_with_or_without_azp() {
    let clock = MockClock::at_reference();
    exchange(&clock, json!(CLIENT_ID), None)
        .await
        .expect("no azp: the audience alone names the client");
    exchange(&clock, json!(CLIENT_ID), Some(CLIENT_ID))
        .await
        .expect("an azp that is this client");
}

#[tokio::test]
async fn an_id_token_whose_azp_is_another_client_is_refused() {
    let clock = MockClock::at_reference();
    let err = exchange(&clock, json!(CLIENT_ID), Some("another-client"))
        .await
        .expect_err("a token issued to another party is not this client's");
    assert!(
        matches!(&err, OAuthError::IdTokenValidation(reason) if reason.contains("azp")),
        "{err:?}"
    );
}

#[tokio::test]
async fn an_id_token_that_names_another_audience_too_is_refused_whatever_its_azp() {
    let clock = MockClock::at_reference();
    for azp in [None, Some(CLIENT_ID)] {
        let err = exchange(&clock, json!([CLIENT_ID, "another-client"]), azp)
            .await
            .expect_err("another audience is not trusted");
        assert!(
            matches!(&err, OAuthError::IdTokenValidation(_)),
            "{azp:?}: {err:?}"
        );
    }
}

/// Install the process's rustls crypto provider, as an application does at
/// start: every client the egress policy builds runs on it.
fn install_provider() {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
}
