#![cfg(feature = "oauth")]
//! The device-flow poll reads the token endpoint's refusal as RFC 8628
//! section 3.5 names them: `authorization_pending` is a poll to repeat,
//! `slow_down` a poll to repeat at an interval five seconds longer, and
//! any other code a denial that carries the endpoint's description. A
//! granted poll is held to the nonce the application names, and to none when
//! it names none, since the request of RFC 8628 carries no nonce.

use axess_clock::Clock as _;
use axess_clock::testing::MockClock;
use axess_factors::egress::EgressPolicy;
use axess_factors::oauth::{DeviceTokenOutcome, OAuthError, OAuthProvider, OAuthProviderConfig};
use serde_json::json;
use std::sync::Arc;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A loopback identity provider whose token endpoint answers a device
/// grant by the device code it names.
async fn idp() -> MockServer {
    let server = MockServer::start().await;
    let issuer = server.uri();
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            axess_testing::oauth_wiremock::oauth_discovery_document(&issuer),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [] })))
        .mount(&server)
        .await;
    for (code, body) in [
        ("pending", json!({ "error": "authorization_pending" })),
        ("slow", json!({ "error": "slow_down" })),
        (
            "denied",
            json!({ "error": "access_denied", "error_description": "the user said no" }),
        ),
    ] {
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains(format!("device_code={code}")))
            .respond_with(ResponseTemplate::new(400).set_body_json(body))
            .mount(&server)
            .await;
    }
    server
}

/// A loopback identity provider that grants the device code `granted`, with
/// an ID token that carries `nonce` when one is given.
async fn granting_idp(clock: &MockClock, nonce: Option<&str>) -> MockServer {
    use axess_testing::oauth_wiremock::{oauth_generate_rsa_keypair, oauth_mount_oidc_endpoints};
    use jsonwebtoken::{Algorithm, EncodingKey, Header};

    let server = MockServer::start().await;
    let (private_key, jwk, kid) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    let now = clock.now().unix_seconds();
    let mut claims = json!({
        "iss": server.uri(),
        "aud": "client",
        "sub": "alice-subject",
        "iat": now,
        "exp": now + 300,
    });
    if let Some(nonce) = nonce {
        claims["nonce"] = json!(nonce);
    }
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid);
    let id_token =
        axess_factors::jwt::encode(&header, &claims, &EncodingKey::from_rsa_der(&private_key))
            .expect("an ID token");
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("device_code=granted"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "access-1",
            "token_type": "Bearer",
            "expires_in": 300,
            "id_token": id_token,
        })))
        .mount(&server)
        .await;
    server
}

async fn provider(clock: &MockClock, server: &MockServer) -> OAuthProviderConfig {
    install_provider();
    OAuthProviderConfig::discover_screened(
        "idp",
        &server.uri(),
        "client",
        "secret",
        "https://rp.example/callback",
        EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery")
    .with_clock(Arc::new(clock.clone()))
    .without_dpop()
    .build()
    .expect("build")
}

#[tokio::test]
async fn each_refusal_of_the_poll_is_its_own_outcome() {
    let server = idp().await;
    let provider = provider(&MockClock::at_reference(), &server).await;

    let pending = provider
        .poll_device_token("pending", 5, None, None)
        .await
        .expect("a refusal to answer later is not an error");
    assert!(
        matches!(pending, DeviceTokenOutcome::Pending),
        "{pending:?}"
    );

    let slow = provider
        .poll_device_token("slow", 5, None, None)
        .await
        .expect("a request to slow down is not an error");
    assert!(
        matches!(slow, DeviceTokenOutcome::SlowDown { new_interval: 10 }),
        "{slow:?}"
    );

    let denied = provider
        .poll_device_token("denied", 5, None, None)
        .await
        .expect("a denial is an outcome, not an error");
    assert!(
        matches!(&denied, DeviceTokenOutcome::Denied(text) if text == "the user said no"),
        "{denied:?}"
    );
}

/// The device authorization request of RFC 8628 has no nonce, so the ID token
/// that answers it has none either: a poll that names no nonce accepts it.
#[tokio::test]
async fn a_grant_begun_without_a_nonce_is_accepted() {
    let clock = MockClock::at_reference();
    let server = granting_idp(&clock, None).await;
    let granted = provider(&clock, &server)
        .await
        .poll_device_token("granted", 5, None, None)
        .await
        .expect("an ID token without a nonce answers a request without one");
    let DeviceTokenOutcome::Authorized(claims) = granted else {
        panic!("authorized, got {granted:?}");
    };
    assert_eq!(claims.subject, "alice-subject");
    assert_eq!(claims.nonce, None);
}

/// An ID token that carries a nonce, an empty one too, answers a request that
/// sent it. A poll that names none sent none, so the token is not its own.
#[tokio::test]
async fn a_nonce_nobody_sent_refuses_the_grant() {
    let clock = MockClock::at_reference();
    for in_token in ["n-1", ""] {
        let server = granting_idp(&clock, Some(in_token)).await;
        let polled = provider(&clock, &server)
            .await
            .poll_device_token("granted", 5, None, None)
            .await;
        assert!(
            matches!(polled, Err(OAuthError::IdTokenValidation(_))),
            "{in_token:?}: {polled:?}"
        );
    }
}

/// A poll that names a nonce accepts the ID token that carries it, and
/// refuses one that carries another or none.
#[tokio::test]
async fn a_grant_is_held_to_the_nonce_the_poll_names() {
    let clock = MockClock::at_reference();
    for (in_token, accepted) in [(Some("n-1"), true), (Some("n-2"), false), (None, false)] {
        let server = granting_idp(&clock, in_token).await;
        let polled = provider(&clock, &server)
            .await
            .poll_device_token("granted", 5, Some("n-1"), None)
            .await;
        match polled {
            Ok(DeviceTokenOutcome::Authorized(_)) => assert!(accepted, "{in_token:?}"),
            Err(OAuthError::IdTokenValidation(_)) => assert!(!accepted, "{in_token:?}"),
            other => panic!("{in_token:?}: {other:?}"),
        }
    }
}

/// Install the process's rustls crypto provider, as an application does at
/// start: every client the egress policy builds runs on it.
fn install_provider() {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
}
