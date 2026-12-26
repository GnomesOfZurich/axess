#![cfg(feature = "oauth")]
//! What a client sends to the endpoints that ask who it is: a client that
//! holds a secret sends it in a `client_secret_basic` header (RFC 6749
//! section 2.3.1) and never in the form, at the device authorization
//! endpoint (RFC 8628 section 3.1) as at the pushed authorization request
//! endpoint (RFC 9126 section 2.1), and a refusal of either is an error that
//! names what the endpoint said.

use axess_clock::testing::MockClock;
use axess_factors::egress::EgressPolicy;
use axess_factors::oauth::{OAuthError, OAuthProvider, OAuthProviderConfig};
use base64::Engine as _;
use serde_json::json;
use std::sync::Arc;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A secret that a header not form-urlencoded first would garble.
const SECRET: &str = "a+b:c%d";

/// The header RFC 6749 section 2.3.1 has the client send for [`SECRET`].
fn basic() -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("client-1:a%2Bb%3Ac%25d")
    )
}

/// A loopback identity provider that answers a request with the right
/// header by `status` and `body` at every endpoint, and refuses any other.
async fn idp(status: u16, body: serde_json::Value) -> MockServer {
    let server = MockServer::start().await;
    for (at, document) in [
        (
            "/.well-known/openid-configuration",
            axess_testing::oauth_wiremock::oauth_discovery_document(&server.uri()),
        ),
        ("/jwks", json!({ "keys": [] })),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(document))
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(header("authorization", basic().as_str()))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(&server)
        .await;
    server
}

async fn provider(server: &MockServer) -> OAuthProviderConfig {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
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
    .with_clock(Arc::new(MockClock::at_reference()))
    .with_device_authorization_endpoint(format!("{}/device", server.uri()))
    .with_par_endpoint(format!("{}/par", server.uri()))
    .without_dpop()
    .build()
    .expect("build")
}

/// The form of the one POST `server` received, in its order.
async fn posted(server: &MockServer) -> Vec<(String, String)> {
    let requests = server.received_requests().await.expect("recorded");
    let posts: Vec<_> = requests
        .iter()
        .filter(|request| request.method.as_str() == "POST")
        .collect();
    assert_eq!(posts.len(), 1);
    url::form_urlencoded::parse(&posts[0].body)
        .into_owned()
        .collect()
}

fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect()
}

#[tokio::test]
async fn a_device_code_is_asked_for_with_the_secret_in_the_header_alone() {
    let server = idp(
        200,
        json!({
            "device_code": "device-1", "user_code": "WDJB-MJHT",
            "verification_uri": "https://idp.example/device", "expires_in": 900,
        }),
    )
    .await;

    let answer = provider(&server)
        .await
        .request_device_code(&["openid", "email"])
        .await
        .expect("a device code");

    assert_eq!(answer.device_code, "device-1");
    assert_eq!(
        answer.interval, 5,
        "what RFC 8628 gives an answer without one"
    );
    assert_eq!(
        posted(&server).await,
        owned(&[("client_id", "client-1"), ("scope", "openid email")])
    );
}

/// Without a scope the parameter is left out, not sent empty.
#[tokio::test]
async fn a_device_request_without_a_scope_leaves_the_parameter_out() {
    let server = idp(400, json!({ "error": "invalid_scope" })).await;

    let refused = provider(&server)
        .await
        .request_device_code(&[])
        .await
        .expect_err("the endpoint refused");

    assert!(
        matches!(&refused, OAuthError::DeviceAuthorization(text) if text == "invalid_scope"),
        "{refused:?}"
    );
    assert_eq!(posted(&server).await, owned(&[("client_id", "client-1")]));
}

#[tokio::test]
async fn a_request_is_pushed_with_the_secret_in_the_header_alone() {
    let server = idp(
        201,
        json!({ "request_uri": "urn:example:request-1", "expires_in": 60 }),
    )
    .await;

    let pushed = provider(&server)
        .await
        .push_authorization_request(&[("state", "s-1")], None)
        .await
        .expect("a pushed request");

    assert_eq!(pushed.request_uri, "urn:example:request-1");
    assert_eq!(
        posted(&server).await,
        owned(&[("client_id", "client-1"), ("state", "s-1")])
    );
}

#[tokio::test]
async fn a_refused_push_names_the_status_and_what_the_endpoint_said() {
    let server = idp(400, json!({ "error": "invalid_request" })).await;

    let refused = provider(&server)
        .await
        .push_authorization_request(&[("state", "s-1")], None)
        .await
        .expect_err("the endpoint refused");

    let text = refused.to_string();
    assert!(
        text.contains("400") && text.contains("invalid_request"),
        "{text}"
    );
}
