#![cfg(feature = "oidc")]
//! The egress client is the HTTP client openidconnect's own requests are
//! sent through: an OIDC discovery, a key-set fetch and a token exchange run
//! on it against a mock identity provider, with no HTTP client of
//! openidconnect's own in the build. Every request is held to the client's
//! policy first, and an answer past the size bound is not read on.

use axess_factors::egress::{
    EgressClient, EgressPolicy, EgressRequestError, MAX_CLIENT_ANSWER_BYTES,
};
use openidconnect::core::{CoreClient, CoreJsonWebKeySet, CoreProviderMetadata};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, DiscoveryError, IssuerUrl, JsonWebKeySetUrl,
    OAuth2TokenResponse, RedirectUrl, RequestTokenError,
};
use std::net::TcpListener;
use std::time::Duration;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A client under the policy the mock identity provider needs: screened,
/// with loopback reachable over plain HTTP.
fn loopback_client() -> EgressClient {
    install_provider();
    EgressPolicy::screened_allowing_loopback_http()
        .build_client(|settings| settings.timeout(Duration::from_secs(5)))
        .expect("a client")
}

/// A mock identity provider serving discovery and its key set.
async fn identity_provider() -> MockServer {
    let server = MockServer::start().await;
    let (_, jwk, _) = axess_testing::oauth_wiremock::oauth_generate_rsa_keypair();
    axess_testing::oauth_wiremock::oauth_mount_oidc_endpoints(&server, &jwk).await;
    server
}

#[tokio::test]
async fn an_oidc_discovery_runs_through_the_egress_client() {
    let server = identity_provider().await;
    let client = loopback_client();

    let metadata =
        CoreProviderMetadata::discover_async(IssuerUrl::new(server.uri()).unwrap(), &client)
            .await
            .expect("discovery through the egress client");

    assert_eq!(metadata.issuer().as_str(), server.uri());
    assert_eq!(metadata.jwks().keys().len(), 1, "the key set came with it");
}

#[tokio::test]
async fn a_key_set_fetch_runs_through_the_egress_client() {
    let server = identity_provider().await;
    let client = loopback_client();
    let url = JsonWebKeySetUrl::new(format!("{}/jwks", server.uri())).unwrap();

    let keys = CoreJsonWebKeySet::fetch_async(&url, &client)
        .await
        .expect("the key set through the egress client");

    assert_eq!(keys.keys().len(), 1);
}

#[tokio::test]
async fn a_token_exchange_runs_through_the_egress_client() {
    let server = identity_provider().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "access-token",
            "token_type": "Bearer",
            "expires_in": 300,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client = loopback_client();
    let metadata =
        CoreProviderMetadata::discover_async(IssuerUrl::new(server.uri()).unwrap(), &client)
            .await
            .unwrap();
    let oidc = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new("example-api".to_string()),
        Some(ClientSecret::new("example-secret".to_string())),
    )
    .set_redirect_uri(RedirectUrl::new("https://rp.example/callback".to_string()).unwrap());

    let token = oidc
        .exchange_code(AuthorizationCode::new("code".to_string()))
        .expect("a token endpoint")
        .request_async(&client)
        .await
        .expect("the exchange through the egress client");

    assert_eq!(token.access_token().secret(), "access-token");
}

/// A request the client's policy refuses is never sent: a screened client
/// asked for a key set on a loopback address fails with the refusal and
/// opens no connection.
#[tokio::test]
async fn a_request_the_policy_refuses_is_not_sent() {
    install_provider();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = EgressPolicy::screened()
        .build_client(|settings| settings.timeout(Duration::from_secs(2)))
        .unwrap();
    let url = JsonWebKeySetUrl::new(format!("https://127.0.0.1:{port}/jwks")).unwrap();

    let refused = CoreJsonWebKeySet::fetch_async(&url, &client)
        .await
        .expect_err("a loopback key set was fetched by a screened client");

    assert!(
        matches!(
            &refused,
            DiscoveryError::Request(EgressRequestError::Refused(refusal)) if refusal.range == "loopback"
        ),
        "{refused:?}"
    );
    assert!(listener.accept().is_err(), "the refused request connected");
}

/// A request that fails in transit fails with an error that names no URL,
/// in its text, its debug form or any error it wraps: the URL of a
/// tenant's provider, its path included, stays out of the logs the error
/// reaches.
#[tokio::test]
async fn a_failed_request_names_no_url() {
    let client = loopback_client();
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = JsonWebKeySetUrl::new(format!("http://127.0.0.1:{port}/private-jwks")).unwrap();

    let failed = CoreJsonWebKeySet::fetch_async(&url, &client)
        .await
        .expect_err("a key set was fetched from a closed port");

    assert!(
        matches!(
            &failed,
            DiscoveryError::Request(EgressRequestError::Transport(_))
        ),
        "{failed:?}"
    );
    let mut texts = vec![format!("{failed:?}")];
    let mut error: Option<&dyn std::error::Error> = Some(&failed);
    while let Some(e) = error {
        texts.push(e.to_string());
        error = e.source();
    }
    for text in texts {
        assert!(
            !text.contains("private-jwks") && !text.contains("http://"),
            "the error names the URL: {text}"
        );
    }
}

/// An answer longer than the bound is cut off and refused, not read into
/// memory to its end.
#[tokio::test]
async fn an_answer_past_the_bound_is_refused() {
    assert_eq!(MAX_CLIENT_ANSWER_BYTES, 1_048_576, "one mebibyte");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_bytes(vec![b' '; MAX_CLIENT_ANSWER_BYTES + 1]),
        )
        .mount(&server)
        .await;
    let client = loopback_client();
    let metadata = {
        let issuer = MockServer::start().await;
        let (_, jwk, _) = axess_testing::oauth_wiremock::oauth_generate_rsa_keypair();
        axess_testing::oauth_wiremock::oauth_mount_oidc_endpoints(&issuer, &jwk).await;
        CoreProviderMetadata::discover_async(IssuerUrl::new(issuer.uri()).unwrap(), &client)
            .await
            .unwrap()
            .set_token_endpoint(Some(
                openidconnect::TokenUrl::new(format!("{}/token", server.uri())).unwrap(),
            ))
    };
    let oidc = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new("example-api".to_string()),
        Some(ClientSecret::new("example-secret".to_string())),
    )
    .set_redirect_uri(RedirectUrl::new("https://rp.example/callback".to_string()).unwrap());

    let refused = oidc
        .exchange_code(AuthorizationCode::new("code".to_string()))
        .unwrap()
        .request_async(&client)
        .await
        .expect_err("an answer past the bound was read");

    assert!(
        matches!(
            &refused,
            RequestTokenError::Request(EgressRequestError::AnswerTooLarge { max })
                if *max == MAX_CLIENT_ANSWER_BYTES
        ),
        "{refused:?}"
    );
}

/// Install the process's rustls crypto provider, as an application does at
/// start: every client the egress policy builds runs on it.
fn install_provider() {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
}
