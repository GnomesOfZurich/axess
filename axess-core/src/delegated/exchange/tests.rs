//! Tests for RFC 8693 token exchange.
//!
//! `wiremock` stands up the token endpoint. Tests cover the
//! happy-path exchange, optional actor token, error propagation,
//! Azure-AD-style OBO shape, and how the request holds both tokens.

use super::*;
use serde_json::json;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn token_url(server: &MockServer) -> Url {
    Url::parse(&format!("{}/oauth2/token", server.uri())).unwrap()
}

#[tokio::test]
async fn exchange_happy_path_returns_downstream_token() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .and(body_string_contains(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange",
        ))
        .and(body_string_contains("subject_token=user-jwt-here"))
        .and(body_string_contains(
            "subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt",
        ))
        .and(body_string_contains(
            "audience=https%3A%2F%2Fcompute-worker.example.org",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "downstream-jwt",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": 600,
            "scope": "compute.read compute.write",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = TokenExchangeClient::new(token_url(&server), "example-api", Some("shh".into()))
        .expect("client");
    let req = TokenExchangeRequest::new("user-jwt-here", token_types::JWT)
        .with_audience("https://compute-worker.example.org")
        .with_scopes(["compute.read", "compute.write"]);
    let resp = client.exchange(&req).await.expect("exchange");

    assert_eq!(&*resp.access_token, "downstream-jwt");
    assert_eq!(resp.token_type, "Bearer");
    assert_eq!(resp.expires_in, Some(600));
    assert_eq!(
        resp.scopes,
        vec!["compute.read".to_string(), "compute.write".to_string()]
    );
}

#[tokio::test]
async fn exchange_passes_actor_token_for_azure_obo_shape() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .and(body_string_contains("subject_token=user-jwt"))
        .and(body_string_contains("actor_token=axess-workload-jwt"))
        .and(body_string_contains(
            "actor_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "graph-token",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": 3600,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = TokenExchangeClient::new(token_url(&server), "axess-tenant", Some("shh".into()))
        .expect("client");
    let req = TokenExchangeRequest::new("user-jwt", token_types::JWT)
        .with_actor_token("axess-workload-jwt", token_types::JWT)
        .with_audience("https://graph.microsoft.com");
    let _ = client
        .exchange(&req)
        .await
        .expect("OBO shape with actor token must succeed");
}

#[tokio::test]
async fn exchange_works_without_client_secret_for_mtls_auth() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    // No shared secret; adopter authenticates via mTLS at the
    // transport layer (configured on the reqwest::Client). The
    // request body must NOT carry client_secret in this mode.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .and(body_string_contains("subject_token=user-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token_type": "Bearer",
            "access_token": "downstream",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "expires_in": 3600,
        })))
        .mount(&server)
        .await;

    let client = TokenExchangeClient::new(token_url(&server), "axess", None).expect("client");
    let req = TokenExchangeRequest::new("user-token", token_types::JWT);
    let resp = client.exchange(&req).await.expect("exchange");
    assert_eq!(&*resp.access_token, "downstream");

    let received = server.received_requests().await.expect("rcv");
    let body = String::from_utf8(received[0].body.clone()).expect("utf8");
    assert!(
        !body.contains("client_secret"),
        "no client_secret in body when constructed with None; got: {body}"
    );
}

#[tokio::test]
async fn exchange_propagates_token_endpoint_error() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_target",
            "error_description": "audience not allowed",
        })))
        .mount(&server)
        .await;

    let client =
        TokenExchangeClient::new(token_url(&server), "axess", Some("shh".into())).expect("client");
    let req = TokenExchangeRequest::new("token", token_types::JWT)
        .with_audience("https://forbidden.example");
    let err = client.exchange(&req).await.expect_err("400 must propagate");
    match err {
        crate::delegated::error::DelegatedError::TokenEndpoint { status, body } => {
            assert_eq!(status, 400);
            assert!(body.contains("invalid_target"));
        }
        other => panic!("expected TokenEndpoint, got {other:?}"),
    }
}

/// One exchange against an endpoint whose answer carries every required
/// field and `access_token` as its token.
async fn exchange_answered_with(
    access_token: &str,
) -> Result<TokenExchangeResponse, DelegatedError> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": access_token,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": 3600,
        })))
        .mount(&server)
        .await;

    let client =
        TokenExchangeClient::new(token_url(&server), "axess", Some("shh".into())).expect("client");
    client
        .exchange(&TokenExchangeRequest::new("token", token_types::JWT))
        .await
}

#[tokio::test]
async fn exchange_rejects_empty_access_token_in_response() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let err = exchange_answered_with("")
        .await
        .expect_err("empty access_token must reject");
    assert!(
        matches!(err, DelegatedError::MalformedResponse(ref why) if why == "access_token field is empty"),
        "got {err:?}"
    );

    let answered = exchange_answered_with("downstream-jwt")
        .await
        .expect("the same answer with a token");
    assert_eq!(&*answered.access_token, "downstream-jwt");
}

/// RFC 8693 section 2.2.1 requires `issued_token_type`; a response without
/// it is refused rather than read as an access token.
#[tokio::test]
async fn exchange_rejects_a_response_without_issued_token_type() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok",
            "token_type": "Bearer",
            "expires_in": 3600,
        })))
        .mount(&server)
        .await;

    let client =
        TokenExchangeClient::new(token_url(&server), "axess", Some("shh".into())).expect("client");
    let req = TokenExchangeRequest::new("token", token_types::JWT);
    let err = client.exchange(&req).await.expect_err("must be refused");
    assert!(
        matches!(err, DelegatedError::MalformedResponse(ref why) if why.contains("issued_token_type")),
        "got {err:?}"
    );
}

/// The error body reaches the error with control characters and the Unicode
/// line separators escaped.
#[tokio::test]
async fn exchange_reports_the_error_body_log_safe() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(400).set_body_raw(
            "invalid_target\r\nINFO forged line\x1b[2J\u{2028}",
            "text/plain",
        ))
        .mount(&server)
        .await;

    let client =
        TokenExchangeClient::new(token_url(&server), "axess", Some("shh".into())).expect("client");
    let req = TokenExchangeRequest::new("token", token_types::JWT);
    let err = client.exchange(&req).await.expect_err("400 must propagate");
    let crate::delegated::error::DelegatedError::TokenEndpoint { body, .. } = &err else {
        panic!("expected TokenEndpoint, got {err:?}");
    };
    assert!(!body.chars().any(char::is_control), "{body:?}");
    assert!(!body.contains('\u{2028}'), "{body:?}");
    assert!(
        body.contains("invalid_target") && body.contains("forged line"),
        "{body}"
    );
}

#[tokio::test]
async fn exchange_carries_resource_when_set() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .and(body_string_contains(
            "resource=https%3A%2F%2Fapi.example.org%2Fv1%2Fmarket",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token_type": "Bearer",
            "access_token": "scoped-to-market-api",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "expires_in": 600,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client =
        TokenExchangeClient::new(token_url(&server), "axess", Some("shh".into())).expect("client");
    let req = TokenExchangeRequest::new("token", token_types::JWT)
        .with_resource(Url::parse("https://api.example.org/v1/market").unwrap());
    let _ = client.exchange(&req).await.expect("resource carried");
}

#[tokio::test]
async fn exchange_form_encodes_basic_credentials() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .and(wiremock::matchers::header(
            "authorization",
            "Basic ZXhhbXBsZS1hcGk6YSUzQWIlMjVjJTJCZA==",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token_type": "Bearer",
            "access_token": "downstream",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client =
        TokenExchangeClient::new(token_url(&server), "example-api", Some("a:b%c+d".into()))
            .expect("client");
    let req = TokenExchangeRequest::new("user-jwt", token_types::JWT);
    client.exchange(&req).await.expect("exchange");
}

/// A huge error body is cut to 1 KiB and a 1 MiB success body is refused;
/// neither is buffered whole.
#[tokio::test]
async fn exchange_bounds_the_response_bodies() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(
            ResponseTemplate::new(500).set_body_raw(vec![b'x'; 10 * 1024 * 1024], "text/plain"),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let client = TokenExchangeClient::new(token_url(&server), "example-api", None).expect("client");
    let req = TokenExchangeRequest::new("t", token_types::JWT);
    let err = client.exchange(&req).await.expect_err("500");
    let DelegatedError::TokenEndpoint { body, .. } = err else {
        panic!("expected TokenEndpoint, got {err:?}");
    };
    assert!(
        body.len() <= 1024 + "…[truncated]".len(),
        "held {}",
        body.len()
    );

    let mut big = br#"{"access_token":"t","pad":""#.to_vec();
    big.extend(std::iter::repeat_n(b'a', 1024 * 1024));
    big.extend_from_slice(br#""}"#);
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(big, "application/json"))
        .mount(&server)
        .await;
    let err = client.exchange(&req).await.expect_err("oversized");
    assert!(
        matches!(err, DelegatedError::MalformedResponse(_)),
        "got {err:?}"
    );
}

/// `{:?}` of a request is read in logs and panic messages, and both tokens
/// are bearer credentials.
#[test]
fn debug_output_redacts_both_tokens() {
    let req = TokenExchangeRequest::new("subject-secret-abc", token_types::JWT)
        .with_audience("https://compute.example")
        .with_actor_token("actor-secret-xyz", token_types::JWT);
    let shown = format!("{req:?} {req:#?}");
    assert!(!shown.contains("subject-secret-abc"), "{shown}");
    assert!(!shown.contains("actor-secret-xyz"), "{shown}");
    assert!(
        shown.contains("https://compute.example"),
        "the rest is kept"
    );
}

/// Both tokens are bearer credentials: the request holds each in a type
/// whose bytes are zeroed when it drops.
#[test]
fn the_request_holds_both_tokens_zeroed_on_drop() {
    fn zeroed_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let req = TokenExchangeRequest::new("subject-secret-abc", token_types::JWT)
        .with_actor_token("actor-secret-xyz", token_types::JWT);
    zeroed_on_drop(&req.subject_token);
    zeroed_on_drop(req.actor_token.as_ref().expect("actor token"));
    assert_eq!(&*req.subject_token, "subject-secret-abc");
}

/// The form an exchange posts borrows both tokens from the request: its
/// values are `&str`, and each token's value is the request's own bytes, so
/// building the form leaves no copy of either token to outlive the call.
#[test]
fn the_exchange_form_borrows_both_tokens_from_the_request() {
    let req = TokenExchangeRequest::new("subject-secret-abc", token_types::JWT)
        .with_actor_token("actor-secret-xyz", token_types::JWT)
        .with_audience("https://compute.example");
    let form: Vec<(&str, &str)> = exchange_form("example-api", &req, "");
    let value = |name: &str| {
        form.iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| *value)
            .expect(name)
    };
    let subject: &str = &req.subject_token;
    assert!(
        std::ptr::eq(value("subject_token"), subject),
        "the subject token in the form is a copy"
    );
    let actor = req.actor_token.as_deref().expect("actor token");
    assert!(
        std::ptr::eq(value("actor_token"), actor),
        "the actor token in the form is a copy"
    );
    assert_eq!(value("audience"), "https://compute.example");
    assert_eq!(value("client_id"), "example-api");
    assert!(
        form.iter().all(|(key, _)| *key != "scope"),
        "no scope was requested"
    );
}

#[tokio::test]
async fn a_plain_http_remote_endpoint_is_refused_before_any_request() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let client = TokenExchangeClient::new(
        Url::parse("http://192.0.2.1:9/token").unwrap(),
        "example-api",
        Some("shh".into()),
    )
    .expect("client");
    let err = client
        .exchange(&TokenExchangeRequest::new("jwt", token_types::JWT))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, DelegatedError::Transport(m) if m.contains("must be https")),
        "{err}"
    );
}

#[tokio::test]
async fn the_default_client_does_not_follow_a_redirect() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let target = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"access_token": "x"})))
        .expect(0)
        .mount(&target)
        .await;
    let first = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(307).insert_header("location", target.uri().as_str()))
        .expect(1)
        .mount(&first)
        .await;
    let client = TokenExchangeClient::new(token_url(&first), "example-api", Some("shh".into()))
        .expect("client");
    let result = client
        .exchange(&TokenExchangeRequest::new("jwt", token_types::JWT))
        .await;
    assert!(result.is_err());
}

/// A transport error names no URL: the endpoint can carry a tenant path or
/// a key in its query, and the error reaches adopter logs.
#[tokio::test]
async fn a_transport_error_names_no_url() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = Url::parse(&format!("http://127.0.0.1:{port}/tenant-7f3a9c/token")).unwrap();
    let client = TokenExchangeClient::new(url, "example-api", Some("shh".into())).expect("client");
    let err = client
        .exchange(&TokenExchangeRequest::new("jwt", token_types::JWT))
        .await
        .expect_err("nothing listens");
    let shown = format!("{err} / {err:?}");
    assert!(
        matches!(err, DelegatedError::Transport(_)),
        "a connection refused is a transport error: {err:?}"
    );
    assert!(
        !shown.contains("tenant-7f3a9c") && !shown.contains(&port.to_string()),
        "the error names the URL: {shown}"
    );
}

/// The requested scopes reach the token endpoint as one `scope` parameter,
/// joined by spaces (RFC 6749 section 3.3). The exchange joins them and hands
/// the value to the form, so this is checked on the body that is sent.
#[tokio::test]
async fn an_exchange_sends_the_requested_scopes_joined_by_spaces() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "downstream-jwt",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
        })))
        .mount(&server)
        .await;
    let client = TokenExchangeClient::new(token_url(&server), "example-api", Some("shh".into()))
        .expect("client");
    let req = TokenExchangeRequest::new("user-jwt-here", token_types::JWT)
        .with_scopes(["compute.read", "compute.write"]);
    client.exchange(&req).await.expect("exchange");

    let received = server.received_requests().await.expect("requests");
    let scopes: Vec<String> = url::form_urlencoded::parse(&received[0].body)
        .filter(|(key, _)| key == "scope")
        .map(|(_, value)| value.into_owned())
        .collect();
    assert_eq!(scopes, ["compute.read compute.write"]);
}

/// RFC 6749 section 5.1, which RFC 8693 section 2.2.1 follows: a response
/// without `scope` grants the scope that was requested.
#[tokio::test]
async fn a_response_without_scope_grants_the_requested_scopes() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "downstream-jwt",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": 600,
        })))
        .mount(&server)
        .await;
    let client = TokenExchangeClient::new(token_url(&server), "example-api", Some("shh".into()))
        .expect("client");
    let req = TokenExchangeRequest::new("user-jwt-here", token_types::JWT)
        .with_scopes(["compute.read", "compute.write"]);
    let resp = client.exchange(&req).await.expect("exchange");
    assert_eq!(
        resp.scopes,
        vec!["compute.read".to_string(), "compute.write".to_string()]
    );
}

/// RFC 8693 section 2.2.1 requires `token_type`: an answer without it is
/// refused, as the outbound client refuses it, not taken as `Bearer`.
#[tokio::test]
async fn a_response_without_token_type_is_refused() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "downstream",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "expires_in": 3600,
        })))
        .mount(&server)
        .await;

    let client =
        TokenExchangeClient::new(token_url(&server), "axess", Some("shh".into())).expect("client");
    let err = client
        .exchange(&TokenExchangeRequest::new("token", token_types::JWT))
        .await
        .expect_err("a response without token_type must be refused");
    assert!(
        matches!(
            err,
            crate::delegated::error::DelegatedError::MalformedResponse(_)
        ),
        "expected MalformedResponse, got {err:?}"
    );
}
