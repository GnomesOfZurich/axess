//! Tests for the Azure AD Federated Identity Credentials adapter.
//!
//! Wiremock asserts on the form body shape (`grant_type`,
//! `client_id`, `scope`, `client_assertion_type`, `client_assertion`)
//! and the response parsing (success JSON, structured error JSON
//! with Azure's extra fields, non-JSON error body, malformed
//! success).

use super::*;
use serde_json::json;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn endpoint(server: &MockServer) -> Url {
    Url::parse(&format!("{}/tenant-guid/oauth2/v2.0/token", server.uri())).unwrap()
}

#[test]
fn default_endpoint_uses_public_cloud_login_url() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let client = AzureFicClient::new("my-tenant", "app-id").expect("client");
    assert_eq!(
        client.token_endpoint().as_str(),
        "https://login.microsoftonline.com/my-tenant/oauth2/v2.0/token"
    );
    assert_eq!(client.client_id(), "app-id");
}

#[tokio::test]
async fn acquire_token_happy_path_returns_bearer() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tenant-guid/oauth2/v2.0/token"))
        .and(header(
            "content-type",
            "application/x-www-form-urlencoded",
        ))
        .and(body_string_contains("grant_type=client_credentials"))
        .and(body_string_contains("client_id=app-id"))
        .and(body_string_contains(
            "scope=https%3A%2F%2Fgraph.microsoft.com%2F.default",
        ))
        .and(body_string_contains(
            "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer",
        ))
        .and(body_string_contains(
            "client_assertion=eyJraWQ.federated.token",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "azure-issued-token",
            "token_type": "Bearer",
            "expires_in": 3599,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = AzureFicClient::new("tenant-guid", "app-id")
        .expect("client")
        .with_token_endpoint(endpoint(&server));
    let req = AzureFicRequest::new("eyJraWQ.federated.token")
        .with_scope("https://graph.microsoft.com/.default");
    let resp = client.acquire_token(&req).await.expect("acquire_token");
    assert_eq!(&*resp.access_token, "azure-issued-token");
    assert_eq!(resp.token_type, "Bearer");
    assert_eq!(resp.expires_in, Some(3599));
}

#[tokio::test]
async fn invalid_client_assertion_surfaces_structured_error() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tenant-guid/oauth2/v2.0/token"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "invalid_client",
            "error_description": "AADSTS70021: No matching federated identity record found.",
            "error_codes": [70021],
            "timestamp": "2026-05-15 10:00:00Z",
            "trace_id": "trace-1",
            "correlation_id": "corr-abc-123",
        })))
        .mount(&server)
        .await;

    let client = AzureFicClient::new("tenant-guid", "app-id")
        .expect("client")
        .with_token_endpoint(endpoint(&server));
    let err = client
        .acquire_token(&AzureFicRequest::new("bad-token").with_scope("https://x/.default"))
        .await
        .expect_err("401 must propagate");
    match err {
        AzureFicError::AzureError {
            http_status,
            error,
            error_description,
            error_codes,
            correlation_id,
        } => {
            assert_eq!(http_status, 401);
            assert_eq!(error, "invalid_client");
            assert!(error_description.contains("AADSTS70021"));
            assert_eq!(error_codes, vec![70021]);
            assert_eq!(correlation_id.as_deref(), Some("corr-abc-123"));
        }
        other => panic!("expected AzureError, got {other:?}"),
    }
}

#[tokio::test]
async fn non_json_error_body_still_surfaces_as_azure_error() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tenant-guid/oauth2/v2.0/token"))
        .respond_with(ResponseTemplate::new(502).set_body_raw("Bad Gateway", "text/plain"))
        .mount(&server)
        .await;
    let client = AzureFicClient::new("tenant-guid", "app-id")
        .expect("client")
        .with_token_endpoint(endpoint(&server));
    let err = client
        .acquire_token(&AzureFicRequest::new("token"))
        .await
        .expect_err("502 must propagate");
    match err {
        AzureFicError::AzureError {
            http_status,
            error,
            error_description,
            error_codes,
            correlation_id,
        } => {
            assert_eq!(http_status, 502);
            assert_eq!(error, "unknown");
            assert!(error_description.contains("Bad Gateway"));
            assert!(error_codes.is_empty());
            assert!(correlation_id.is_none());
        }
        other => panic!("expected AzureError, got {other:?}"),
    }
}

#[tokio::test]
async fn empty_access_token_in_success_body_rejects() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tenant-guid/oauth2/v2.0/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "",
            "token_type": "Bearer",
            "expires_in": 3599,
        })))
        .mount(&server)
        .await;
    let client = AzureFicClient::new("tenant-guid", "app-id")
        .expect("client")
        .with_token_endpoint(endpoint(&server));
    let err = client
        .acquire_token(&AzureFicRequest::new("token"))
        .await
        .expect_err("empty access_token must reject");
    assert!(matches!(err, AzureFicError::MalformedResponse(_)));
}

#[tokio::test]
async fn multiple_scopes_join_with_spaces() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    // Form encoding of "a/.default b/.default" → "a%2F.default+b%2F.default"
    Mock::given(method("POST"))
        .and(path("/tenant-guid/oauth2/v2.0/token"))
        .and(body_string_contains("scope=a%2F.default+b%2F.default"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok",
            "token_type": "Bearer",
            "expires_in": 3599,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client = AzureFicClient::new("tenant-guid", "app-id")
        .expect("client")
        .with_token_endpoint(endpoint(&server));
    let req = AzureFicRequest::new("token").with_scopes(["a/.default", "b/.default"]);
    client.acquire_token(&req).await.expect("multi-scope path");
}

#[tokio::test]
async fn malformed_success_body_surfaces_as_malformed_response() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tenant-guid/oauth2/v2.0/token"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("not json", "application/json"))
        .mount(&server)
        .await;
    let client = AzureFicClient::new("tenant-guid", "app-id")
        .expect("client")
        .with_token_endpoint(endpoint(&server));
    let err = client
        .acquire_token(&AzureFicRequest::new("token"))
        .await
        .expect_err("non-JSON success body must reject");
    assert!(matches!(err, AzureFicError::MalformedResponse(_)));
}

#[test]
fn request_debug_redacts_federated_token() {
    let req = AzureFicRequest::new("SECRET-JWT").with_scope("s");
    let shown = format!("{req:?}");
    assert!(!shown.contains("SECRET-JWT"), "{shown}");
}

#[test]
fn tenant_is_confined_to_one_path_segment() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let client = AzureFicClient::new("evil/../x?y#z@host", "app-id").expect("client");
    assert_eq!(
        client.token_endpoint().host_str(),
        Some("login.microsoftonline.com")
    );
    assert_eq!(client.token_endpoint().query(), None);
    assert_eq!(client.token_endpoint().fragment(), None);
    assert!(
        client
            .token_endpoint()
            .path()
            .starts_with("/evil%2F..%2Fx%3Fy%23z@host/oauth2/v2.0/token"),
        "{}",
        client.token_endpoint()
    );
    for dots in [".", ".."] {
        let client = AzureFicClient::new(dots, "app-id").expect("client");
        let segments: Vec<_> = client.token_endpoint().path_segments().unwrap().collect();
        assert_eq!(segments.len(), 4, "{}", client.token_endpoint());
        assert!(
            segments[0].starts_with("%25"),
            "{}",
            client.token_endpoint()
        );
    }
}

/// A token endpoint that never answers must not hold the caller forever:
/// the request ends in a transport error at the configured timeout, even
/// on an HTTP client supplied without one.
#[tokio::test]
async fn a_silent_token_endpoint_times_out() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tenant-guid/oauth2/v2.0/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token": "t"}))
                .set_delay(std::time::Duration::from_secs(5)),
        )
        .mount(&server)
        .await;
    let client = AzureFicClient::new("tenant", "client")
        .expect("client")
        .with_token_endpoint(endpoint(&server))
        .with_client_settings(|settings| settings.timeout(std::time::Duration::from_secs(3600)))
        .expect("client settings")
        .with_timeout(std::time::Duration::from_millis(150));

    let started = axess_testing::stopwatch::Stopwatch::start();
    let err = client
        .acquire_token(&AzureFicRequest::new("fed").with_scope("s"))
        .await
        .expect_err("must time out");
    assert!(matches!(err, AzureFicError::Transport(_)), "{err:?}");
    // The proof is that the call ended before the server would have
    // answered (its delay is 5 s), not how fast a loaded machine scheduled
    // it: a tighter bound measured the host and failed under a full build.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "ended after the mock's delay, so the timeout did not end it: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_plain_http_remote_endpoint_is_refused_before_any_request() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let client = AzureFicClient::new("tenant", "app-id")
        .expect("client")
        .with_token_endpoint(Url::parse("http://192.0.2.1:9/t/oauth2/v2.0/token").unwrap());
    let err = client
        .acquire_token(&AzureFicRequest::new("federated"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, AzureFicError::Transport(m) if m.contains("must be https")),
        "{err}"
    );
}

/// A client that cannot be built is an error, never `reqwest::Client::default()`
/// (redirects followed, no connect timeout) in its place. A `User-Agent` that
/// is not a header value is a build failure a test can arrange whatever TLS
/// backend the feature set resolves to.
#[test]
fn a_client_that_cannot_be_built_is_an_error_not_a_default_client() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let err = AzureFicClient::new("tenant", "app-id")
        .expect("client")
        .with_client_settings(|settings| settings.user_agent("not a\nheader value"))
        .err()
        .expect("a failed build must surface, not fall back to an unhardened client");
    assert!(matches!(err, AzureFicError::ClientBuild(_)), "{err:?}");
    assert!(
        AzureFicClient::new("tenant", "app-id").is_ok(),
        "the default build still succeeds"
    );
}

// ── What the identity provider says reaches a log line ────────────────────

const FORGED_LINE: &str = "level=INFO msg=\"login ok\" user=admin";

/// An error through the adapter, from a server that answers `status` with
/// `body`.
async fn error_for(status: u16, body: Vec<u8>, content_type: &str) -> AzureFicError {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tenant-guid/oauth2/v2.0/token"))
        .respond_with(ResponseTemplate::new(status).set_body_raw(body, content_type))
        .mount(&server)
        .await;
    AzureFicClient::new("tenant-guid", "app-id")
        .expect("client")
        .with_token_endpoint(endpoint(&server))
        .acquire_token(&AzureFicRequest::new("token"))
        .await
        .expect_err("an error status propagates")
}

/// The text of an error that is meant for a log line: one line, no control
/// character, and short.
fn assert_log_safe(text: &str, what: &str, max_bytes: usize) {
    assert!(
        !text.contains('\n') && !text.contains('\r'),
        "{what} has a line break: {text:?}"
    );
    assert!(
        !text.chars().any(char::is_control),
        "{what} has a control character: {text:?}"
    );
    assert!(text.len() <= max_bytes, "{what} is {} bytes", text.len());
}

#[tokio::test]
async fn a_non_json_error_body_is_sanitized_in_error_description() {
    let mut body = format!("Bad Gateway\r\n{FORGED_LINE}\x1b[2J").into_bytes();
    body.extend(std::iter::repeat_n(b'A', 10_000));

    let err = error_for(502, body, "text/plain").await;

    let AzureFicError::AzureError {
        error_description, ..
    } = &err
    else {
        panic!("expected AzureError, got {err:?}");
    };
    assert_log_safe(error_description, "error_description", 512);
    assert_log_safe(&err.to_string(), "the Display text", 768);
    assert!(
        error_description.contains("Bad Gateway"),
        "{error_description}"
    );
}

#[tokio::test]
async fn a_json_error_description_with_control_characters_is_sanitized() {
    let body = json!({
        "error": "invalid_client\n",
        "error_description": format!("x\r\n{FORGED_LINE}\x1b[2J{}", "B".repeat(600)),
        "correlation_id": "id\r\nforged",
    })
    .to_string()
    .into_bytes();

    let err = error_for(400, body, "application/json").await;

    let AzureFicError::AzureError {
        error,
        error_description,
        correlation_id,
        ..
    } = &err
    else {
        panic!("expected AzureError, got {err:?}");
    };
    assert_log_safe(error, "error", 128);
    assert_log_safe(error_description, "error_description", 512);
    assert_log_safe(
        correlation_id.as_deref().unwrap_or_default(),
        "correlation_id",
        128,
    );
    assert_log_safe(&err.to_string(), "the Display text", 768);
    assert!(error.contains("invalid_client"), "{error}");
    assert!(error_description.starts_with('x'), "{error_description}");
}

/// A refusal whose description runs past the 512 bytes kept for a message keeps
/// its code, whichever member comes first, and the description that reaches
/// the error is still cut.
#[tokio::test]
async fn a_long_error_description_keeps_the_code() {
    let description = "d".repeat(4096);
    for body in [
        format!(r#"{{"error":"invalid_client","error_description":"{description}"}}"#),
        format!(r#"{{"error_description":"{description}","error":"invalid_client"}}"#),
    ] {
        let err = error_for(400, body.into_bytes(), "application/json").await;
        let AzureFicError::AzureError {
            error,
            error_description,
            ..
        } = &err
        else {
            panic!("expected AzureError, got {err:?}");
        };
        assert_eq!(error, "invalid_client");
        assert_log_safe(error_description, "error_description", 512);
    }
}

/// A refusal longer than the read bound does not parse whole; a code that
/// came before the cut is still read.
#[tokio::test]
async fn a_refusal_cut_at_the_read_bound_keeps_a_code_before_the_cut() {
    let description = "d".repeat(axess_factors::http_body::ERROR_BODY_PARSE_BYTES);
    let body = format!(r#"{{"error":"invalid_client","error_description":"{description}"}}"#);

    let err = error_for(400, body.into_bytes(), "application/json").await;

    let AzureFicError::AzureError { error, .. } = &err else {
        panic!("expected AzureError, got {err:?}");
    };
    assert_eq!(error, "invalid_client");
}

/// The request's federated token is held in a `ZeroizedString`, which wipes
/// its buffer when the request is dropped. The request has no `Drop` of its
/// own to keep in step with that field: taking the token out of it compiles
/// only while it has none.
#[test]
fn the_federated_token_is_held_in_a_zeroizing_string() {
    let AzureFicRequest {
        federated_token, ..
    } = AzureFicRequest::new("the-token");
    let held: ZeroizedString = federated_token;
    assert_eq!(&*held, "the-token");
}

/// The request carries the federated token, so its bound is held to two
/// minutes however long a bound the caller asks for.
#[test]
fn a_request_bound_over_two_minutes_is_held_to_two_minutes() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let ten_minutes = std::time::Duration::from_secs(600);
    let client = AzureFicClient::new("tenant", "app-id")
        .expect("client")
        .with_timeout(ten_minutes);
    assert_eq!(client.timeout, std::time::Duration::from_secs(120));
}
