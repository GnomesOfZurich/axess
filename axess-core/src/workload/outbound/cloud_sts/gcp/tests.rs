//! Tests for the GCP Workload Identity Federation adapter.
//!
//! Stage 1 (STS): wiremock asserts on the RFC 8693 form body shape
//! (grant_type / audience / scope / requested_token_type /
//! subject_token / subject_token_type) and parses GCP's JSON
//! response.
//!
//! Stage 2 (IAM Credentials): wiremock asserts on the URL templating
//! (the SA email appears in the path), the `Authorization: Bearer
//! <federated>` header, and the request body (`scope` array,
//! optional `lifetime`).

use super::*;
use serde_json::json;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn sample_audience() -> WorkloadIdentityPoolProvider {
    WorkloadIdentityPoolProvider::new(123_456_789, "axess-pool", "github-actions")
}

fn sts_endpoint(server: &MockServer) -> Url {
    Url::parse(&format!("{}/v1/token", server.uri())).unwrap()
}

fn iam_base(server: &MockServer) -> Url {
    Url::parse(&format!("{}/", server.uri())).unwrap()
}

#[test]
fn workload_identity_pool_provider_formats_audience_correctly() {
    let aud = WorkloadIdentityPoolProvider::new(123, "pool", "prov");
    assert_eq!(
        aud.as_str(),
        "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/prov"
    );
}

#[test]
fn workload_identity_pool_provider_from_audience_escape_hatch() {
    let aud = WorkloadIdentityPoolProvider::from_audience("//iam.googleapis.com/projects/9/...");
    assert_eq!(aud.as_str(), "//iam.googleapis.com/projects/9/...");
}

#[tokio::test]
async fn sts_happy_path_returns_federated_token() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/token"))
        .and(header("content-type", "application/x-www-form-urlencoded"))
        .and(body_string_contains(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange",
        ))
        .and(body_string_contains(
            "audience=%2F%2Fiam.googleapis.com%2Fprojects%2F123456789",
        ))
        .and(body_string_contains(
            "subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt",
        ))
        .and(body_string_contains(
            "requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token",
        ))
        .and(body_string_contains("subject_token=external-jwt"))
        .and(body_string_contains(
            "scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "federated-token-xyz",
            "expires_in": 3600,
            "token_type": "Bearer",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = GcpStsClient::new()
        .expect("client")
        .with_endpoint(sts_endpoint(&server));
    let token = client
        .exchange_token(
            "external-jwt",
            &sample_audience(),
            &["https://www.googleapis.com/auth/cloud-platform"],
        )
        .await
        .expect("STS exchange");
    assert_eq!(&*token.access_token, "federated-token-xyz");
    assert_eq!(token.expires_in, Some(3600));
    assert_eq!(token.token_type, "Bearer");
}

#[tokio::test]
async fn sts_invalid_target_audience_surfaces_as_sts_error() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_target",
            "error_description": "audience is invalid",
        })))
        .mount(&server)
        .await;
    let client = GcpStsClient::new()
        .expect("client")
        .with_endpoint(sts_endpoint(&server));
    let err = client
        .exchange_token("token", &sample_audience(), &["scope"])
        .await
        .expect_err("400 must propagate");
    match err {
        GcpError::Sts { http_status, body } => {
            assert_eq!(http_status, 400);
            assert!(body.contains("invalid_target"));
        }
        other => panic!("expected Sts error, got {other:?}"),
    }
}

/// The body of an STS refusal reaches the error with control characters and
/// the Unicode line separators escaped, so the endpoint cannot forge a log
/// line through it.
#[tokio::test]
async fn an_sts_error_body_is_log_safe() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/token"))
        .respond_with(ResponseTemplate::new(400).set_body_raw(
            "invalid_target\r\nINFO forged line\x1b[2J\u{2028}",
            "text/plain",
        ))
        .mount(&server)
        .await;
    let client = GcpStsClient::new()
        .expect("client")
        .with_endpoint(sts_endpoint(&server));
    let err = client
        .exchange_token("token", &sample_audience(), &["scope"])
        .await
        .expect_err("400 must propagate");
    let GcpError::Sts { body, .. } = &err else {
        panic!("expected Sts error, got {err:?}");
    };
    assert!(!body.chars().any(char::is_control), "{body:?}");
    assert!(!body.contains('\u{2028}'), "{body:?}");
    assert!(
        body.contains("invalid_target") && body.contains("forged line"),
        "{body}"
    );
    assert!(!err.to_string().chars().any(char::is_control), "{err}");
}

/// A huge STS error body reaches the error cut at the reader's cap with its
/// truncation suffix, which the sanitiser does not cut off.
#[tokio::test]
async fn a_huge_sts_error_body_keeps_its_truncation_suffix() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    use axess_factors::http_body::{ERROR_BODY_BYTES, TRUNCATED_SUFFIX};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/token"))
        .respond_with(
            ResponseTemplate::new(400).set_body_raw(vec![b'x'; 10 * 1024 * 1024], "text/plain"),
        )
        .mount(&server)
        .await;
    let client = GcpStsClient::new()
        .expect("client")
        .with_endpoint(sts_endpoint(&server));
    let err = client
        .exchange_token("token", &sample_audience(), &["scope"])
        .await
        .expect_err("400 must propagate");
    let GcpError::Sts { body, .. } = &err else {
        panic!("expected Sts error, got {err:?}");
    };
    assert!(body.ends_with(TRUNCATED_SUFFIX), "{} bytes", body.len());
    assert_eq!(body.len(), ERROR_BODY_BYTES + TRUNCATED_SUFFIX.len());
}

#[tokio::test]
async fn sts_empty_access_token_rejects_as_malformed() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "",
            "token_type": "Bearer",
        })))
        .mount(&server)
        .await;
    let client = GcpStsClient::new()
        .expect("client")
        .with_endpoint(sts_endpoint(&server));
    let err = client
        .exchange_token("token", &sample_audience(), &["scope"])
        .await
        .expect_err("empty access_token must reject");
    assert!(matches!(err, GcpError::MalformedResponse(_)));
}

/// An STS answer with a long string where a number belongs is refused with
/// serde's message cut, not with the remote value whole.
#[tokio::test]
async fn an_sts_answer_that_does_not_parse_is_reported_bounded() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    let long = "A".repeat(60 * 1024);
    Mock::given(method("POST"))
        .and(path("/v1/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "t",
            "token_type": "Bearer",
            "expires_in": long,
        })))
        .mount(&server)
        .await;
    let client = GcpStsClient::new()
        .expect("client")
        .with_endpoint(sts_endpoint(&server));

    let err = client
        .exchange_token("token", &sample_audience(), &["scope"])
        .await
        .expect_err("the answer does not parse");

    let text = err.to_string();
    assert!(matches!(err, GcpError::MalformedResponse(_)), "{err:?}");
    assert!(text.len() <= 1024, "{} bytes in one error", text.len());
    assert!(
        text.contains("line 1 column"),
        "the position is kept: {text}"
    );
}

#[tokio::test]
async fn impersonation_happy_path_returns_sa_token() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/-/serviceAccounts/axess-worker@my-project.iam.gserviceaccount.com:generateAccessToken",
        ))
        .and(header(
            "authorization",
            "Bearer federated-token-from-step-1",
        ))
        .and(body_string_contains("https://www.googleapis.com/auth/bigquery"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "ya29.sa-scoped-token",
            "expireTime": "2030-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let imp = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_endpoint_base(iam_base(&server));
    let token = imp
        .generate_access_token(
            "federated-token-from-step-1",
            "axess-worker@my-project.iam.gserviceaccount.com",
            &["https://www.googleapis.com/auth/bigquery"],
            None,
        )
        .await
        .expect("impersonation");
    assert_eq!(&*token.access_token, "ya29.sa-scoped-token");
    assert_eq!(
        token.expire_time,
        axess_clock::Timestamp::parse_rfc3339("2030-01-01T00:00:00Z").unwrap(),
    );
}

#[tokio::test]
async fn impersonation_carries_lifetime_when_set() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
        ))
        .and(body_string_contains("\"lifetime\":\"1800s\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "tok",
            "expireTime": "2030-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let imp = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_endpoint_base(iam_base(&server));
    imp.generate_access_token(
        "fed",
        "sa@p.iam.gserviceaccount.com",
        &["scope"],
        Some(1800),
    )
    .await
    .expect("lifetime path");
}

#[tokio::test]
async fn impersonation_403_surfaces_as_iam_credentials_error() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
        ))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {
                "code": 403,
                "message": "Permission iam.serviceAccounts.getAccessToken denied",
                "status": "PERMISSION_DENIED",
            }
        })))
        .mount(&server)
        .await;
    let imp = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_endpoint_base(iam_base(&server));
    let err = imp
        .generate_access_token("fed", "sa@p.iam.gserviceaccount.com", &["scope"], None)
        .await
        .expect_err("403 must propagate");
    match err {
        GcpError::IamCredentials { http_status, body } => {
            assert_eq!(http_status, 403);
            assert!(body.contains("PERMISSION_DENIED"));
        }
        other => panic!("expected IamCredentials, got {other:?}"),
    }
}

#[tokio::test]
async fn impersonation_malformed_expire_time_rejects() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "tok",
            "expireTime": "soon",
        })))
        .mount(&server)
        .await;
    let imp = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_endpoint_base(iam_base(&server));
    let err = imp
        .generate_access_token("fed", "sa@p.iam.gserviceaccount.com", &["scope"], None)
        .await
        .expect_err("bad expireTime must reject");
    assert!(matches!(err, GcpError::MalformedResponse(_)));
}

#[test]
fn default_endpoints_point_at_production_gcp() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let sts = GcpStsClient::new().expect("client");
    assert_eq!(
        sts.endpoint().as_str(),
        "https://sts.googleapis.com/v1/token"
    );
    let imp = GcpServiceAccountImpersonator::new().expect("client");
    assert_eq!(
        imp.endpoint_base().as_str(),
        "https://iamcredentials.googleapis.com/"
    );
}

#[tokio::test]
async fn service_account_is_confined_to_one_path_segment() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/-/serviceAccounts/a%2F..%2Fb%3Fx:generateAccessToken",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "tok",
            "expireTime": "2030-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let imp = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_endpoint_base(iam_base(&server));
    imp.generate_access_token("fed", "a/../b?x", &["scope"], None)
        .await
        .expect("slash and query characters stay inside the account segment");
}

/// A silent STS endpoint must not hold the caller: the exchange ends in a
/// transport error at the configured timeout, even on an HTTP client
/// supplied without one.
#[tokio::test]
async fn a_silent_sts_endpoint_times_out() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({
                    "access_token": "federated",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                }))
                .set_delay(std::time::Duration::from_secs(5)),
        )
        .mount(&server)
        .await;
    let client = GcpStsClient::new()
        .expect("client")
        .with_endpoint(sts_endpoint(&server))
        .with_client_settings(|settings| settings.timeout(std::time::Duration::from_secs(3600)))
        .expect("client settings")
        .with_timeout(std::time::Duration::from_millis(150));

    let started = axess_testing::stopwatch::Stopwatch::start();
    let err = client
        .exchange_token("jwt", &sample_audience(), &["scope"])
        .await
        .expect_err("must time out");
    assert!(matches!(err, GcpError::Transport(_)), "{err:?}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "ended after the mock's delay, so the timeout did not end it: {:?}",
        started.elapsed()
    );
}

/// The impersonation call carries the same bound.
#[tokio::test]
async fn a_silent_iam_credentials_endpoint_times_out() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({
                    "accessToken": "ya29.sa",
                    "expireTime": "2030-01-01T00:00:00Z",
                }))
                .set_delay(std::time::Duration::from_secs(5)),
        )
        .mount(&server)
        .await;
    let client = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_endpoint_base(iam_base(&server))
        .with_client_settings(|settings| settings.timeout(std::time::Duration::from_secs(3600)))
        .expect("client settings")
        .with_timeout(std::time::Duration::from_millis(150));

    let started = axess_testing::stopwatch::Stopwatch::start();
    let err = client
        .generate_access_token("federated", "sa@p.iam.gserviceaccount.com", &["s"], None)
        .await
        .expect_err("must time out");
    assert!(matches!(err, GcpError::Transport(_)), "{err:?}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "ended after the mock's delay, so the timeout did not end it: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_plain_http_remote_sts_endpoint_is_refused_before_any_request() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let client = GcpStsClient::new()
        .expect("client")
        .with_endpoint(Url::parse("http://192.0.2.1:9/v1/token").unwrap());
    let err = client
        .exchange_token("jwt", &sample_audience(), &["scope"])
        .await
        .unwrap_err();
    assert!(
        matches!(&err, GcpError::Transport(m) if m.contains("must be https")),
        "{err}"
    );
}

#[tokio::test]
async fn a_plain_http_remote_impersonation_base_is_refused_before_any_request() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let client = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_endpoint_base(Url::parse("http://192.0.2.1:9/").unwrap());
    let err = client
        .generate_access_token(
            "federated",
            "sa@p.iam.gserviceaccount.com",
            &["scope"],
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, GcpError::Transport(m) if m.contains("must be https")),
        "{err}"
    );
}

/// A client that cannot be built is an error, never `reqwest::Client::default()`
/// (redirects followed, no connect timeout) in its place. A `User-Agent` that
/// is not a header value is a build failure a test can arrange whatever TLS
/// backend the feature set resolves to.
#[test]
fn an_sts_client_that_cannot_be_built_is_an_error_not_a_default_client() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let err = GcpStsClient::new()
        .expect("client")
        .with_client_settings(|settings| settings.user_agent("not a\nheader value"))
        .err()
        .expect("a failed build must surface, not fall back to an unhardened client");
    assert!(matches!(err, GcpError::ClientBuild(_)), "{err:?}");
    assert!(
        GcpStsClient::new().is_ok(),
        "the default build still succeeds"
    );
}

/// The impersonator on the same terms as the STS client.
#[test]
fn an_impersonator_that_cannot_be_built_is_an_error_not_a_default_client() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let err = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_client_settings(|settings| settings.user_agent("not a\nheader value"))
        .err()
        .expect("a failed build must surface, not fall back to an unhardened client");
    assert!(matches!(err, GcpError::ClientBuild(_)), "{err:?}");
    assert!(
        GcpServiceAccountImpersonator::new().is_ok(),
        "the default build still succeeds"
    );
}

/// A base URL given without a trailing slash still ends in its last path
/// segment: `join` would replace it, sending the request beside the prefix
/// instead of under it.
#[tokio::test]
async fn an_endpoint_base_without_a_trailing_slash_keeps_its_last_segment() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/proxy/iam/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "tok",
            "expireTime": "2030-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let base = Url::parse(&format!("{}/proxy/iam", server.uri())).unwrap();
    let imp = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_endpoint_base(base);
    imp.generate_access_token("fed", "sa@p.iam.gserviceaccount.com", &["scope"], None)
        .await
        .expect("the request goes under the prefix");
}

/// The expiry is the endpoint's text, so it is read to the grammar of
/// RFC 3339 alone: each spelling the compatible reader also takes is
/// refused, and a numeric offset in the grammar is read.
#[tokio::test]
async fn an_expire_time_outside_the_grammar_of_rfc_3339_is_refused() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let account = "sa@p.iam.gserviceaccount.com";
    let answer = |expire_time: &str| {
        ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "tok",
            "expireTime": expire_time,
        }))
    };
    for lenient in [
        "2030-01-01 00:00:00Z",
        "2030-01-01T00:00:00 UTC",
        "2030-01-01T00:00:00+0000",
        "2030-1-1T0:0:0Z",
        "+2030-01-01T00:00:00Z",
        "2030-01-01T00:00:00.1234567890Z",
        "2030-01-01T12:34:60Z",
        " 2030-01-01T00:00:00Z",
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(answer(lenient))
            .mount(&server)
            .await;
        let imp = GcpServiceAccountImpersonator::new()
            .expect("client")
            .with_endpoint_base(iam_base(&server));
        let err = imp
            .generate_access_token("fed", account, &["scope"], None)
            .await
            .expect_err("an expiry outside the grammar must reject");
        assert!(
            matches!(&err, GcpError::MalformedResponse(reason) if reason.starts_with("expireTime not RFC3339")),
            "{lenient:?}: {err:?}"
        );
    }

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(answer("2030-01-01T01:00:00.5+01:00"))
        .mount(&server)
        .await;
    let token = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_endpoint_base(iam_base(&server))
        .generate_access_token("fed", account, &["scope"], None)
        .await
        .expect("an expiry in the grammar reads");
    assert_eq!(
        token.expire_time,
        axess_clock::Timestamp::new(1_893_456_000, 500_000_000).expect("inside the range"),
    );
}

/// Both calls carry a credential (the workload's token, then the federated
/// token), so their bound is held to two minutes however long a bound the
/// caller asks for.
#[test]
fn a_call_bound_over_two_minutes_is_held_to_two_minutes() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let ten_minutes = std::time::Duration::from_secs(600);
    let sts = GcpStsClient::new()
        .expect("client")
        .with_timeout(ten_minutes);
    assert_eq!(sts.timeout, std::time::Duration::from_secs(120));
    let impersonator = GcpServiceAccountImpersonator::new()
        .expect("client")
        .with_timeout(ten_minutes);
    assert_eq!(impersonator.timeout, std::time::Duration::from_secs(120));
}
