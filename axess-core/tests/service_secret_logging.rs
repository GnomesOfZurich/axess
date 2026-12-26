#![cfg(all(feature = "service-secret", feature = "testing"))]
//! What the service-secret check logs about a refusal, and what it keeps
//! out of the log. Its own test binary: these assertions read a thread-scoped
//! tracing capture, and sibling tests in a shared binary can disturb the
//! thread-local dispatch state between the capture's install and the event
//! (observed: the callsite read enabled before the replay and
//! disabled inside the logger, on one thread, with the capture alive).

use std::sync::Arc;

use axess_clock::Timestamp;
use axess_clock::testing::MockClock;
use axess_core::middleware::service_secret::{
    SIGNATURE_HEADER, ServiceSecret, ServiceSecretCaller, ServiceSecretCheck, ServiceSecrets,
    SignedRequests,
};
use axess_core::stack::{AuthStack, Stacked, level};
use axess_core::testing::fixtures::TEST_PEER;
use axess_testing::mock_tracing::TracingCapture;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::{Router, routing::post};
use tower::ServiceExt;

const RELAY: &str = "relay-secret-0123456789abcdef0123456789";
const OTHER: &str = "other-secret-0123456789abcdef0123456789";
const EPOCH: i64 = 1_790_000_000;
const AUDIENCE: &str = "billing";

fn addressed(clock: &MockClock) -> SignedRequests {
    SignedRequests::default()
        .clock(Arc::new(clock.clone()))
        .audience(AUDIENCE)
}

fn secret(name: &str, value: &str) -> ServiceSecret {
    ServiceSecret::new(name, value).expect("long enough")
}

async fn echo(caller: ServiceSecretCaller, body: String) -> String {
    format!("{}:{body}", caller.name())
}

/// `/hook` under `check`, served through the stack.
fn app(check: ServiceSecretCheck) -> Router {
    let stack = AuthStack::new((), axess_core::testing::test_edge());
    let routes: Router<Stacked<level::ServiceSecret>> = Router::new().route("/hook", post(echo));
    stack
        .edge(stack.service_secrets(check, routes))
        .serve()
        .into_test_router(TEST_PEER)
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let res = app.clone().oneshot(req).await.expect("infallible");
    let status = res.status();
    let headers = res.headers().clone();
    let body = axum::body::to_bytes(res.into_body(), 1024)
        .await
        .expect("body");
    (
        status,
        headers,
        String::from_utf8(body.to_vec()).expect("utf8"),
    )
}

fn post_with(header: Option<(&str, &str)>) -> Request<Body> {
    let mut builder = Request::builder().method(Method::POST).uri("/hook");
    if let Some((name, value)) = header {
        builder = builder.header(name, value);
    }
    builder.body(Body::from("x")).expect("request")
}

fn clock() -> MockClock {
    MockClock::at(Timestamp::from_unix_seconds(EPOCH).expect("valid"))
}

fn signed_app(config: SignedRequests) -> Router {
    let secrets: ServiceSecrets = [secret("relay", RELAY), secret("other", OTHER)]
        .into_iter()
        .collect();
    app(ServiceSecretCheck::signed(secrets, config).expect("addressed"))
}

fn signed(value: &str, at: i64, method: Method, target: &str, body: &str) -> Request<Body> {
    let header = secret("caller", value).signer().sign_for(
        AUDIENCE,
        at,
        &method,
        target,
        &axum::http::HeaderMap::new(),
        body.as_bytes(),
    );
    Request::builder()
        .method(Method::POST)
        .uri("/hook")
        .header(SIGNATURE_HEADER, header)
        .body(Body::from(body.to_owned()))
        .expect("request")
}

fn service_events(capture: &TracingCapture) -> Vec<String> {
    capture
        .events()
        .iter()
        .filter(|e| e.target == "axess::service_secret")
        .map(|e| format!("{} {}", e.level, e.message))
        .collect()
}

/// A replayed signature is refused and leaves exactly one warning naming the
/// reason and the caller, and nothing that could replay or forge a request.
#[tokio::test]
async fn a_replay_is_logged_once_with_the_caller_and_no_secret_material() {
    let capture = TracingCapture::install();
    let clock = clock();
    let app = signed_app(addressed(&clock));
    let req = || signed(RELAY, EPOCH, Method::POST, "/hook", "x");
    assert_eq!(send(&app, req()).await.0, StatusCode::OK);
    assert_eq!(send(&app, req()).await.0, StatusCode::UNAUTHORIZED);

    let events = service_events(&capture);
    let warns: Vec<_> = events.iter().filter(|e| e.starts_with("WARN")).collect();
    assert_eq!(warns.len(), 1, "{events:?}");
    assert!(
        warns[0].contains("replay") && warns[0].contains("relay"),
        "{warns:?}"
    );
    let header = secret("relay", RELAY).signer().sign_for(
        AUDIENCE,
        EPOCH,
        &Method::POST,
        "/hook",
        &axum::http::HeaderMap::new(),
        b"x",
    );
    let header = header.to_str().expect("ascii").to_owned();
    let tag = header.split("v3=").nth(1).expect("tag");
    for event in &events {
        assert!(!event.contains(tag) && !event.contains(RELAY), "{event}");
    }
}

/// Routine refusals are `debug`, each with its reason.
#[tokio::test]
async fn bad_credentials_are_logged_at_debug_with_their_reason() {
    let capture = TracingCapture::install();
    let clock = clock();
    let signed_app = signed_app(addressed(&clock));
    let stale = signed(RELAY, EPOCH - 3600, Method::POST, "/hook", "x");
    assert_eq!(send(&signed_app, stale).await.0, StatusCode::UNAUTHORIZED);
    let forged = signed(
        "wrong-secret-0123456789abcdef0123456789",
        EPOCH,
        Method::POST,
        "/hook",
        "x",
    );
    assert_eq!(send(&signed_app, forged).await.0, StatusCode::UNAUTHORIZED);

    let secrets: ServiceSecrets = [secret("relay", RELAY)].into_iter().collect();
    let bearer = app(ServiceSecretCheck::bearer(secrets));
    assert_eq!(
        send(&bearer, post_with(None)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let wrong = post_with(Some(("authorization", "Bearer nope")));
    assert_eq!(send(&bearer, wrong).await.0, StatusCode::UNAUTHORIZED);

    let events = service_events(&capture);
    for reason in [
        "stale_stamp",
        "bad_signature",
        "no_credential",
        "bad_secret",
    ] {
        assert!(
            events
                .iter()
                .any(|e| e.starts_with("DEBUG") && e.contains(reason)),
            "{reason} in {events:?}"
        );
    }
    assert!(events.iter().all(|e| !e.starts_with("WARN")), "{events:?}");
}

/// How many of `events` start with `level` and name `reason`.
fn logged(events: &[String], level: &str, reason: &str) -> usize {
    events
        .iter()
        .filter(|e| e.starts_with(level) && e.contains(reason))
        .count()
}

/// Replays in one second leave one warning; the rest are `debug`, so a flood
/// of replays is not a flood of warnings. The next second warns again.
#[tokio::test]
async fn replays_in_one_second_warn_once() {
    let capture = TracingCapture::install();
    let clock = clock();
    let app = signed_app(addressed(&clock));
    let req = || signed(RELAY, EPOCH, Method::POST, "/hook", "x");
    assert_eq!(send(&app, req()).await.0, StatusCode::OK);
    for attempt in 1..=3 {
        assert_eq!(
            send(&app, req()).await.0,
            StatusCode::UNAUTHORIZED,
            "replay {attempt}"
        );
    }
    let events = service_events(&capture);
    assert_eq!(logged(&events, "WARN", "replay"), 1, "{events:?}");
    assert_eq!(logged(&events, "DEBUG", "replay"), 2, "{events:?}");

    clock.advance_secs(1);
    assert_eq!(send(&app, req()).await.0, StatusCode::UNAUTHORIZED);
    let events = service_events(&capture);
    assert_eq!(logged(&events, "WARN", "replay"), 2, "{events:?}");
}

/// A full replay memory refuses good traffic, so it is a warning, and one a
/// second: the next refusal in that second is `debug`.
#[tokio::test]
async fn a_full_replay_memory_warns_once_a_second() {
    let capture = TracingCapture::install();
    let clock = clock();
    let app = signed_app(addressed(&clock).max_remembered(1));
    let req = |body: &str| signed(RELAY, EPOCH, Method::POST, "/hook", body);
    assert_eq!(send(&app, req("a")).await.0, StatusCode::OK);
    for body in ["b", "c"] {
        assert_eq!(
            send(&app, req(body)).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    let events = service_events(&capture);
    assert_eq!(logged(&events, "WARN", "cache_full"), 1, "{events:?}");
    assert_eq!(logged(&events, "DEBUG", "cache_full"), 1, "{events:?}");
}

/// A refusal names the client address the edge resolved, for a presented
/// secret and for a signed request.
#[tokio::test]
async fn a_refusal_names_the_client_address() {
    let capture = TracingCapture::install();
    let peer = std::net::SocketAddr::from(([203, 0, 113, 9], 40_000));
    let secrets: ServiceSecrets = [secret("relay", RELAY)].into_iter().collect();
    let bearer = app(ServiceSecretCheck::bearer(secrets));
    let signed_route = signed_app(addressed(&clock()));
    for app in [&bearer, &signed_route] {
        let mut req = post_with(None);
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        assert_eq!(send(app, req).await.0, StatusCode::UNAUTHORIZED);
    }
    let events = service_events(&capture);
    for reason in ["no_credential", "malformed"] {
        assert!(
            events
                .iter()
                .any(|e| e.contains(reason) && e.contains("peer=203.0.113.9")),
            "{reason} in {events:?}"
        );
    }
}
