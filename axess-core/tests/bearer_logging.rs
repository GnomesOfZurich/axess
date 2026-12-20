#![cfg(all(feature = "bearer", feature = "testing"))]
//! Where the bearer level logs: the check's refusal of a token and the
//! configuration's warning for an issuer with no audience pin share one
//! target, so one log filter sees every bearer event. Its own test binary:
//! these assertions read a thread-scoped tracing capture, which sibling
//! tests in a shared binary can disturb.

use std::sync::Arc;

use axess_clock::testing::MockClock;
use axess_core::stack::{AuthStack, Stacked, level};
use axess_core::testing::fixtures::TEST_PEER;
use axess_factors::bearer::{BearerConfig, BearerIssuerConfig, BearerTokenCheck, BearerWorkload};
use axess_testing::mock_tracing::TracingCapture;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{Router, routing::get};
use jsonwebtoken::jwk::JwkSet;
use tower::ServiceExt;

const TARGET: &str = "axess::factors::bearer";

async fn subject(workload: BearerWorkload) -> String {
    workload.subject()
}

#[tokio::test]
async fn the_refusal_and_the_audience_warning_are_logged_under_one_target() {
    let capture = TracingCapture::install();
    let config = BearerConfig::new(vec![BearerIssuerConfig::any_audience_dangerous(
        "https://issuer.example.com",
        Arc::new(JwkSet { keys: Vec::new() }),
    )])
    .with_clock(Arc::new(MockClock::at_reference()));
    let stack = AuthStack::new((), axess_core::testing::test_edge());
    let routes: Router<Stacked<level::Bearer>> = Router::new().route("/", get(subject));
    let app = stack
        .edge(stack.bearer_tokens(BearerTokenCheck::new(config), routes))
        .serve()
        .into_test_router(TEST_PEER);

    let request = Request::get("/")
        .header("authorization", "Bearer not.a.jwt")
        .body(Body::empty())
        .expect("a request");
    let response = app.oneshot(request).await.expect("infallible");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let events = capture.events();
    let bearer: Vec<_> = events
        .iter()
        .filter(|e| e.message.to_ascii_lowercase().contains("bearer"))
        .collect();
    assert!(
        bearer.iter().all(|e| e.target == TARGET),
        "every bearer event is under {TARGET}: {bearer:?}"
    );
    assert!(
        bearer
            .iter()
            .any(|e| e.level == tracing::Level::WARN && e.message.contains("no audience pin")),
        "{bearer:?}"
    );
    let refusals: Vec<_> = bearer
        .iter()
        .filter(|e| e.level == tracing::Level::DEBUG)
        .collect();
    assert_eq!(refusals.len(), 1, "{bearer:?}");
    assert!(
        refusals[0].message.starts_with("Bearer token rejected: "),
        "{refusals:?}"
    );
}
