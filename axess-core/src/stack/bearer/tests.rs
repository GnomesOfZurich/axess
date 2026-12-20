//! Unit tests of the bearer check and its readers.

use super::*;
use crate::stack::{AuthStack, level};
use crate::testing::fixtures::TEST_PEER;
use axess_clock::testing::MockClock;
use axess_factors::bearer::BearerConfig;
use axess_testing::readiness::{NotReady, Unready, poll_ready_once};
use axum::Router;
use axum::body::Body;
use axum::http::header::WWW_AUTHENTICATE;
use axum::routing::get;
use tower::ServiceExt;

/// A check that trusts no issuer: every token is refused, and a request
/// with none passes.
fn no_issuers() -> BearerTokenCheck {
    BearerTokenCheck::new(
        BearerConfig::new(Vec::new()).with_clock(Arc::new(MockClock::at_reference())),
    )
}

async fn required(workload: BearerWorkload) -> String {
    workload.subject()
}

async fn optional(workload: Option<BearerWorkload>) -> &'static str {
    match workload {
        Some(_) => "a workload",
        None => "no token",
    }
}

fn served() -> Router {
    let stack = AuthStack::new((), crate::testing::test_edge());
    let routes: Router<Stacked<level::Bearer>> = Router::new()
        .route("/required", get(required))
        .route("/optional", get(optional));
    stack
        .edge(stack.bearer_tokens(no_issuers(), routes))
        .serve()
        .into_test_router(TEST_PEER)
}

async fn answer(path: &str, authorization: Option<&str>) -> Response {
    let mut request = Request::get(path);
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    served()
        .oneshot(request.body(Body::empty()).expect("a request"))
        .await
        .expect("infallible")
}

#[tokio::test]
async fn a_request_with_no_token_that_reaches_a_reader_of_its_workload_is_unauthorized() {
    let response = answer("/required", None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get(WWW_AUTHENTICATE)
            .map(|v| v.as_bytes()),
        Some(b"Bearer".as_slice())
    );
}

#[tokio::test]
async fn an_optional_workload_reads_none_for_a_request_with_no_token() {
    let response = answer("/optional", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64)
        .await
        .expect("a body");
    assert_eq!(&body[..], b"no token");
}

#[tokio::test]
async fn a_token_the_check_refuses_is_answered_before_any_route() {
    for path in ["/required", "/optional"] {
        let response = answer(path, Some("Bearer not.a.jwt")).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get(WWW_AUTHENTICATE)
                .map(|v| v.as_bytes()),
            Some(br#"Bearer error="invalid_token""#.as_slice())
        );
    }
}

/// A request rebuilt without its extensions after the check is the
/// defensive branch: 500, never a workload or a `None`.
#[tokio::test]
async fn a_reader_of_a_request_the_check_never_saw_answers_500() {
    let mut parts = Request::get("/")
        .body(())
        .expect("a request")
        .into_parts()
        .0;
    let state = Stacked::<level::Bearer>::new(());
    let required = <BearerWorkload as FromRequestParts<_>>::from_request_parts(&mut parts, &state)
        .await
        .expect_err("no record");
    assert_eq!(required.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let optional =
        <BearerWorkload as OptionalFromRequestParts<_>>::from_request_parts(&mut parts, &state)
            .await
            .expect_err("no record");
    assert_eq!(optional.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

/// The check passes its inner service's readiness on: pending while the
/// inner service is pending, and the inner service's error when its
/// readiness fails.
#[test]
fn the_check_passes_readiness_through() {
    let layer = CheckLayer::new(no_issuers());

    let inner = Unready::<Response>::pending();
    let mut service = layer.layer(inner.clone());
    assert!(
        poll_ready_once::<_, Request>(&mut service).is_pending(),
        "a pending inner service leaves the check pending"
    );
    assert_eq!(inner.polls(), 1, "the inner service was asked");

    let inner = Unready::<Response>::failing();
    let mut service = layer.layer(inner.clone());
    assert_eq!(
        poll_ready_once::<_, Request>(&mut service),
        Poll::Ready(Err(NotReady::Failed)),
        "the inner service's readiness error is the check's"
    );
    assert_eq!(inner.polls(), 1, "the inner service was asked");
}
