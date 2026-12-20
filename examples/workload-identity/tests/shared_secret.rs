//! The shared-secret recipe end to end: the caller signs, the route
//! verifies, and what a captured request can no longer do.

use axess::client_address::TrustedProxies;
use axess::service_secret::{ServiceSecret, ServiceSecrets};
use axess::{AuthStack, Edge};
use axess_clock::testing::MockClock;
use axess_example_workload_identity::shared_secret::{
    BOUNCE_PATH, BounceReport, bounce_routes_on, signed_bounce,
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use tower::ServiceExt;

const SECRET: &str = "4f1c0d9a7e2b4c6d8e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b";

/// The time the caller signs at: the instant the routes' clock is set to.
fn now() -> i64 {
    MockClock::reference_time().unix_seconds()
}

/// The bounce routes for `secrets`, judging signatures on a mock clock set
/// to the reference instant, served through the stack.
fn bounce_routes(
    secrets: ServiceSecrets,
) -> Result<axum::Router, axess::service_secret::ServiceSecretError> {
    let stack = AuthStack::new((), Edge::new(TrustedProxies::default()));
    let routes = bounce_routes_on(
        &stack,
        secrets,
        std::sync::Arc::new(MockClock::at_reference()),
    )?;
    Ok(stack
        .edge(routes)
        .serve()
        .into_test_router(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000))))
}

fn report() -> BounceReport {
    BounceReport {
        address: "someone@example.org".into(),
        reason: "550 5.1.1 user unknown".into(),
    }
}

fn configured() -> ServiceSecrets {
    ServiceSecrets::new().with(ServiceSecret::new("intake", SECRET).expect("long enough"))
}

fn signer() -> axess::service_secret::ServiceSigner {
    ServiceSecret::new("intake", SECRET)
        .expect("long enough")
        .signer()
}

#[tokio::test]
async fn a_signed_report_is_accepted() {
    let res = bounce_routes(configured())
        .expect("addressed")
        .oneshot(signed_bounce(&signer(), now(), &report()))
        .await
        .expect("infallible");
    assert_eq!(res.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn a_captured_request_cannot_be_altered_or_replayed() {
    let routes = bounce_routes(configured()).expect("addressed");
    let at = now();

    let mut altered = signed_bounce(&signer(), at, &report());
    *altered.body_mut() = Body::from(r#"{"address":"ceo@example.org","reason":"x"}"#);
    let res = routes.clone().oneshot(altered).await.expect("infallible");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let first = routes
        .clone()
        .oneshot(signed_bounce(&signer(), at, &report()))
        .await
        .expect("infallible");
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    let replay = routes
        .oneshot(signed_bounce(&signer(), at, &report()))
        .await
        .expect("infallible");
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_route_without_a_secret_does_not_exist() {
    let res = bounce_routes(ServiceSecrets::new())
        .expect("addressed")
        .oneshot(signed_bounce(&signer(), now(), &report()))
        .await
        .expect("infallible");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

/// A request signed for another service that shares the secret does not
/// verify at the bounce route.
#[tokio::test]
async fn a_signature_made_for_another_recipient_is_refused() {
    let body = serde_json::to_vec(&report()).expect("serializes");
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    let header = signer().sign_for(
        "reports",
        now(),
        &Method::POST,
        BOUNCE_PATH,
        &headers,
        &body,
    );
    let req = Request::post(BOUNCE_PATH)
        .header("content-type", "application/json")
        .header(axess::service_secret::SIGNATURE_HEADER, header)
        .body(Body::from(body))
        .expect("request");
    let res = bounce_routes(configured())
        .expect("addressed")
        .oneshot(req)
        .await
        .expect("infallible");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}
