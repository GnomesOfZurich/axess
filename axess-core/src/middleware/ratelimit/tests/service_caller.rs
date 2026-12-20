//! The limit of the service-secret level: one budget per configured caller,
//! keyed on the name the matching secret was configured under, and a request
//! the check refuses is never counted.

use super::*;
use crate::metrics::MetricSinks;
use crate::middleware::service_secret::{
    ServiceSecret, ServiceSecretCaller, ServiceSecretCheck, ServiceSecrets,
};
use crate::stack::prelude::*;
use crate::stack::{AuthStack, Stacked, level};
use crate::testing::RecordingMetrics;
use crate::testing::fixtures::TEST_PEER;
use axum::body::Body;
use axum::http::Request;
use axum::routing::post;
use tower::ServiceExt;

const RELAY: &str = "relay-secret-0123456789abcdef0123456789";
const INTAKE: &str = "intake-secret-0123456789abcdef012345678";

async fn named(caller: ServiceSecretCaller) -> String {
    caller.name()
}

/// One route under the bearer-secret check of two callers, `relay` and
/// `intake`, with `limiter` on it.
fn served(limiter: RateLimiter<limit_key::ServiceSecretCaller>) -> Router {
    let secrets: ServiceSecrets = [
        ServiceSecret::new("relay", RELAY).expect("long enough"),
        ServiceSecret::new("intake", INTAKE).expect("long enough"),
    ]
    .into_iter()
    .collect();
    let stack = AuthStack::new((), crate::testing::test_edge());
    let routes: Router<Stacked<level::ServiceSecret>> =
        Router::new().route("/hook", post(named)).gate(limiter);
    let sealed = stack.service_secrets(ServiceSecretCheck::bearer(secrets), routes);
    stack.edge(sealed).serve().into_test_router(TEST_PEER)
}

fn presenting(secret: Option<&str>) -> Request<Body> {
    let mut request = Request::post("/hook");
    if let Some(secret) = secret {
        request = request.header("authorization", format!("Bearer {secret}"));
    }
    request.body(Body::empty()).expect("a request")
}

async fn answer(app: &Router, request: Request<Body>) -> (StatusCode, String) {
    let response = app.clone().oneshot(request).await.expect("infallible");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("a body");
    (status, String::from_utf8(body.to_vec()).expect("text"))
}

#[tokio::test]
async fn a_service_caller_limit_keeps_one_budget_per_caller() {
    let app = served(RateLimiter::by_service_caller(cfg(1)));
    assert_eq!(
        answer(&app, presenting(Some(RELAY))).await,
        (StatusCode::OK, "relay".to_owned())
    );
    assert_eq!(
        answer(&app, presenting(Some(RELAY))).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "relay's one request of the window is spent"
    );
    assert_eq!(
        answer(&app, presenting(Some(INTAKE))).await,
        (StatusCode::OK, "intake".to_owned()),
        "intake draws on a budget of its own"
    );
}

#[tokio::test]
async fn a_request_the_check_refuses_is_never_counted() {
    let recorder = Arc::new(RecordingMetrics::default());
    let config = cfg(1).with_metrics(MetricSinks::noop().with_request_guard(recorder.clone()));
    let app = served(RateLimiter::by_service_caller(config));
    for secret in [None, Some("not-a-configured-secret-0123456789abcdef")] {
        assert_eq!(
            answer(&app, presenting(secret)).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        recorder.count("rate_limit_allowed") + recorder.count("rate_limit_rejected"),
        0,
        "the check refused both before the limiter ran"
    );
    assert_eq!(
        answer(&app, presenting(Some(RELAY))).await.0,
        StatusCode::OK
    );
    assert_eq!(recorder.count("rate_limit_allowed"), 1);
}
