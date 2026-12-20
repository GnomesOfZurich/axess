//! The limit of the bearer level: one budget per token issuer and subject;
//! a token the check refuses is answered 401 and counted nowhere; a request
//! with no token is the client's, limited per client address with one
//! warning per route.

use super::*;
use crate::local_idp::MintClaims;
use crate::metrics::MetricSinks;
use crate::stack::prelude::*;
use crate::stack::{AuthStack, Stacked, level};
use crate::testing::RecordingMetrics;
use crate::testing::fixtures::TEST_PEER;
use crate::testing::local_idp::LocalIdpFixture;
use axess_clock::testing::MockClock;
use axess_factors::bearer::{BearerConfig, BearerIssuerConfig, BearerTokenCheck, BearerWorkload};
use axess_testing::mock_tracing::TracingCapture;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use axum::routing::post;
use tower::ServiceExt;

const AUDIENCE: &str = "api.example";

/// Two identity providers whose tokens the check accepts.
struct Issuers {
    first: LocalIdpFixture,
    second: LocalIdpFixture,
}

impl Issuers {
    fn new() -> Self {
        Self {
            first: LocalIdpFixture::new("https://idp-a.example"),
            second: LocalIdpFixture::new("https://idp-b.example"),
        }
    }

    fn check(&self) -> BearerTokenCheck {
        let trusted = |idp: &LocalIdpFixture| {
            BearerIssuerConfig::new(idp.issuer(), AUDIENCE, Arc::new(idp.jwks().clone()))
        };
        BearerTokenCheck::new(
            BearerConfig::new(vec![trusted(&self.first), trusted(&self.second)])
                .with_clock(Arc::new(MockClock::at_reference())),
        )
    }
}

/// A token of `idp` for `subject`, valid for an hour from the reference
/// time.
fn token(idp: &LocalIdpFixture, subject: &str) -> String {
    let now = MockClock::reference_time();
    let claims = MintClaims::new(subject, now.plus(axess_clock::SignedDuration::hours(1)))
        .with_audience(AUDIENCE)
        .with_issued_at(now);
    idp.mint_at(&claims, now)
}

async fn subject(workload: BearerWorkload) -> String {
    workload.subject()
}

fn served(issuers: &Issuers, limiter: RateLimiter<limit_key::BearerWorkload>) -> Router {
    let stack = AuthStack::new((), crate::testing::test_edge());
    let routes: Router<Stacked<level::Bearer>> =
        Router::new().route("/jobs", post(subject)).gate(limiter);
    let sealed = stack.bearer_tokens(issuers.check(), routes);
    stack.edge(sealed).serve().into_test_router(TEST_PEER)
}

fn bearing(token: Option<&str>, peer: [u8; 4]) -> Request<Body> {
    let mut request = Request::post("/jobs");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let mut request = request.body(Body::empty()).expect("a request");
    request
        .extensions_mut()
        .insert(ConnectInfo(std::net::SocketAddr::from((peer, 4000))));
    request
}

async fn status(app: &Router, request: Request<Body>) -> StatusCode {
    app.clone()
        .oneshot(request)
        .await
        .expect("infallible")
        .status()
}

#[tokio::test]
async fn a_bearer_limit_keeps_one_budget_per_issuer_and_subject() {
    let issuers = Issuers::new();
    let app = served(&issuers, RateLimiter::by_bearer_workload(cfg(1)));
    let tokens = [
        token(&issuers.first, "spiffe://example.org/billing"),
        token(&issuers.first, "spiffe://example.org/reports"),
        token(&issuers.second, "spiffe://example.org/billing"),
        token(&issuers.second, "spiffe://example.org/reports"),
    ];
    for token in &tokens {
        assert_eq!(
            status(&app, bearing(Some(token), A)).await,
            StatusCode::OK,
            "each issuer and subject has a budget of its own"
        );
    }
    for token in &tokens {
        assert_eq!(
            status(&app, bearing(Some(token), B)).await,
            StatusCode::TOO_MANY_REQUESTS,
            "the budget is the workload's, whatever its address"
        );
    }
}

#[tokio::test]
async fn an_invalid_token_gets_the_check_s_401_and_counts_nowhere() {
    let issuers = Issuers::new();
    let recorder = Arc::new(RecordingMetrics::default());
    let config = cfg(1).with_metrics(MetricSinks::noop().with_request_guard(recorder.clone()));
    let app = served(&issuers, RateLimiter::by_bearer_workload(config));
    let stranger = LocalIdpFixture::new("https://idp-a.example");
    let forged = token(&stranger, "spiffe://example.org/billing");
    for _ in 0..3 {
        assert_eq!(
            status(&app, bearing(Some(&forged), A)).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        recorder.count("rate_limit_allowed") + recorder.count("rate_limit_rejected"),
        0
    );
}

#[tokio::test]
async fn a_request_with_no_token_is_limited_per_client_address_with_one_warning_per_route() {
    let capture = TracingCapture::install();
    let issuers = Issuers::new();
    let app = served(&issuers, RateLimiter::by_bearer_workload(cfg(1)));
    // The route answers 401 for a request with no token, after the limiter
    // drew on the address's bucket.
    assert_eq!(
        status(&app, bearing(None, A)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status(&app, bearing(None, A)).await,
        StatusCode::TOO_MANY_REQUESTS,
        "the second request of one address is over its budget"
    );
    assert_eq!(
        status(&app, bearing(None, B)).await,
        StatusCode::UNAUTHORIZED,
        "another address has a budget of its own"
    );
    let warnings = capture
        .events()
        .iter()
        .filter(|e| e.level == tracing::Level::WARN && e.target == "axess::ratelimit")
        .count();
    assert_eq!(warnings, 1, "{:?}", capture.events());
}
