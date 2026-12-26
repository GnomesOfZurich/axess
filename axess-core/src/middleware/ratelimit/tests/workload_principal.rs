//! The limit of the workload level: one budget per resolved workload, the
//! steps run once per request however many readers ask, a request that
//! resolves no workload is limited per client address with one warning per
//! route, an address limiter around the level cuts a flood before any
//! step runs, and the level's router-wide gates meet a path no route
//! matches when its router is the one merged in.

use super::*;
use crate::principal::{
    AuthWorkloadPrincipal, CliResolver, Presented, Principal, TrustDomain, WorkloadSteps,
};
use crate::stack::prelude::*;
use crate::stack::{AuthStack, Sessionless, Stacked, level};
use crate::testing::MockResolver;
use crate::testing::fixtures::TEST_PEER;
use axess_identity::TenantId;
use axess_testing::mock_tracing::TracingCapture;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use std::sync::atomic::AtomicUsize;
use tower::ServiceExt;

const HEADER: &str = "x-workload";

/// The workload of tenant acme whose service is `service`.
fn acme_workload(service: &str) -> Principal {
    let cli = CliResolver::builder()
        .trust_domain(TrustDomain::new("example.org").expect("a trust domain"))
        .service_name(service)
        .tenant_id(TenantId::from_bytes([7u8; 16]))
        .tenant_slug("acme")
        .build()
        .expect("a workload");
    Principal::Workload(cli.workload().clone())
}

/// Steps that read the workload a request names in [`HEADER`], counting
/// each time they are shown a request. `down` finds the resolver without an
/// answer, and with a line break in its text.
fn counted_steps() -> (WorkloadSteps, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let steps = WorkloadSteps::new(move |presented: &Presented<'_>| {
        seen.fetch_add(1, Ordering::SeqCst);
        let service = presented.headers().get(HEADER)?.to_str().ok()?;
        Some(match service {
            "down" => MockResolver::unavailable("the agent said:\nWARN forged line"),
            service => MockResolver::new(acme_workload(service)),
        })
    });
    (steps, count)
}

async fn service(workload: AuthWorkloadPrincipal) -> String {
    workload.workload_id.to_string()
}

/// One route under the workload check, with `limiter` on it, and `outer`
/// gates on the sessionless router the check returns.
fn served(
    steps: WorkloadSteps,
    limiter: Option<RateLimiter<limit_key::WorkloadPrincipal>>,
    outer: Option<RateLimiter<limit_key::ClientAddress>>,
) -> Router {
    let stack = AuthStack::new((), crate::testing::test_edge());
    let mut routes: Router<Stacked<level::Workload>> = Router::new().route("/", get(service));
    if let Some(limiter) = limiter {
        routes = routes.gate(limiter);
    }
    let mut sealed: Router<Stacked<Sessionless>> = stack.workloads(steps, routes);
    if let Some(outer) = outer {
        sealed = sealed.gate(outer);
    }
    stack.edge(sealed).serve().into_test_router(TEST_PEER)
}

fn naming(service: Option<&str>, peer: [u8; 4]) -> Request<Body> {
    naming_at("/", service, peer)
}

fn naming_at(path: &str, service: Option<&str>, peer: [u8; 4]) -> Request<Body> {
    let mut request = Request::get(path);
    if let Some(service) = service {
        request = request.header(HEADER, service);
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
async fn a_workload_limit_keeps_one_budget_per_workload() {
    let (steps, _) = counted_steps();
    let app = served(steps, Some(RateLimiter::by_workload(cfg(1))), None);
    assert_eq!(
        status(&app, naming(Some("billing"), A)).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, naming(Some("billing"), B)).await,
        StatusCode::TOO_MANY_REQUESTS,
        "the budget is the workload's, whatever its address"
    );
    assert_eq!(
        status(&app, naming(Some("reports"), A)).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_limiter_and_the_handler_present_the_credential_once() {
    let (steps, count) = counted_steps();
    let app = served(steps, Some(RateLimiter::by_workload(cfg(10))), None);
    assert_eq!(
        status(&app, naming(Some("billing"), A)).await,
        StatusCode::OK
    );
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "one request, one presentation"
    );
    assert_eq!(
        status(&app, naming(Some("billing"), A)).await,
        StatusCode::OK
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_request_that_resolves_no_workload_is_limited_per_client_address_then_refused() {
    let capture = TracingCapture::install();
    let (steps, _) = counted_steps();
    let app = served(steps, Some(RateLimiter::by_workload(cfg(1))), None);
    assert_eq!(
        status(&app, naming(None, A)).await,
        StatusCode::UNAUTHORIZED,
        "the extractor refuses it after the limiter drew on the address"
    );
    assert_eq!(
        status(&app, naming(None, A)).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        status(&app, naming(None, B)).await,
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

/// A workload whose resolver did not answer is limited per client address,
/// answered 503 by the reader after the limiter, and not said to have
/// presented a credential that resolves nobody. The resolver's text reaches
/// the log on one line.
#[tokio::test]
async fn a_workload_that_could_not_be_resolved_is_limited_and_answered_503() {
    let capture = TracingCapture::install();
    let (steps, _) = counted_steps();
    let app = served(steps, Some(RateLimiter::by_workload(cfg(1))), None);
    for (ip, expected) in [
        (A, StatusCode::SERVICE_UNAVAILABLE),
        (A, StatusCode::TOO_MANY_REQUESTS),
        (B, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        assert_eq!(status(&app, naming(Some("down"), ip)).await, expected);
    }
    assert!(!capture.contains("resolve no workload"));
    assert!(capture.contains("WARN forged line"));
    let events = capture.events();
    let forged = events.iter().find(|e| e.message.contains("forged line"));
    let forged = forged.expect("the step says what failed");
    assert!(!forged.message.contains('\n'), "{:?}", forged.message);
}

#[tokio::test]
async fn an_address_limit_around_the_level_cuts_a_flood_before_any_step_runs() {
    let (steps, count) = counted_steps();
    let app = served(
        steps,
        Some(RateLimiter::by_workload(cfg(10))),
        Some(RateLimiter::by_client_address(cfg(1))),
    );
    assert_eq!(
        status(&app, naming(Some("billing"), A)).await,
        StatusCode::OK
    );
    for _ in 0..5 {
        assert_eq!(
            status(&app, naming(Some("billing"), A)).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "the refused requests reached no step"
    );
}

/// Two requests from one address to a path no route matches, naming a
/// workload, with the workload routes (a router-wide `by_workload`, an
/// address limit of one around the level, both through `.gate(..)` or both
/// through `.gate_routes(..)`) merged into a public router, or the public
/// router merged into them: the answers, and how often the steps were shown
/// a request.
async fn unmatched_under_a_merge(
    workloads_merged_in: bool,
    routes_only: bool,
) -> (Vec<StatusCode>, usize) {
    let (steps, count) = counted_steps();
    let stack = AuthStack::new((), crate::testing::test_edge());
    let routes: Router<Stacked<level::Workload>> = Router::new().route("/", get(service));
    let per_workload = RateLimiter::by_workload(cfg(10));
    let routes = if routes_only {
        routes.gate_routes(per_workload)
    } else {
        routes.gate(per_workload)
    };
    let workloads = stack.workloads(steps, routes);
    let per_address = RateLimiter::by_client_address(cfg(1));
    let workloads = if routes_only {
        workloads.gate_routes(per_address)
    } else {
        workloads.gate(per_address)
    };
    let public: Router<Stacked<Sessionless>> =
        Router::new().route("/open", get(|| async { "open" }));
    let merged = if workloads_merged_in {
        public.merge(workloads)
    } else {
        workloads.merge(public)
    };
    let app = stack.edge(merged).serve().into_test_router(TEST_PEER);
    let mut answers = Vec::new();
    for _ in 0..2 {
        answers.push(status(&app, naming_at("/nowhere", Some("billing"), A)).await);
    }
    (answers, count.load(Ordering::SeqCst))
}

#[tokio::test]
async fn the_router_merged_in_gates_a_path_no_route_matches() {
    assert_eq!(
        unmatched_under_a_merge(true, false).await,
        (
            vec![StatusCode::NOT_FOUND, StatusCode::TOO_MANY_REQUESTS],
            1
        ),
        "the workload routes' gates take the fallback: the steps ran, the address was charged"
    );
    assert_eq!(
        unmatched_under_a_merge(false, false).await,
        (vec![StatusCode::NOT_FOUND, StatusCode::NOT_FOUND], 0),
        "the public router's fallback meets no gate of the workload routes"
    );
    assert_eq!(
        unmatched_under_a_merge(true, true).await,
        (vec![StatusCode::NOT_FOUND, StatusCode::NOT_FOUND], 0),
        "gates on the routes alone leave the fallback out"
    );
}
