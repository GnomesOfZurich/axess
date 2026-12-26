//! The order of the edge, and gates at the sessionless level: the address
//! outside everything, the edge slot outside the request id, the request id
//! and the trace context outside the routes, and gates on routers, method
//! routers and handlers.

#![cfg(all(
    feature = "memory",
    feature = "testing",
    feature = "request-id",
    feature = "trace-context"
))]

use axess_core::authn::RequestAudit;
use axess_core::authn::event::IpSource;
use axess_core::client_address::{ClientAddress, TrustedProxies};
use axess_core::middleware::request_id::{AssignedRequestId, RequestIdConfig, RngUuidGenerator};
use axess_core::middleware::trace_context::{TraceContextConfig, Traceparent};
use axess_core::stack::prelude::*;
use axess_core::stack::{
    AuthStack, Edge, GateState, Sessionless, Stacked, gate_fn, gate_fn_with_state,
};
use axess_core::{RateLimitConfig, RateLimiter};
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http_body_util::BodyExt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

type Ids = RequestIdConfig<RngUuidGenerator>;
type Full = Edge<SocketAddr, Ids, TraceContextConfig>;
type Routes = Router<Stacked<Sessionless, (), Full>>;

const PEER: &str = "203.0.113.9:40000";

fn edge() -> Full {
    Edge::new(TrustedProxies::default())
        .request_ids(RequestIdConfig::new(RngUuidGenerator::new(
            axess_core::testing::MockRng::new(7),
        )))
        .trace_context(TraceContextConfig::new().with_rng(axess_core::testing::MockRng::new(9)))
}

fn serve(routes: Routes) -> Router {
    AuthStack::new((), edge())
        .edge(routes)
        .serve()
        .into_test_router(PEER.parse().unwrap())
}

async fn get_path(app: Router, path: &str) -> Response {
    app.oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn text(res: Response) -> String {
    let body = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

/// A handler reads the id and the trace the edge wrote, and they are the
/// ones the response carries.
#[tokio::test]
async fn handlers_read_the_request_id_and_the_traceparent_the_edge_wrote() {
    let routes: Routes = Router::new().route(
        "/",
        get(|id: AssignedRequestId, trace: Traceparent| async move {
            format!("{id} {trace} {} {}", trace.trace_id(), trace.span_id())
        }),
    );
    let res = get_path(serve(routes), "/").await;
    let id = res.headers()["x-request-id"].to_str().unwrap().to_owned();
    let traceparent = res.headers()["traceparent"].to_str().unwrap().to_owned();
    let body = text(res).await;
    let parts: Vec<&str> = body.split(' ').collect();
    assert_eq!(parts[0], id);
    assert_eq!(parts[1], traceparent);
    assert_eq!(traceparent, format!("00-{}-{}-01", parts[2], parts[3]));
}

/// A tower layer on the sessionless router, as `TraceLayer` and a
/// correlation layer go, is inside both: it sees the request-id and
/// traceparent headers.
#[tokio::test]
async fn layers_on_the_sessionless_router_see_the_request_id_and_traceparent() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorder = {
        let seen = seen.clone();
        tower::util::MapRequestLayer::new(move |request: Request| {
            let headers = request.headers();
            seen.lock().unwrap().push((
                headers.contains_key("x-request-id"),
                headers.contains_key("traceparent"),
            ));
            request
        })
    };
    let routes: Routes = Router::new()
        .route("/", get(|| async { "ok" }))
        .layer(recorder);
    assert_eq!(get_path(serve(routes), "/").await.status(), StatusCode::OK);
    assert_eq!(*seen.lock().unwrap(), vec![(true, true)]);
}

/// A gate in the edge slot runs after the address is resolved and before
/// a request id is minted: its refusal carries no request id and reaches
/// nothing inside it.
#[tokio::test]
async fn an_edge_slot_gate_refuses_before_a_request_id_is_minted() {
    let inside = Arc::new(AtomicUsize::new(0));
    let counter = {
        let inside = inside.clone();
        tower::util::MapRequestLayer::new(move |request: Request| {
            inside.fetch_add(1, Ordering::SeqCst);
            request
        })
    };
    let routes: Routes = Router::new()
        .route("/", get(|| async { "ok" }))
        .layer(counter);
    async fn refuse_others(address: ClientAddress, request: Request, next: Next) -> Response {
        if address.ip() == "203.0.113.9".parse::<std::net::IpAddr>().unwrap() {
            return StatusCode::FORBIDDEN.into_response();
        }
        next.run(request).await
    }
    let app = AuthStack::new((), edge())
        .edge(routes)
        .gate(gate_fn(refuse_others))
        .serve()
        .into_test_router(PEER.parse().unwrap());
    let res = get_path(app.clone(), "/").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(res.headers().get("x-request-id").is_none());
    assert!(res.headers().get("traceparent").is_none());
    assert_eq!(inside.load(Ordering::SeqCst), 0);

    let mut other = Request::get("/").body(Body::empty()).unwrap();
    other
        .extensions_mut()
        .insert(ConnectInfo("198.51.100.7:1".parse::<SocketAddr>().unwrap()));
    let res = app.oneshot(other).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get("x-request-id").is_some());
    assert_eq!(inside.load(Ordering::SeqCst), 1);
}

/// A tower layer in the edge slot stands where a gate does: it runs for
/// every request, the unrouted one included, before a request id is minted.
#[tokio::test]
async fn an_edge_slot_layer_runs_before_a_request_id_is_minted() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorder = {
        let seen = seen.clone();
        tower::util::MapRequestLayer::new(move |request: Request| {
            let minted = request.headers().contains_key("x-request-id");
            let entry = (request.uri().path().to_owned(), minted);
            seen.lock().unwrap().push(entry);
            request
        })
    };
    let routes: Routes = Router::new().route("/", get(|| async { "ok" }));
    let app = AuthStack::new((), edge())
        .edge(routes)
        .layer(recorder)
        .serve()
        .into_test_router(PEER.parse().unwrap());
    assert_eq!(get_path(app.clone(), "/").await.status(), StatusCode::OK);
    get_path(app, "/missing").await;
    assert_eq!(
        *seen.lock().unwrap(),
        [("/".to_owned(), false), ("/missing".to_owned(), false)]
    );
}

/// The address is resolved before the session layer runs: the audit
/// context of a session route carries the peer the test router supplied,
/// with its source.
#[tokio::test]
async fn the_address_is_resolved_before_the_session_loads() {
    let clock = axess_core::testing::fixtures::test_clock();
    let sessions = axess_core::Sessions::new(
        axess_core::MemorySessionStore::new(),
        axess_core::testing::test_signing_key(42),
        axess_core::MemorySessionRegistry::new()
            .with_clock(Arc::new(clock.clone()))
            .handle(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock)
    .with_secure(false);
    let stack = AuthStack::new((), edge());
    let routes = stack
        .session_without_csrf(Router::new().route(
            "/",
            get(|audit: RequestAudit| async move {
                let context = audit.record();
                format!("{:?} {}", context.ip_address, context.ip_source)
            }),
        ))
        .sessions(
            sessions,
            axess_core::principal::SessionPrincipals::session(),
        )
        .unwrap();
    let app = stack
        .edge(routes)
        .serve()
        .into_test_router(PEER.parse().unwrap());
    let body = text(get_path(app, "/").await).await;
    assert_eq!(body, format!("Some(203.0.113.9) {}", IpSource::Peer));
}

/// The peer key reads the peer the test router supplied, and a request's
/// own connect info where it carries one.
#[tokio::test]
async fn the_peer_key_reads_the_test_router_s_peer_and_a_request_s_own() {
    let limiter = RateLimiter::by_peer(
        RateLimitConfig::builder()
            .max_requests(1)
            .window(Duration::from_secs(60))
            .clock(axess_core::testing::fixtures::test_clock())
            .build(),
    );
    let routes: Routes = Router::new()
        .route("/", get(|| async { "ok" }))
        .gate(limiter);
    let app = serve(routes);
    assert_eq!(get_path(app.clone(), "/").await.status(), StatusCode::OK);
    assert_eq!(
        get_path(app.clone(), "/").await.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the default peer's bucket is spent"
    );
    let mut own = Request::get("/").body(Body::empty()).unwrap();
    own.extensions_mut()
        .insert(ConnectInfo("198.51.100.7:1".parse::<SocketAddr>().unwrap()));
    assert_eq!(app.oneshot(own).await.unwrap().status(), StatusCode::OK);
}

// ── Gates at the sessionless level ───────────────────────────────────────────

/// A gate function with a state of its own reads it as `GateState`, beside
/// the client address.
async fn only_from(
    GateState(allowed): GateState<std::net::IpAddr>,
    address: ClientAddress,
    request: Request,
    next: Next,
) -> Response {
    if address.ip() == allowed {
        next.run(request).await
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}

async fn deny(_: Request, _: Next) -> Response {
    StatusCode::FORBIDDEN.into_response()
}

/// A gate on a router wraps its fallback too; `gate_routes` leaves the
/// fallback out; a gate on a method router wraps every method of it; a gate
/// on one method's handler wraps that handler alone.
#[tokio::test]
async fn gates_wrap_what_they_are_attached_to() {
    let allowed: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let routes: Routes = Router::new()
        .route(
            "/method",
            get(|| async { "get" })
                .post(|| async { "post" })
                .gate(gate_fn(deny)),
        )
        .route(
            "/handler",
            get(|| async { "get" }).post((|| async { "post" }).gate(gate_fn(deny))),
        )
        .route("/state", get(|| async { "state" }))
        .gate(gate_fn_with_state(allowed, only_from));
    let app = serve(routes);
    let status = |method: &str, path: &str| {
        let app = app.clone();
        let req = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        async move { app.oneshot(req).await.unwrap().status() }
    };
    assert_eq!(status("GET", "/state").await, StatusCode::OK);
    assert_eq!(status("GET", "/method").await, StatusCode::FORBIDDEN);
    assert_eq!(status("POST", "/method").await, StatusCode::FORBIDDEN);
    assert_eq!(status("GET", "/handler").await, StatusCode::OK);
    assert_eq!(status("POST", "/handler").await, StatusCode::FORBIDDEN);

    let fallback: Routes = Router::new()
        .route("/", get(|| async { "ok" }))
        .gate(gate_fn(deny));
    assert_eq!(
        get_path(serve(fallback), "/missing").await.status(),
        StatusCode::FORBIDDEN,
        "Router::gate wraps the fallback"
    );
    let routes_only: Routes = Router::new()
        .route("/", get(|| async { "ok" }))
        .gate_routes(gate_fn(deny));
    assert_eq!(
        get_path(serve(routes_only.clone()), "/missing")
            .await
            .status(),
        StatusCode::NOT_FOUND,
        "gate_routes leaves the fallback out"
    );
    assert_eq!(
        get_path(serve(routes_only), "/").await.status(),
        StatusCode::FORBIDDEN
    );
}

/// A stacked router clones, nests and merges, so every level's marker
/// meets `Router<S>`'s `S: Clone`.
#[tokio::test]
async fn a_stacked_router_clones_nests_and_merges() {
    let routes: Routes = Router::new().route("/", get(|| async { "ok" }));
    let composed: Routes = Router::new()
        .nest("/a", routes.clone())
        .nest("/b", routes.clone())
        .merge(Router::new().route("/c", post(|| async { "c" })));
    let app = serve(composed);
    assert_eq!(get_path(app.clone(), "/a").await.status(), StatusCode::OK);
    assert_eq!(get_path(app, "/b").await.status(), StatusCode::OK);
}

/// `gate_routes` on a method router stands in front of each method it
/// holds, which answers whom the gate admits, and leaves the 405 fallback
/// out: a method the path does not route is 405 for a caller the gate
/// would refuse too.
#[tokio::test]
async fn gate_routes_on_a_method_router_wraps_its_methods_and_not_its_405() {
    let allowed: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let routes: Routes = Router::new().route(
        "/",
        get(|| async { "get" })
            .post(|| async { "post" })
            .gate_routes(gate_fn_with_state(allowed, only_from)),
    );
    let app = serve(routes);
    let status = |method: &str, peer: &str| {
        let app = app.clone();
        let mut req = Request::builder()
            .method(method)
            .uri("/")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        async move { app.oneshot(req).await.unwrap().status() }
    };
    let other = "198.51.100.7:1";
    for method in ["GET", "POST"] {
        assert_eq!(status(method, PEER).await, StatusCode::OK, "{method}");
        assert_eq!(
            status(method, other).await,
            StatusCode::FORBIDDEN,
            "{method}"
        );
    }
    assert_eq!(
        status("PUT", other).await,
        StatusCode::METHOD_NOT_ALLOWED,
        "the 405 is outside the gate"
    );
}

/// The fallback of a nested router is part of the outer router's, so
/// `gate_routes` on the outer router leaves it open while the nested routes
/// are guarded. A gate on the nested router covers both.
#[tokio::test]
async fn gate_routes_leaves_a_nested_router_s_fallback_open() {
    let admin = || -> Routes {
        Router::new()
            .route("/", get(|| async { "admin" }))
            .fallback(|| async { "admin fallback" })
    };
    let refused: std::net::IpAddr = "198.51.100.7".parse().unwrap();

    let outer: Routes = Router::new()
        .nest("/admin", admin())
        .gate_routes(gate_fn_with_state(refused, only_from));
    let app = serve(outer);
    assert_eq!(
        get_path(app.clone(), "/admin").await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_path(app, "/admin/reports").await.status(),
        StatusCode::OK,
        "the nested fallback is outside the gate"
    );

    let inner: Routes = Router::new().nest(
        "/admin",
        admin().gate(gate_fn_with_state(refused, only_from)),
    );
    assert_eq!(
        get_path(serve(inner), "/admin/reports").await.status(),
        StatusCode::FORBIDDEN
    );
}

/// `gate_routes` on a router without routes panics where the router is
/// built, as documented, so no router is taken for guarded that is not.
#[test]
#[should_panic(expected = "route_layer")]
fn gate_routes_on_a_router_without_routes_panics() {
    let empty: Routes = Router::new();
    drop(empty.gate_routes(gate_fn(deny)));
}
