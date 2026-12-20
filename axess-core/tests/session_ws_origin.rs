//! A WebSocket upgrade through the session layer carries the Origin check,
//! so a socket route outside the CSRF layer is covered too.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::testing::fixtures as common;

use axess_core::session::{layer::Sessions, store::MemorySessionStore};
use axess_testing::mock_tracing::LineCapture;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::get,
};
use tower::ServiceExt;

fn app(layer: Sessions<MemorySessionStore>) -> Router {
    axess_core::testing::fixtures::serve_session_only(
        Router::new().route("/ws", get(|| async { "upgraded" })),
        layer,
    )
}

fn layer() -> Sessions<MemorySessionStore> {
    let clock = common::test_clock();
    Sessions::without_registry_insecure(
        MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
        axess_core::testing::test_signing_key(1),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
}

/// An upgrade to `app.example.com` as a browser sends it, with `origin`.
fn upgrade(origin: Option<&str>) -> Request<Body> {
    let mut req = Request::get("/ws")
        .header(header::HOST, "app.example.com")
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade");
    if let Some(origin) = origin {
        req = req.header(header::ORIGIN, origin);
    }
    req.body(Body::empty()).unwrap()
}

async fn status(app: &Router, req: Request<Body>) -> StatusCode {
    app.clone().oneshot(req).await.unwrap().status()
}

/// `work` run to its end on a current-thread runtime, on a thread whose stack
/// is 2 MiB, the size of a Tokio worker's. A panic in it is raised again on
/// the caller's thread.
fn served_on_a_small_stack<F>(work: F) -> F::Output
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let thread = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime starts")
                .block_on(work)
        })
        .expect("a thread starts");
    match thread.join() {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// Without an allow-list the one origin an upgrade may come from is its own
/// host under `https` (the cookies are `Secure` by default); an upgrade with
/// no `Origin` is not a browser's and passes.
#[tokio::test]
async fn a_cross_site_upgrade_is_refused_before_the_handler_runs() {
    let app = app(layer());
    assert_eq!(
        status(&app, upgrade(Some("https://evil.example.net"))).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(&app, upgrade(Some("http://app.example.com"))).await,
        StatusCode::FORBIDDEN,
        "Secure cookies: an http page is not the own origin"
    );
    assert_eq!(
        status(&app, upgrade(Some("https://APP.example.com:443"))).await,
        StatusCode::OK
    );
    assert_eq!(status(&app, upgrade(None)).await, StatusCode::OK);
}

/// With an allow-list only those origins pass, and an upgrade with no
/// `Origin` does not.
#[tokio::test]
async fn an_allow_list_names_the_origins_that_may_open_a_socket() {
    let app = app(layer().with_websocket_origins(["https://app.example.com"]));
    assert_eq!(
        status(&app, upgrade(Some("https://app.example.com"))).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, upgrade(Some("https://other.example.com"))).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(status(&app, upgrade(None)).await, StatusCode::FORBIDDEN);
}

/// An upgrade whose `Origin` is the page's origin inside 10,000 `blob:`
/// prefixes is refused by the layer's own check, with an allow-list and
/// without one, on a stack the size of a Tokio worker's.
#[test]
fn an_upgrade_from_an_origin_of_nested_blob_urls_is_refused() {
    let (own_host, listed) = served_on_a_small_stack(async {
        let origin = format!("{}https://app.example.com/", "blob:".repeat(10_000));
        let layer = layer();
        let own_host = status(&app(layer.clone()), upgrade(Some(&origin))).await;
        let listed = app(layer.with_websocket_origins(["https://app.example.com"]));
        (own_host, status(&listed, upgrade(Some(&origin))).await)
    });
    assert_eq!(own_host, StatusCode::FORBIDDEN, "without an allow-list");
    assert_eq!(listed, StatusCode::FORBIDDEN, "with one");
}

/// An entry whose scheme is not `http` or `https`, such as the socket's own
/// `wss://` URL, is dropped from the allow-list, and an upgrade presenting it
/// is refused.
#[tokio::test]
async fn an_entry_that_is_not_an_http_or_https_origin_is_dropped() {
    let app =
        app(layer().with_websocket_origins(["https://app.example.com", "wss://app.example.com"]));
    assert_eq!(
        status(&app, upgrade(Some("wss://app.example.com"))).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(&app, upgrade(Some("https://app.example.com"))).await,
        StatusCode::OK
    );
}

/// An entry that is more than an origin (a path, a query, a fragment, a
/// username or a password) is dropped, not reduced to the origin it holds:
/// userinfo hides what that is, so `https://app.example.com@evil.example.net`
/// does not admit `https://evil.example.net`.
#[tokio::test]
async fn an_entry_that_is_more_than_an_origin_is_dropped() {
    let app = app(layer().with_websocket_origins([
        "https://app.example.com",
        "https://app.example.com@evil.example.net",
        "https://chat.example.com/socket",
        "https://search.example.com/?q=1",
    ]));
    for origin in [
        "https://evil.example.net",
        "https://chat.example.com",
        "https://search.example.com",
    ] {
        assert_eq!(
            status(&app, upgrade(Some(origin))).await,
            StatusCode::FORBIDDEN,
            "{origin}"
        );
    }
    assert_eq!(
        status(&app, upgrade(Some("https://app.example.com"))).await,
        StatusCode::OK
    );
}

/// A list of which no entry is an `http` or `https` origin is no allow-list:
/// the own-host rule applies, as without one, so an upgrade with no `Origin`
/// passes, and one whose `Origin` is the socket's own `ws://` or `wss://` URL
/// is refused.
#[tokio::test]
async fn a_list_of_no_http_or_https_origin_leaves_the_own_host_rule() {
    let app =
        app(layer().with_websocket_origins(["wss://app.example.com", "ws://app.example.com"]));
    assert_eq!(
        status(&app, upgrade(None)).await,
        StatusCode::OK,
        "not a browser"
    );
    assert_eq!(
        status(&app, upgrade(Some("https://app.example.com"))).await,
        StatusCode::OK,
        "the request's own origin"
    );
    assert_eq!(
        status(&app, upgrade(Some("https://other.example.com"))).await,
        StatusCode::FORBIDDEN
    );
    for socket in ["wss://app.example.com", "ws://app.example.com"] {
        assert_eq!(
            status(&app, upgrade(Some(socket))).await,
            StatusCode::FORBIDDEN,
            "{socket}"
        );
    }
}

/// Only upgrades are checked: an ordinary request with a foreign `Origin`
/// reaches the handler.
#[tokio::test]
async fn an_ordinary_request_is_not_origin_checked() {
    let app = app(layer());
    let plain = Request::get("/ws")
        .header(header::HOST, "app.example.com")
        .header(header::ORIGIN, "https://evil.example.net")
        .body(Body::empty())
        .unwrap();
    assert_eq!(status(&app, plain).await, StatusCode::OK);
}

/// A refused upgrade's log line names the route the router matched, never
/// the path the client sent: a path can carry a credential.
#[tokio::test]
async fn a_refused_upgrade_logs_its_route_and_not_its_path() {
    let printed = LineCapture::install();
    let app = axess_core::testing::fixtures::serve_session_only(
        Router::new().route("/ws/{token}", get(|| async { "upgraded" })),
        layer(),
    );
    let req = Request::get("/ws/marker-7c1e")
        .header(header::HOST, "app.example.com")
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::ORIGIN, "https://evil.example.net")
        .body(Body::empty())
        .unwrap();
    assert_eq!(status(&app, req).await, StatusCode::FORBIDDEN);
    let text = printed.text();
    assert!(
        !text.contains("marker-7c1e"),
        "the concrete path reached a line: {text}"
    );
    let line = printed
        .lines()
        .into_iter()
        .find(|l| l.contains("WebSocket upgrade refused"))
        .unwrap_or_else(|| panic!("no refusal line: {text}"));
    assert!(line.contains("route=/ws/{token}"), "{line}");
}
