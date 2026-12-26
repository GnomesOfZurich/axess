//! A WebSocket upgrade through the session layer carries the Origin check,
//! so a socket route outside the CSRF layer is covered too.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::testing::fixtures as common;

use axess_core::session::{layer::Sessions, store::MemorySessionStore};
use axess_testing::mock_tracing::LineCapture;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, Version, header},
    routing::{any, get},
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

/// The upgrade of HTTP/2 is an extended `CONNECT` (RFC 8441), with neither
/// an `Upgrade` nor a `Connection` header, and the browser sends the cookies
/// with it as with the other: it is held to the same origins.
#[tokio::test]
async fn a_cross_site_socket_over_http2_is_refused_before_the_handler_runs() {
    let app = axess_core::testing::fixtures::serve_session_only(
        Router::new().route("/ws", any(|| async { "upgraded" })),
        layer(),
    );
    let connect = |origin: Option<&str>| {
        let mut req = Request::connect("https://app.example.com/ws")
            .version(Version::HTTP_2)
            .header(header::SEC_WEBSOCKET_VERSION, "13");
        if let Some(origin) = origin {
            req = req.header(header::ORIGIN, origin);
        }
        req.body(Body::empty()).unwrap()
    };
    assert_eq!(
        status(&app, connect(Some("https://evil.example.net"))).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(&app, connect(Some("https://app.example.com"))).await,
        StatusCode::OK
    );
    assert_eq!(status(&app, connect(None)).await, StatusCode::OK);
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

/// A request that opens a WebSocket at `app.example.com` over `version`, as a
/// browser sends it from a page of `origin`.
///
/// Over HTTP/1.1 it is a `GET` with `Upgrade` and `Connection` (RFC 6455
/// section 4.1). Over HTTP/2 and HTTP/3 it is a `CONNECT` whose `:protocol`
/// is `websocket`; it names the host in `:authority` and carries neither of
/// the two headers (RFC 8441 section 5, RFC 9220). `:protocol` arrives as
/// hyper's extension, which axum's own extractor reads for both; hyper itself
/// serves HTTP/2, so for HTTP/3 the request is a model.
fn opening(version: Version, origin: Option<&str>) -> Request<Body> {
    if version == Version::HTTP_11 {
        return upgrade(origin);
    }
    let mut req = Request::connect("https://app.example.com/ws")
        .version(version)
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .header(header::SEC_WEBSOCKET_VERSION, "13");
    if let Some(origin) = origin {
        req = req.header(header::ORIGIN, origin);
    }
    req.body(Body::empty()).unwrap()
}

/// Who may open a socket does not depend on the version of HTTP: RFC 8441
/// and RFC 9220 change how the request is written, and leave the `Origin`
/// check of RFC 6455 section 10.2 as it is. The rows for HTTP/1.1 are the
/// rule the tests above state.
#[tokio::test]
async fn a_socket_opens_from_the_same_origins_over_every_http_version() {
    let own = "https://app.example.com";
    let mut wrong = Vec::new();
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        for listed in [false, true] {
            let mut sessions = layer();
            if listed {
                sessions = sessions.with_websocket_origins([own]);
            }
            let app = axess_core::testing::fixtures::serve_session_only(
                Router::new().route("/ws", any(|| async { "opened" })),
                sessions,
            );
            for (origin, opens) in [
                (Some(own), true),
                (Some("https://evil.example.net"), false),
                (Some("http://app.example.com"), false),
                (Some("null"), false),
                // Not a browser: refused only by an allow-list.
                (None, !listed),
            ] {
                let got = status(&app, opening(version, origin)).await;
                let refused = got == StatusCode::FORBIDDEN;
                assert!(refused || got == StatusCode::OK, "{version:?}: {got}");
                if refused == opens {
                    wrong.push(format!(
                        "{version:?}, allow-list {listed}, origin {origin:?}: {got}"
                    ));
                }
            }
            // An ordinary request over the same version is not checked.
            let mut plain = Request::get("https://app.example.com/ws")
                .header(header::ORIGIN, "https://evil.example.net")
                .body(Body::empty())
                .unwrap();
            *plain.version_mut() = version;
            assert_eq!(status(&app, plain).await, StatusCode::OK, "{version:?}");
        }
    }
    assert!(wrong.is_empty(), "decided otherwise: {wrong:#?}");
}

/// A `CONNECT` over HTTP/2 that names no `:protocol` is judged by its method
/// alone, as the one that opens a WebSocket is: it carries no `Upgrade`
/// header, and the browser sends the session cookie with it all the same, so
/// it gets the same Origin check.
#[tokio::test]
async fn a_connect_without_a_protocol_carries_the_origin_check() {
    let app = axess_core::testing::fixtures::serve_session_only(
        Router::new().route("/ws", axum::routing::any(|| async { "upgraded" })),
        layer(),
    );
    for (origin, answer) in [
        ("https://app.example.com", StatusCode::OK),
        ("https://evil.example.net", StatusCode::FORBIDDEN),
        ("null", StatusCode::FORBIDDEN),
    ] {
        let req = Request::connect("https://app.example.com/ws")
            .version(axum::http::Version::HTTP_2)
            .header(header::ORIGIN, origin)
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(&app, req).await, answer, "{origin}");
    }
}
