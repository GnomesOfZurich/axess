//! WebSocket upgrades and cookie-name prefix rules of the CSRF layer.

use super::*;
use std::convert::Infallible;
use tower::{Layer, ServiceExt, service_fn};

fn ok()
-> impl tower::Service<Request<Body>, Response = Response<Body>, Error = Infallible, Future: Send>
+ Clone {
    service_fn(|_: Request<Body>| async {
        Ok(Response::builder().status(200).body(Body::empty()).unwrap())
    })
}

fn upgrade(origin: Option<&str>) -> Request<Body> {
    upgrade_to("app.example.com", origin)
}

/// An upgrade request to `host`, as a browser sends it, with `origin`.
fn upgrade_to(host: &str, origin: Option<&str>) -> Request<Body> {
    let mut req = Request::get("/ws")
        .header(header::HOST, host)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "keep-alive, Upgrade");
    if let Some(origin) = origin {
        req = req.header(header::ORIGIN, origin);
    }
    req.body(Body::empty()).unwrap()
}

fn layer(
    origins: &[&str],
) -> impl tower::Service<Request<Body>, Response = Response<Body>, Error = Infallible, Future: Send>
+ Clone {
    let mut config = CsrfConfig::new([3u8; 32]);
    if !origins.is_empty() {
        config = config.require_origin(origins);
    }
    CsrfConfig::into_layer(config).layer(ok())
}

/// A cross-site page can open a WebSocket with the user's cookies. With an
/// allow-list, the upgrade from an origin outside it is refused.
#[tokio::test]
async fn a_websocket_upgrade_from_a_foreign_origin_is_refused() {
    let service = layer(&["https://app.example.com"]);
    let foreign = service
        .clone()
        .oneshot(upgrade(Some("https://evil.example.net")))
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    let none = service.clone().oneshot(upgrade(None)).await.unwrap();
    assert_eq!(none.status(), StatusCode::FORBIDDEN);
    let own = service
        .oneshot(upgrade(Some("https://APP.example.com:443")))
        .await
        .unwrap();
    assert_eq!(own.status(), StatusCode::OK);
}

/// Without an allow-list the request's own `Host` is the one origin an
/// upgrade may come from: a cross-site page cannot open a socket with the
/// user's cookies. The scheme must be the one the deployment serves
/// (`https` under the default `secure`), a client that sends no `Origin`
/// is not a browser and passes, and the gate can be turned off.
#[tokio::test]
async fn an_upgrade_without_an_allow_list_must_come_from_the_requests_own_host() {
    let open = layer(&[]);
    let foreign = open
        .clone()
        .oneshot(upgrade_to(
            "app.example.com",
            Some("https://evil.example.net"),
        ))
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN, "a foreign origin");
    let downgraded = open
        .clone()
        .oneshot(upgrade_to(
            "app.example.com",
            Some("http://app.example.com"),
        ))
        .await
        .unwrap();
    assert_eq!(
        downgraded.status(),
        StatusCode::FORBIDDEN,
        "the wrong scheme"
    );
    let own = open
        .clone()
        .oneshot(upgrade_to(
            "app.example.com",
            Some("https://APP.example.com:443"),
        ))
        .await
        .unwrap();
    assert_eq!(own.status(), StatusCode::OK, "the request's own origin");
    let with_port = open
        .clone()
        .oneshot(upgrade_to(
            "app.example.com:8443",
            Some("https://app.example.com:8443"),
        ))
        .await
        .unwrap();
    assert_eq!(
        with_port.status(),
        StatusCode::OK,
        "a non-default port, on both"
    );
    let no_origin = open
        .clone()
        .oneshot(upgrade_to("app.example.com", None))
        .await
        .unwrap();
    assert_eq!(no_origin.status(), StatusCode::OK, "not a browser");

    let plain_http = CsrfConfig::into_layer(CsrfConfig::new([3u8; 32]).secure(false)).layer(ok());
    let own_http = plain_http
        .oneshot(upgrade_to("localhost:3000", Some("http://localhost:3000")))
        .await
        .unwrap();
    assert_eq!(
        own_http.status(),
        StatusCode::OK,
        "http when the cookies are not Secure"
    );

    let opted_out =
        CsrfConfig::into_layer(CsrfConfig::new([3u8; 32]).websocket_origin_check(false))
            .layer(ok());
    let res = opted_out
        .oneshot(upgrade_to(
            "app.example.com",
            Some("https://evil.example.net"),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "the opt-out");
}

/// An upgrade whose `Origin` is an allowed origin inside 10,000 `blob:`
/// prefixes is refused, with an allow-list and without one, on a stack the
/// size of a Tokio worker's.
#[test]
fn an_upgrade_from_an_origin_of_nested_blob_urls_is_refused() {
    use super::tests::blob_origin::{LEVELS, nested_blob, served_on_a_small_stack};
    let (listed, own_host) = served_on_a_small_stack(async {
        let origin = nested_blob(LEVELS, "https://app.example.com/");
        let listed = layer(&["https://app.example.com"])
            .oneshot(upgrade(Some(&origin)))
            .await
            .unwrap()
            .status();
        let own_host = layer(&[]).oneshot(upgrade(Some(&origin))).await.unwrap();
        (listed, own_host.status())
    });
    assert_eq!(listed, StatusCode::FORBIDDEN, "with an allow-list");
    assert_eq!(own_host, StatusCode::FORBIDDEN, "without one");
}

/// A `wss://` entry is no origin a browser sends, so it is dropped from the
/// allow-list, and an upgrade presenting it is refused.
#[tokio::test]
async fn an_upgrade_whose_origin_is_not_http_or_https_is_refused() {
    let service = layer(&["https://app.example.com", "wss://app.example.com"]);
    let socket_url = service
        .clone()
        .oneshot(upgrade(Some("wss://app.example.com")))
        .await
        .unwrap();
    assert_eq!(socket_url.status(), StatusCode::FORBIDDEN);
    let page = service
        .oneshot(upgrade(Some("https://app.example.com")))
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK, "the page's origin");
}

/// A plain GET is never an upgrade.
#[tokio::test]
async fn plain_gets_are_untouched() {
    let guarded = layer(&["https://app.example.com"]);
    let plain = Request::get("/page")
        .header(header::ORIGIN, "https://evil.example.net")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        guarded.oneshot(plain).await.unwrap().status(),
        StatusCode::OK
    );
}

#[test]
fn only_a_complete_upgrade_request_counts() {
    let no_connection = Request::get("/ws")
        .header(header::UPGRADE, "websocket")
        .body(Body::empty())
        .unwrap();
    assert!(!is_websocket_upgrade(&no_connection));
    let h2c = Request::get("/ws")
        .header(header::UPGRADE, "h2c")
        .header(header::CONNECTION, "upgrade")
        .body(Body::empty())
        .unwrap();
    assert!(!is_websocket_upgrade(&h2c));
    assert!(is_websocket_upgrade(&upgrade(None)));
}

#[test]
fn a_host_prefix_without_secure_is_refused() {
    let config = CsrfConfig::new([3u8; 32])
        .cookie_name("__Host-csrf")
        .secure(false);
    assert_refused(&config, "requires `secure = true`");
}

#[test]
fn a_secure_prefix_without_secure_is_refused() {
    let config = CsrfConfig::new([3u8; 32])
        .cookie_name("__Secure-csrf")
        .secure(false);
    assert_refused(&config, "requires `secure = true`");
}

#[test]
fn a_host_prefix_in_another_case_without_secure_is_refused() {
    let config = CsrfConfig::new([3u8; 32])
        .cookie_name("__HOST-csrf")
        .secure(false);
    assert_refused(&config, "requires `secure = true`");
}

#[test]
fn a_secure_prefix_in_another_case_without_secure_is_refused() {
    let config = CsrfConfig::new([3u8; 32])
        .cookie_name("__secure-csrf")
        .secure(false);
    assert_refused(&config, "requires `secure = true`");
}

/// `config` is refused, with a message that holds `named`.
fn assert_refused(config: &CsrfConfig, named: &str) {
    match config.refused_settings() {
        Some(crate::stack::StackError::CsrfSettings(message)) => {
            assert!(
                message.contains(named),
                "{message:?} does not name {named:?}"
            )
        }
        other => panic!("not refused for {named:?}: {other:?}"),
    }
}

#[test]
fn prefixed_names_with_secure_and_plain_names_are_accepted() {
    for config in [
        CsrfConfig::new([3u8; 32]).cookie_name("__Host-csrf"),
        CsrfConfig::new([3u8; 32]).cookie_name("__Secure-csrf"),
        CsrfConfig::new([3u8; 32]).cookie_name("csrf").secure(false),
    ] {
        assert!(config.refused_settings().is_none());
    }
}

#[test]
fn a_cookie_path_that_could_inject_attributes_is_refused() {
    for bad in ["/; Domain=example.com", "app", "/a\r\nX: y", ""] {
        let refused = guards::cookie_rules_refusal("csrf", true, bad, cookie::SameSite::Lax);
        assert!(refused.is_some(), "path {bad:?} was accepted");
    }
    assert!(guards::cookie_rules_refusal("csrf", true, "/app", cookie::SameSite::Lax).is_none());
}

/// The request's own host is the one host its target and its `Host` header
/// agree on: an upgrade whose two name different hosts, or that carries two
/// `Host` values, names no host and is refused, whichever one its `Origin`
/// matches.
#[tokio::test]
async fn an_upgrade_that_names_two_hosts_is_refused() {
    let open = layer(&[]);
    let mut disagreeing = upgrade_to("app.example.com", Some("https://app.example.com"));
    *disagreeing.uri_mut() = "https://evil.example.net/ws".parse().unwrap();
    let res = open.clone().oneshot(disagreeing).await.unwrap();
    assert_eq!(
        res.status(),
        StatusCode::FORBIDDEN,
        "a Host that disagrees with the target's authority"
    );

    let mut two_hosts = upgrade_to("app.example.com", Some("https://app.example.com"));
    two_hosts
        .headers_mut()
        .append(header::HOST, HeaderValue::from_static("evil.example.net"));
    let res = open.oneshot(two_hosts).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN, "two Host values");
}

/// Over HTTP/2 a socket is opened with `CONNECT` (RFC 8441), which carries no
/// `Upgrade` and which no page can put a token on: the Origin gate decides,
/// and the token is not asked for.
#[tokio::test]
async fn a_connect_that_opens_a_socket_is_judged_by_its_origin() {
    let connect = |origin: &str| {
        Request::connect("https://app.example.com/ws")
            .header(header::ORIGIN, origin)
            .body(Body::empty())
            .unwrap()
    };
    for service in [layer(&[]), layer(&["https://app.example.com"])] {
        let foreign = service
            .clone()
            .oneshot(connect("https://evil.example.net"))
            .await
            .unwrap();
        assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
        let own = service
            .oneshot(connect("https://app.example.com"))
            .await
            .unwrap();
        assert_eq!(own.status(), StatusCode::OK);
    }
}

/// A WebSocket request as HTTP/2 and HTTP/3 write it: a `CONNECT` whose
/// `:protocol` is `websocket`, with neither `Upgrade` nor `Connection` (RFC
/// 8441 section 5, RFC 9220).
fn extended_connect(version: axum::http::Version, origin: Option<&str>) -> Request<Body> {
    let mut req = Request::connect("https://app.example.com/ws")
        .version(version)
        .extension(hyper::ext::Protocol::from_static("websocket"));
    if let Some(origin) = origin {
        req = req.header(header::ORIGIN, origin);
    }
    req.body(Body::empty()).unwrap()
}

/// The CSRF layer by itself decides a socket over HTTP/2 and HTTP/3 as it
/// decides one over HTTP/1.1: by its `Origin`, not by a token, since a page
/// cannot set a header on the request that opens it.
#[tokio::test]
async fn a_socket_is_decided_by_its_origin_over_every_http_version() {
    use axum::http::Version;
    let own = "https://app.example.com";
    let mut wrong = Vec::new();
    for origins in [&[][..], &[own][..]] {
        let listed = !origins.is_empty();
        let service = layer(origins);
        for (origin, opens) in [
            (Some(own), true),
            (Some("https://evil.example.net"), false),
            (Some("http://app.example.com"), false),
            (Some("null"), false),
            // Not a browser: refused only by an allow-list.
            (None, !listed),
        ] {
            for (version, req) in [
                (Version::HTTP_11, upgrade(origin)),
                (Version::HTTP_2, extended_connect(Version::HTTP_2, origin)),
                (Version::HTTP_3, extended_connect(Version::HTTP_3, origin)),
            ] {
                let got = service.clone().oneshot(req).await.unwrap().status();
                let refused = got == StatusCode::FORBIDDEN;
                assert!(refused || got == StatusCode::OK, "{version:?}: {got}");
                if refused == opens {
                    wrong.push(format!(
                        "{version:?}, allow-list {listed}, origin {origin:?}: {got}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "decided otherwise: {wrong:#?}");
}
