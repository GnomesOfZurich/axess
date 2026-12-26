//! Where a limiter attaches and what it keys on there: a direct principal
//! or header key's anonymous caller per client address, logged once per
//! route; a strict key on the session its gate admitted; a custom key over
//! the request map.

use super::fixtures::*;
use crate::middleware::ratelimit::{KeyRequest, RateLimiter};
use crate::stack::{AuthGate, Guarded, Sessionless, level};
use axess_testing::mock_tracing::TracingCapture;
use axum::Router;
use axum::handler::Handler;
use axum::http::{HeaderName, StatusCode};
use axum::routing::get;

const NO_PRINCIPAL: &str = "no signed-in principal";

fn errors(capture: &TracingCapture) -> usize {
    capture
        .events()
        .iter()
        .filter(|e| e.level == tracing::Level::ERROR && e.message.contains(NO_PRINCIPAL))
        .count()
}

#[tokio::test]
async fn a_direct_user_key_limits_an_anonymous_caller_per_address() {
    let app = Router::new()
        .route("/a", get(ok))
        .route_layer(at::<_, Guarded>(RateLimiter::by_user(cfg(1))));
    let guest = guest();
    assert_eq!(
        send(&app, get_from("/a", A, Some(&guest))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, get_from("/a", A, Some(&guest))).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send(&app, get_from("/a", B, Some(&guest))).await,
        StatusCode::OK,
        "another address is another bucket"
    );
}

#[tokio::test]
async fn a_direct_principal_key_logs_once_per_route() {
    let capture = TracingCapture::install();
    let app = Router::new()
        .route("/a", get(ok).post(ok))
        .route("/b", get(ok))
        .route_layer(at::<_, Guarded>(RateLimiter::by_tenant(cfg(100))));
    let guest = guest();
    for _ in 0..5 {
        send(&app, get_from("/a", A, Some(&guest))).await;
        send(&app, post_from("/a", A, Some(&guest))).await;
    }
    assert_eq!(errors(&capture), 1, "GET and POST on one route log once");
    send(&app, get_from("/b", A, Some(&guest))).await;
    assert_eq!(errors(&capture), 2, "a second route logs once more");
}

#[tokio::test]
async fn the_record_is_the_limiter_s_whatever_shares_its_endpoint() {
    let capture = TracingCapture::install();
    // One gated handler value mounted on two routes.
    let handler = ok.layer(at::<_, Guarded>(RateLimiter::by_user(cfg(100))));
    let app = Router::new()
        .route("/one", get(handler.clone()))
        .route("/two", get(handler));
    let guest = guest();
    for _ in 0..3 {
        send(&app, get_from("/one", A, Some(&guest))).await;
        send(&app, get_from("/two", A, Some(&guest))).await;
    }
    assert_eq!(
        errors(&capture),
        2,
        "a handler value on two routes logs twice"
    );

    // One gated router cloned and nested under two prefixes.
    let capture = TracingCapture::install();
    let inner = Router::new()
        .route("/x", get(ok))
        .route_layer(at::<_, Guarded>(RateLimiter::by_user(cfg(100))));
    let app = Router::new().nest("/p", inner.clone()).nest("/q", inner);
    for _ in 0..3 {
        send(&app, get_from("/p/x", A, Some(&guest))).await;
        send(&app, get_from("/q/x", A, Some(&guest))).await;
    }
    assert_eq!(errors(&capture), 2, "once per prefix");

    // Two limiter values on one route.
    let capture = TracingCapture::install();
    let app = Router::new()
        .route("/r", get(ok))
        .route_layer(at::<_, Guarded>(RateLimiter::by_user(cfg(100))))
        .route_layer(at::<_, Guarded>(RateLimiter::by_user(cfg(100))));
    for _ in 0..3 {
        send(&app, get_from("/r", A, Some(&guest))).await;
    }
    assert_eq!(errors(&capture), 2, "once for each limiter");
}

#[tokio::test]
async fn many_tasks_on_many_routes_log_once_per_route() {
    let capture = TracingCapture::install();
    let mut app = Router::new();
    for n in 0..8 {
        app = app.route(&format!("/r{n}"), get(ok));
    }
    let app = app.route_layer(at::<_, Guarded>(RateLimiter::by_user(cfg(1000))));
    let guest = guest();
    let tasks: Vec<_> = (0..32)
        .map(|n| {
            let app = app.clone();
            let request = get_from(&format!("/r{}", n % 8), A, Some(&guest));
            tokio::spawn(async move { send(&app, request).await })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(errors(&capture), 8);
}

#[tokio::test]
async fn a_strict_key_buckets_on_the_session_its_gate_admitted() {
    let capture = TracingCapture::install();
    let app = Router::new()
        .route("/a", get(ok))
        .route_layer(at::<_, Guarded>(
            AuthGate::authenticated().then(RateLimiter::by_tenant(cfg(2))),
        ));
    let first = signed_in("u-1", "t-1").await;
    let second = signed_in("u-2", "t-1").await;
    let elsewhere = signed_in("u-3", "t-2").await;
    assert_eq!(
        send(&app, get_from("/a", A, Some(&first))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, get_from("/a", B, Some(&second))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, get_from("/a", A, Some(&second))).await,
        StatusCode::TOO_MANY_REQUESTS,
        "two users of one tenant share its bucket"
    );
    assert_eq!(
        send(&app, get_from("/a", A, Some(&elsewhere))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, get_from("/a", A, Some(&guest()))).await,
        StatusCode::UNAUTHORIZED,
        "a guest is the gate's to refuse"
    );
    assert_eq!(errors(&capture), 0, "a strict key has no anonymous branch");
}

#[tokio::test]
async fn a_direct_limiter_on_a_handler_logs_once() {
    let capture = TracingCapture::install();
    let app = Router::new().route(
        "/h",
        get(ok.layer(at::<_, Guarded>(RateLimiter::by_user(cfg(100))))),
    );
    let guest = guest();
    for _ in 0..5 {
        send(&app, get_from("/h", A, Some(&guest))).await;
    }
    assert_eq!(errors(&capture), 1);
}

/// Behind a proxy every anonymous caller of a header key arrives from one
/// peer: each is limited on the client address the edge resolved, with one
/// error per route, as a user key's anonymous caller is.
#[tokio::test]
async fn a_header_key_keeps_two_anonymous_clients_of_one_proxy_apart() {
    let capture = TracingCapture::install();
    let header = HeaderName::from_static("x-client");
    let app = Router::new()
        .route("/a", get(ok))
        .route_layer(at::<_, Guarded>(RateLimiter::by_header(
            cfg(1),
            header.clone(),
        )));
    let guest = guest();
    // One peer, the proxy at `A`; two clients behind it, at `A` and `B`.
    let mut first = get_from("/a", A, Some(&guest));
    first.headers_mut().insert(&header, "one".parse().unwrap());
    let mut second = get_from("/a", A, Some(&guest));
    second.headers_mut().insert(&header, "one".parse().unwrap());
    resolve(&mut second, B);
    let mut again = get_from("/a", A, Some(&guest));
    again.headers_mut().insert(&header, "two".parse().unwrap());
    assert_eq!(send(&app, first).await, StatusCode::OK);
    assert_eq!(
        send(&app, second).await,
        StatusCode::OK,
        "another client behind the same proxy is another bucket"
    );
    assert_eq!(
        send(&app, again).await,
        StatusCode::TOO_MANY_REQUESTS,
        "one client is one bucket, whatever its header"
    );
    assert_eq!(errors(&capture), 1, "{:?}", capture.events());

    let user = signed_in("u-h", "t-h").await;
    let mut keyed = get_from("/a", A, Some(&user));
    keyed.headers_mut().insert(&header, "one".parse().unwrap());
    assert_eq!(
        send(&app, keyed).await,
        StatusCode::OK,
        "a signed-in caller keys on its user and the header's slot"
    );
}

/// The caller a gate of the application's own validated, read from the
/// request map by a custom key.
#[derive(Clone)]
struct ApiKeyUser(&'static str);

#[tokio::test]
async fn a_custom_key_reads_the_caller_an_outer_gate_put_on_the_request() {
    let per_user = RateLimiter::by_key(cfg(1), |req: &KeyRequest<'_, level::Sessionless>| {
        req.extensions()
            .get::<ApiKeyUser>()
            .map(|user| user.0.to_owned())
    });
    let app = Router::new()
        .route("/orders", get(ok))
        .route_layer(at::<_, Sessionless>(per_user));
    let with_user = |ip| {
        let mut request = get_from("/orders", ip, None);
        request.extensions_mut().insert(ApiKeyUser("u-1"));
        request
    };
    assert_eq!(send(&app, with_user(A)).await, StatusCode::OK);
    assert_eq!(
        send(&app, with_user(B)).await,
        StatusCode::TOO_MANY_REQUESTS,
        "two keys of one user share one bucket"
    );
    assert_eq!(
        send(&app, get_from("/orders", A, None)).await,
        StatusCode::OK,
        "with no caller, the request is limited per address"
    );
}

#[tokio::test]
async fn a_direct_user_key_keeps_two_anonymous_clients_of_one_proxy_apart() {
    let app = Router::new()
        .route("/a", get(ok))
        .route_layer(at_unix::<_, Guarded>(RateLimiter::by_user(cfg(1))));
    let guest = guest();
    let mut first = get_from("/a", A, Some(&guest));
    first
        .extensions_mut()
        .remove::<axum::extract::ConnectInfo<std::net::SocketAddr>>();
    let mut second = get_from("/a", B, Some(&guest));
    second
        .extensions_mut()
        .remove::<axum::extract::ConnectInfo<std::net::SocketAddr>>();
    assert_eq!(send(&app, first).await, StatusCode::OK);
    assert_eq!(send(&app, second).await, StatusCode::OK);
}

/// A custom key reads the request it is asked about: its method, its URI,
/// its headers and the host it names. Any of them read from elsewhere would
/// count one request in another's bucket.
#[tokio::test]
async fn a_custom_key_reads_the_method_the_uri_the_headers_and_the_host() {
    let limiter = RateLimiter::by_key(cfg(5), |req: &KeyRequest<'_, level::Sessionless>| {
        let client = req.headers().get("x-client")?.to_str().ok()?;
        let host = req.host()?;
        Some(format!(
            "{} {} {} {client}",
            req.method(),
            host.name(),
            req.uri()
        ))
    });
    let app = Router::new()
        .route("/orders", get(ok).post(ok))
        .route_layer(at::<_, Sessionless>(limiter.clone()));
    let mut request = post_from("/orders?page=2", A, None);
    request
        .headers_mut()
        .insert("host", "api.example.org".parse().unwrap());
    request
        .headers_mut()
        .insert("x-client", "one".parse().unwrap());
    assert_eq!(send(&app, request).await, StatusCode::OK);
    assert_eq!(
        limiter.shared.store.keys(),
        ["key:POST api.example.org /orders?page=2 one"]
    );
}

/// Inside the session a custom key is handed the session, attached
/// directly and inside an authenticating gate alike: without it the key
/// answers `None`, and a signed-in caller would be limited per address.
#[tokio::test]
async fn a_custom_key_inside_the_session_is_handed_the_session() {
    fn by_session() -> RateLimiter<crate::middleware::ratelimit::limit_key::Custom<Guarded>> {
        RateLimiter::by_key(cfg(5), |req: &KeyRequest<'_, level::Guarded>| {
            req.session().map(|_| "with a session".to_owned())
        })
    }
    let (direct, inside) = (by_session(), by_session());
    let app = Router::new()
        .route("/direct", get(ok.layer(at::<_, Guarded>(direct.clone()))))
        .route(
            "/inside",
            get(ok.layer(at::<_, Guarded>(
                AuthGate::authenticated().then(inside.clone()),
            ))),
        );
    let user = signed_in("u-1", "t-1").await;
    for (path, limiter) in [("/direct", direct), ("/inside", inside)] {
        assert_eq!(
            send(&app, get_from(path, A, Some(&user))).await,
            StatusCode::OK,
            "{path}"
        );
        assert_eq!(
            limiter.shared.store.keys(),
            ["key:with a session"],
            "{path}"
        );
    }
}
