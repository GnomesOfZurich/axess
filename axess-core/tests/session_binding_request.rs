//! What a session binding is handed: the request's headers and the client
//! address the stack's edge resolved, which every request it serves has, so
//! a binding to the address holds a session to the address it signed in
//! from.

#![cfg(all(feature = "memory", feature = "testing"))]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axess_core::session::extractor::AuthSession;
use axess_core::session::store::MemorySessionStore;
use axess_core::session::{BindingRequest, SessionBinding, Sessions, UnrecordedSessionEnds};
use axess_core::stack::{SessionOnly, Stacked};
use axess_core::testing::fixtures::{serve_session_only, test_clock};
use axess_core::testing::{AuthSessionTestExt, test_signing_key};
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::http::{StatusCode, header};
use axum::routing::{get, post};
use tower::ServiceExt;

/// Binds a session to the client address, and to how it was arrived at.
struct AddressBinding;

impl SessionBinding for AddressBinding {
    fn extract(&self, request: &BindingRequest<'_>) -> Option<Vec<u8>> {
        let address = request.address();
        Some(format!("{}/{}", address.ip(), address.source()).into_bytes())
    }
}

/// Binds a session to the `User-Agent` header, read from the request's
/// headers.
struct AgentBinding;

impl SessionBinding for AgentBinding {
    fn extract(&self, request: &BindingRequest<'_>) -> Option<Vec<u8>> {
        request
            .headers()
            .get(header::USER_AGENT)
            .map(|value| value.as_bytes().to_vec())
    }
}

fn peer(last: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, last)), 40_000)
}

fn app(binding: impl SessionBinding) -> Router {
    let clock = test_clock();
    let routes: Router<Stacked<SessionOnly>> = Router::new()
        .route(
            "/login",
            post(|session: AuthSession| async move {
                session
                    .set_authenticated(
                        axess_core::authn::ids::testing::user("alice"),
                        axess_core::authn::ids::testing::tenant("t1"),
                        axess_core::testing::fixtures::start(),
                    )
                    .await;
                "signed in"
            }),
        )
        .route(
            "/switch",
            post(|session: AuthSession| async move {
                for person in ["bob", "carol"] {
                    session.clear().await;
                    session
                        .set_authenticated(
                            axess_core::authn::ids::testing::user(person),
                            axess_core::authn::ids::testing::tenant("t1"),
                            axess_core::testing::fixtures::start(),
                        )
                        .await;
                }
                "switched"
            }),
        )
        .route(
            "/check",
            get(|session: AuthSession| async move {
                if session.is_authenticated().await {
                    "signed in"
                } else {
                    "guest"
                }
            }),
        );
    serve_session_only(
        routes,
        Sessions::without_registry_insecure(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            test_signing_key(42),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock)
        .with_secure(false)
        .with_binding(binding),
    )
}

/// A request from `from` with `agent` and `cookie`.
fn request(
    method: &str,
    path: &str,
    from: SocketAddr,
    agent: &str,
    cookie: Option<&str>,
) -> Request {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::USER_AGENT, agent);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let mut request = request.body(Body::empty()).unwrap();
    request.extensions_mut().insert(ConnectInfo(from));
    request
}

/// Signs in from `from` with `agent`; the session cookie.
async fn sign_in(app: &Router, from: SocketAddr, agent: &str) -> String {
    posted(app, "/login", from, agent, None).await
}

/// The session cookie a `POST` to `path` answers with.
async fn posted(
    app: &Router,
    path: &str,
    from: SocketAddr,
    agent: &str,
    cookie: Option<&str>,
) -> String {
    let response = app
        .clone()
        .oneshot(request("POST", path, from, agent, cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{path} fixture");
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// The body `/check` answers for a request from `from` with `agent`.
async fn check(app: &Router, from: SocketAddr, agent: &str, cookie: &str) -> String {
    let response = app
        .clone()
        .oneshot(request("GET", "/check", from, agent, Some(cookie)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

#[tokio::test]
async fn an_address_binding_holds_a_session_to_the_address_it_signed_in_from() {
    let app = app(AddressBinding);
    let cookie = sign_in(&app, peer(1), "agent-a").await;
    assert_eq!(
        check(&app, peer(1), "agent-b", &cookie).await,
        "signed in",
        "the same address keeps the session, whatever the agent"
    );
    assert_eq!(
        check(&app, peer(2), "agent-a", &cookie).await,
        "guest",
        "another address runs as a guest"
    );
}

#[tokio::test]
async fn a_header_binding_reads_the_headers_it_is_handed() {
    let app = app(AgentBinding);
    let cookie = sign_in(&app, peer(1), "agent-a").await;
    assert_eq!(
        check(&app, peer(2), "agent-a", &cookie).await,
        "signed in",
        "the same agent keeps the session, from any address"
    );
    assert_eq!(check(&app, peer(1), "agent-b", &cookie).await, "guest");
}

/// A handler that signs a person out and another in within one request
/// leaves a session bound to the client that asked, whether the request
/// came with a bound session or as a guest: a cookie of an unbound session
/// would belong to whoever presents it first.
#[tokio::test]
async fn a_login_after_a_logout_in_one_request_is_bound_to_its_client() {
    let app = app(AgentBinding);
    for arrives_signed_in in [true, false] {
        for (agent, answer) in [("agent-b", "guest"), ("agent-a", "signed in")] {
            let arriving = match arrives_signed_in {
                true => Some(sign_in(&app, peer(1), "agent-a").await),
                false => None,
            };
            let switched = posted(&app, "/switch", peer(1), "agent-a", arriving.as_deref()).await;
            assert_eq!(
                check(&app, peer(1), agent, &switched).await,
                answer,
                "{agent} is the first to present the cookie agent-a was given; \
                 the switch arrived signed in: {arrives_signed_in}"
            );
        }
    }
}

/// A binding is tested without a session layer over a request the test
/// builds: its headers and an address, as the edge would have resolved it.
#[test]
fn a_binding_reads_a_request_a_test_builds() {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(header::USER_AGENT, "agent-a".parse().unwrap());
    let request = BindingRequest::for_test(
        &headers,
        peer(1).ip(),
        axess_core::client_address::Source::Forwarded,
    );
    assert_eq!(AgentBinding.extract(&request), Some(b"agent-a".to_vec()));
    assert_eq!(
        AddressBinding.extract(&request),
        Some(b"198.51.100.1/forwarded".to_vec())
    );
    assert_eq!(
        axess_core::session::UserAgentBinding.extract(&request),
        Some(b"agent-a".to_vec())
    );
}
