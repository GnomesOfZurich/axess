//! A tower layer of the application's in a session assembly's slot that
//! rebuilds the request without its extensions drops what the stack's
//! layers leave on it. The readers that would find nothing then refuse the
//! request with a 500 and an error line, each naming what it missed: the
//! session, the principal and the audit record, which is never written
//! without the address the edge resolved. A layer between the edge and the
//! session layer drops that address before a session binding reads it,
//! and the session layer refuses the same way.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::authn::RequestAudit;
use axess_core::principal::{AuthPrincipal, SessionPrincipals};
use axess_core::session::UserAgentBinding;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::MemorySessionStore;
use axess_core::stack::{AuthStack, SessionOnly, Stacked};
use axess_core::testing::fixtures::{TEST_PEER, test_clock};
use axess_core::testing::{test_edge, test_sessions};
use axess_testing::mock_tracing::{CapturedEvent, TracingCapture};
use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::routing::get;
use std::sync::Arc;
use tower::ServiceExt;
use tower::util::MapRequestLayer;

/// `req` with its method, URI, headers and body, and none of its
/// extensions.
fn without_extensions(req: Request) -> Request {
    let (parts, body) = req.into_parts();
    let mut rebuilt = Request::new(body);
    *rebuilt.method_mut() = parts.method;
    *rebuilt.uri_mut() = parts.uri;
    *rebuilt.headers_mut() = parts.headers;
    rebuilt
}

/// A route for each reader, inside sessions on the test world's clock whose
/// slot holds a layer that drops the request's extensions.
fn app() -> Router {
    let clock = test_clock();
    let routes: Router<Stacked<SessionOnly>> = Router::new()
        .route(
            "/session",
            get(|session: AuthSession| async move {
                if session.is_authenticated().await {
                    "signed in"
                } else {
                    "guest"
                }
            }),
        )
        .route("/principal", get(|_: AuthPrincipal| async { "principal" }))
        .route(
            "/audit",
            get(|audit: RequestAudit| async move { audit.record().ip_source.to_string() }),
        );
    let stack = AuthStack::new((), test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .layer(MapRequestLayer::new(without_extensions))
        .sessions(
            test_sessions(MemorySessionStore::new().with_clock(Arc::new(clock.clone())))
                .with_clock(clock)
                .with_secure(false),
            SessionPrincipals::session(),
        )
        .expect("the test's session settings stand");
    stack.edge(routes).serve().into_test_router(TEST_PEER)
}

/// The status of a `GET` of `path`, and the error lines it logged.
async fn get_logged(path: &str) -> (StatusCode, Vec<CapturedEvent>) {
    let capture = TracingCapture::install();
    let status = app()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status();
    let errors = capture
        .events()
        .into_iter()
        .filter(|e| e.level == tracing::Level::ERROR)
        .collect();
    (status, errors)
}

#[tokio::test]
async fn a_session_reader_without_the_session_answers_500_with_an_error_line() {
    let (status, errors) = get_logged("/session").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].message.contains("no session"), "{}", errors[0]);
    assert!(
        errors[0].message.contains("without its extensions"),
        "{}",
        errors[0]
    );
}

#[tokio::test]
async fn a_principal_reader_without_the_session_answers_500_with_an_error_line() {
    let (status, errors) = get_logged("/principal").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].message.contains("no session"), "{}", errors[0]);
}

#[tokio::test]
async fn an_audit_record_without_the_edge_s_address_answers_500_and_records_nothing() {
    let (status, errors) = get_logged("/audit").await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "an audit record is never read without the address the edge resolved"
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].message.contains("no client address"),
        "{}",
        errors[0]
    );
}

/// Sessions held to a binding, behind a layer of the application's between
/// the edge and the session layer that drops the request's extensions: the
/// address the edge resolved never reaches the binding.
fn bound_app_behind_a_dropping_layer() -> Router {
    let clock = test_clock();
    let routes: Router<Stacked<SessionOnly>> = Router::new().route(
        "/session",
        get(|session: AuthSession| async move {
            if session.is_authenticated().await {
                "signed in"
            } else {
                "guest"
            }
        }),
    );
    let stack = AuthStack::new((), test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(
            test_sessions(MemorySessionStore::new().with_clock(Arc::new(clock.clone())))
                .with_clock(clock)
                .with_secure(false)
                .with_binding(UserAgentBinding),
            SessionPrincipals::session(),
        )
        .expect("the test's session settings stand")
        .layer(MapRequestLayer::new(without_extensions));
    stack.edge(routes).serve().into_test_router(TEST_PEER)
}

/// A session binding is handed the client address with the headers, so a
/// session layer that has one answers a request the address did not reach
/// with a 500 and an error line, rather than binding the session to no
/// address.
#[tokio::test]
async fn a_session_binding_without_the_edge_s_address_answers_500_with_an_error_line() {
    let capture = TracingCapture::install();
    let status = bound_app_behind_a_dropping_layer()
        .oneshot(
            Request::get("/session")
                .header("user-agent", "agent-a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status();
    let errors: Vec<CapturedEvent> = capture
        .events()
        .into_iter()
        .filter(|e| e.level == tracing::Level::ERROR)
        .collect();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].message.contains("no client address"),
        "{}",
        errors[0]
    );
    assert!(
        errors[0].message.contains("without its extensions"),
        "{}",
        errors[0]
    );
}
