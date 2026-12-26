//! `AuthSession::must_persist` when the registry step after the write of a
//! rotated session goes wrong.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::authn::ids::testing;
use axess_core::session::extractor::AuthSession;
use axess_core::session::layer::Sessions;
use axess_core::session::store::{MemorySessionStore, SessionRegistry};
use axess_core::session::{LayerSessionEnded, SessionEndAudit, UnrecordedSessionEnds};
use axess_core::testing::AuthSessionTestExt;
use axess_core::testing::fixtures as common;
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::get,
};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tower::ServiceExt;

/// A sink that takes no row.
struct BrokenSink;
impl SessionEndAudit for BrokenSink {
    fn session_ended<'a>(
        &'a self,
        _: &'a LayerSessionEnded,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Err("sink down".to_owned()) })
    }
}

fn app(registry: RegistryDouble, audit: Arc<dyn SessionEndAudit>) -> Router {
    let clock = common::test_clock();
    let layer = Sessions::new(
        MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        axess_core::testing::test_signing_key(9),
        registry.clone().handle(),
        audit,
    )
    .with_secure(false)
    .with_clock(clock.clone());
    let routes = Router::new()
        .route(
            "/login",
            get(move |s: AuthSession| {
                let (reg, clock) = (registry.clone(), clock.clone());
                async move {
                    let (u, t) = (testing::user("u1"), testing::tenant("t1"));
                    s.set_authenticated(u, t, axess_clock::Clock::now(&clock))
                        .await;
                    let key = s.session_key().await;
                    reg.inner()
                        .register(&u, &key, axess_core::Admission::immediate())
                        .await
                        .unwrap();
                    "in"
                }
            }),
        )
        .route(
            "/whoami",
            get(|s: AuthSession| async move {
                if s.is_authenticated().await {
                    "user"
                } else {
                    "guest"
                }
            }),
        )
        .route(
            "/rotate-required",
            get(|s: AuthSession| async move {
                s.regenerate().await;
                s.must_persist().await;
                "stored"
            }),
        );
    common::serve_session_only(routes, layer)
}

async fn call(app: &Router, jar: &mut Option<String>, path: &str) -> (StatusCode, bool, String) {
    let mut req = Request::get(path);
    if let Some(c) = jar.as_deref() {
        req = req.header(header::COOKIE, c);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let mut set = false;
    if let Some(v) = resp.headers().get(header::SET_COOKIE) {
        set = true;
        *jar = Some(v.to_str().unwrap().split(';').next().unwrap().to_owned());
    }
    let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
    (status, set, String::from_utf8(bytes.to_vec()).unwrap())
}

/// The registry panics while it moves the rotated session's entry: the row was
/// written, no cookie names it, and the handler's answer is not sent.
#[tokio::test]
async fn a_required_write_whose_registry_step_panics_answers_500() {
    let reg = RegistryDouble::new().before(|call, _| async move {
        assert!(call.op() != RegistryOp::MoveSession, "registry bug");
        Step::Forward
    });
    let app = app(reg, UnrecordedSessionEnds::insecure());
    let mut jar = None;
    call(&app, &mut jar, "/login").await;
    let answer = call(&app, &mut jar, "/rotate-required").await;
    let next = call(&app, &mut jar, "/whoami").await;
    assert_eq!(
        answer.0,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{answer:?}, then {next:?}"
    );
}

/// The registry cannot move the entry and the sink cannot record the ending,
/// so the session keeps its row and cookie until the next request ends it: it
/// does not stand as the handler required.
#[tokio::test]
async fn a_required_write_of_a_session_no_registry_tracks_answers_500() {
    let reg = RegistryDouble::new().before(|call, _| async move {
        if call.op() == RegistryOp::MoveSession {
            Step::Fail("down")
        } else {
            Step::Forward
        }
    });
    let app = app(reg, Arc::new(BrokenSink));
    let mut jar = None;
    call(&app, &mut jar, "/login").await;
    let answer = call(&app, &mut jar, "/rotate-required").await;
    let next = call(&app, &mut jar, "/whoami").await;
    assert_eq!(
        answer.0,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{answer:?}, then {next:?}"
    );
}
