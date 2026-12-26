//! Two tabs ask the service for a rotation, under a session layer without a
//! registry. The second tab asks and is answered while the first, which asked
//! before it, has not answered. The entry follows the row, so the first tab has
//! moved neither. Nobody asked for the end of the session, so it goes on under
//! the second tab's cookie.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::sync::Arc;

use axess_core::Clock;
use axess_core::authn::service::{AuthnService, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::session::UnrecordedSessionEnds;
use axess_core::session::extractor::AuthSession;
use axess_core::session::layer::Sessions;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore, SessionRegistry};
use axess_core::stack::{AuthGate, prelude::*};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_core::testing::{AuthSessionTestExt, MockClock};
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use tokio::sync::Notify;
use tower::ServiceExt;

type Service = RequestAuthnService<MockIdentityStore, MockFactorStore>;

/// Where the first tab waits, its rotation asked for and its answer not given.
#[derive(Default)]
struct Midway {
    asked: Notify,
    answers: Notify,
}

fn app(clock: MockClock, registry: &RegistryDouble, midway: &Arc<Midway>) -> Router {
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"));
    let service: Arc<Service> = Arc::new(
        AuthnService::builder(identity, MockFactorStore::new())
            .with_clock(clock.clone())
            .with_registry(registry.clone())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default())),
    );
    let log_in = {
        let (registry, clock) = (registry.clone(), clock.clone());
        move |session: AuthSession| async move {
            let user = common::uid("u1");
            session
                .set_authenticated(user, common::tid("t1"), clock.now())
                .await;
            let key = session.session_key().await;
            registry
                .register(&user, &key, axess_core::Admission::immediate())
                .await
                .unwrap();
            "in"
        }
    };
    let rotate = {
        let service = service.clone();
        move |session: AuthSession| async move {
            match service.rotate_session(&session).await {
                Ok(()) => "rotated",
                Err(_) => "refused",
            }
        }
    };
    let rotate_then_wait = {
        let (service, midway) = (service.clone(), midway.clone());
        move |session: AuthSession| async move {
            let rotated = service.rotate_session(&session).await.is_ok();
            midway.asked.notify_one();
            midway.answers.notified().await;
            if rotated { "rotated" } else { "refused" }
        }
    };
    let wait_then_rotate = {
        let (service, midway) = (service.clone(), midway.clone());
        move |session: AuthSession| async move {
            midway.asked.notify_one();
            midway.answers.notified().await;
            match service.rotate_session(&session).await {
                Ok(()) => "rotated",
                Err(_) => "refused",
            }
        }
    };
    common::serve_session_only(
        Router::new()
            .route("/login", get(log_in))
            .route("/wait-then-rotate", get(wait_then_rotate))
            .route("/rotate", get(rotate))
            .route("/rotate-then-wait", get(rotate_then_wait))
            .route(
                "/valid",
                get(|| async { "valid" }).gate(AuthGate::live(service.session_validator())),
            ),
        Sessions::without_registry_insecure(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            axess_core::testing::test_signing_key(50),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock)
        .with_secure(false),
    )
}

/// Open `path` with `cookie`: the body, and the cookie to go on with.
async fn open(app: Router, path: &str, cookie: Option<String>) -> (String, Option<String>) {
    let mut request = Request::get(path);
    if let Some(cookie) = &cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::empty()).unwrap();
    let answer = app.oneshot(request).await.unwrap();
    let set = answer
        .headers()
        .get(header::SET_COOKIE)
        .map(|set| set.to_str().unwrap().split(';').next().unwrap().to_owned());
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
        .await
        .unwrap();
    (String::from_utf8(body.to_vec()).unwrap(), set.or(cookie))
}

fn registry(clock: &MockClock) -> RegistryDouble {
    RegistryDouble::over(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
}

#[tokio::test]
async fn a_rotation_overtaken_midway_leaves_the_session_to_the_other() {
    let clock = common::test_clock();
    let registry = registry(&clock);
    let midway = Arc::new(Midway::default());
    let app = app(clock, &registry, &midway);
    let (_, cookie) = open(app.clone(), "/login", None).await;

    let first = tokio::spawn(open(app.clone(), "/rotate-then-wait", cookie.clone()));
    midway.asked.notified().await;
    let (second, moved) = open(app.clone(), "/rotate", cookie.clone()).await;
    assert_eq!(second, "rotated");
    assert_ne!(moved, cookie);
    midway.answers.notify_one();
    let (_, kept) = first.await.unwrap();
    assert_eq!(kept, cookie, "no cookie is set for a row that moved");

    let held = registry.active_sessions(&common::uid("u1")).await.unwrap();
    assert_eq!(held.len(), 1, "the session is still held");
    assert_eq!(open(app, "/valid", moved).await.0, "valid");
}

/// The second tab rotated the session before the first asked, and the registry
/// does not answer where the session is now. The first tab is refused, and ends
/// nothing: no row stands under its key, so another request moved or ended the
/// session, and it goes on where that request left it.
#[tokio::test]
async fn an_overtaken_rotation_that_cannot_ask_where_the_session_is_ends_nothing() {
    let clock = common::test_clock();
    let registry = registry(&clock);
    let midway = Arc::new(Midway::default());
    let app = app(clock, &registry, &midway);
    let (_, cookie) = open(app.clone(), "/login", None).await;

    let first = tokio::spawn(open(app.clone(), "/wait-then-rotate", cookie.clone()));
    midway.asked.notified().await;
    let (second, moved) = open(app.clone(), "/rotate", cookie.clone()).await;
    assert_eq!(second, "rotated");
    let asked = registry.clone().before(|call, _| async move {
        match call.op() {
            RegistryOp::CurrentKey => Step::Fail("no answer"),
            _ => Step::Forward,
        }
    });
    midway.answers.notify_one();
    let (first, kept) = first.await.unwrap();
    assert_eq!(first, "refused");
    assert_eq!(kept, cookie, "no cookie is set for a row that moved");

    let held = asked.active_sessions(&common::uid("u1")).await.unwrap();
    assert_eq!(held.len(), 1, "the session is still held");
    assert_eq!(open(app, "/valid", moved).await.0, "valid");
}
