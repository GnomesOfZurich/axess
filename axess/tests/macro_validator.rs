//! `AuthGate::live` consults the session registry and ends a revoked
//! session; `AuthGate::authenticated` reads only the session record.

#![cfg(feature = "testing")]

use axess::authn::AuthnService;
use axess::prelude::*;
use axess::testing::AuthSessionTestExt;
use axess::testing::{MockFactorStore, MockIdentityStore};
use axess::{
    AuthGate, AuthSession, MemorySessionRegistry, MemorySessionStore, SessionOnly, SessionRegistry,
    Sessions, Stacked,
};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::get,
};
use std::time::Duration;
use tower::ServiceExt;

/// `routes` inside `sessions`, with CSRF opted out by name, served for a
/// test.
fn serve_session_only<St>(
    routes: axum::Router<axess::Stacked<axess::SessionOnly>>,
    sessions: axess::Sessions<St>,
) -> axum::Router
where
    St: axess::SessionStore + Clone + Send + Sync + 'static,
    St::Error: Send + Sync + 'static,
{
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions, axess::SessionPrincipals::session())
        .expect("the test's session settings stand");
    stack
        .edge(routes)
        .serve()
        .into_test_router(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)))
}

struct App {
    app: Router,
    registry: MemorySessionRegistry,
}

fn app() -> App {
    let clock = axess::testing::MockClock::at_reference();
    let registry = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
    let svc = AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .with_registry(registry.clone())
    .build();
    let reg = registry.clone();
    let session_layer = Sessions::without_registry_insecure(
        MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
        axess::testing::test_signing_key(42),
        axess::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false);
    let plain: Router<Stacked<SessionOnly>> = Router::new()
        .route("/plain", get(|| async { "ok" }))
        .gate_routes(AuthGate::authenticated());
    let guarded: Router<Stacked<SessionOnly>> = Router::new()
        .route("/guarded", get(|| async { "ok" }))
        .gate_routes(AuthGate::live(svc.session_validator()));
    let redirecting: Router<Stacked<SessionOnly>> = Router::new()
        .route("/redirecting", get(|| async { "ok" }))
        .gate_routes(AuthGate::live(svc.session_validator()).redirect_to("/login", "next"));
    let app = serve_session_only(
        Router::new()
            .route(
                "/login",
                get(move |s: AuthSession| {
                    let reg = reg.clone();
                    async move {
                        let user = axess::testing::user("u1");
                        s.set_authenticated(
                            user,
                            axess::testing::tenant("t1"),
                            axess::testing::MockClock::reference_time(),
                        )
                        .await;
                        reg.register(&user, &s.session_key().await, axess::Admission::immediate())
                            .await
                            .unwrap();
                        "in"
                    }
                }),
            )
            .merge(plain)
            .merge(guarded)
            .merge(redirecting),
        session_layer,
    );
    App { app, registry }
}

async fn status(app: &Router, cookie: &str, path: &str) -> (StatusCode, Option<String>) {
    let resp = app
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let set = resp
        .headers()
        .get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned());
    (resp.status(), set)
}

async fn login(app: &Router) -> String {
    let resp = app
        .clone()
        .oneshot(Request::get("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    resp.headers()
        .get(header::SET_COOKIE)
        .expect("login sets the cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn a_revoked_session_passes_the_authenticated_gate_and_fails_the_live_gate() {
    let a = app();
    let cookie = login(&a.app).await;
    assert_eq!(status(&a.app, &cookie, "/plain").await.0, StatusCode::OK);
    assert_eq!(status(&a.app, &cookie, "/guarded").await.0, StatusCode::OK);

    a.registry
        .invalidate_user(&axess::testing::user("u1"))
        .await
        .unwrap();

    assert_eq!(
        status(&a.app, &cookie, "/plain").await.0,
        StatusCode::OK,
        "the authenticated gate reads only the session record"
    );
    assert_eq!(
        status(&a.app, &cookie, "/guarded").await.0,
        StatusCode::UNAUTHORIZED
    );
    // The live gate ended the session: the authenticated gate now refuses
    // it too.
    assert_eq!(
        status(&a.app, &cookie, "/plain").await.0,
        StatusCode::UNAUTHORIZED,
        "the stored session was cleared, not merely refused once"
    );
}

#[tokio::test]
async fn the_live_gate_can_redirect() {
    let a = app();
    let cookie = login(&a.app).await;
    a.registry
        .invalidate_user(&axess::testing::user("u1"))
        .await
        .unwrap();
    assert_eq!(
        status(&a.app, &cookie, "/redirecting").await.0,
        StatusCode::TEMPORARY_REDIRECT
    );
}
