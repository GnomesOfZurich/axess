//! `require_authz!` asks the handle's validator, which consults the session
//! registry and ends a revoked session; `AuthGate::authenticated` reads only
//! the session record.

#![cfg(all(feature = "testing", feature = "authz"))]

use axess::authn::AuthnService;
use axess::authz::{AuthzGates, PolicyStore, RequestEntityProvider};
use axess::prelude::*;
use axess::testing::AuthSessionTestExt;
use axess::testing::{MockFactorStore, MockIdentityStore};
use axess::{
    AuthGate, AuthSession, MemorySessionRegistry, MemorySessionStore, ReadOnlySession,
    SessionRegistry, Sessions, require_authz,
};
use axess_core::authz::ProviderError;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::get,
};
use cedar_policy::{Entities, Entity, EntityUid, RestrictedExpression};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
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

const SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User":     { "shape": { "type": "Record", "attributes": {} } },
            "Platform": { "shape": { "type": "Record", "attributes": {} } }
        },
        "actions": {
            "Manage": {
                "appliesTo": {
                    "principalTypes": ["User"],
                    "resourceTypes":  ["Platform"]
                }
            }
        }
    }
}"#;

struct Provider;

impl RequestEntityProvider for Provider {
    fn entities_for<'a>(
        &'a self,
        _: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        _: &'a EntityUid,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Entities, ProviderError>> + Send + 'a>,
    > {
        let principal = principal.clone();
        let resource = resource.clone();
        Box::pin(async move {
            let build = |uid| {
                Entity::new(
                    uid,
                    HashMap::<String, RestrictedExpression>::new(),
                    HashSet::new(),
                )
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))
            };
            Entities::from_entities(vec![build(principal)?, build(resource)?], None)
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        })
    }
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
    let alice = axess::testing::user("alice").to_string();
    let policy = format!(
        r#"permit (principal == App::User::"{alice}", action == App::Action::"Manage", resource == App::Platform::"global");"#
    );
    let store = Arc::new(PolicyStore::from_text(&policy, SCHEMA).expect("policy"));
    let gates = AuthzGates::new(
        store,
        Arc::new(Provider),
        None,
        svc.session_validator(),
        "App",
    )
    .expect("the policy does not read `context`");
    let reg = registry.clone();
    let session_layer = Sessions::without_registry_insecure(
        MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
        axess::testing::test_signing_key(42),
        axess::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false);
    let app = serve_session_only(
        Router::new()
            .route(
                "/plain",
                get(|| async { "ok" }).gate(AuthGate::authenticated()),
            )
            .route(
                "/guarded",
                get(|| async { "ok" }).gate(require_authz!(gates, "Manage", "Platform:global")),
            )
            .route(
                "/login",
                get(move |s: AuthSession| {
                    let reg = reg.clone();
                    async move {
                        let user = axess::testing::user("alice");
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
            ),
        session_layer,
    );
    App { app, registry }
}

async fn status(app: &Router, cookie: &str, path: &str) -> StatusCode {
    app.clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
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
async fn a_revoked_session_passes_the_authenticated_gate_and_fails_the_authz_gate() {
    let a = app();
    let cookie = login(&a.app).await;
    assert_eq!(status(&a.app, &cookie, "/plain").await, StatusCode::OK);
    assert_eq!(status(&a.app, &cookie, "/guarded").await, StatusCode::OK);

    a.registry
        .invalidate_user(&axess::testing::user("alice"))
        .await
        .unwrap();

    assert_eq!(
        status(&a.app, &cookie, "/plain").await,
        StatusCode::OK,
        "the authenticated gate reads only the session record"
    );
    assert_eq!(
        status(&a.app, &cookie, "/guarded").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status(&a.app, &cookie, "/plain").await,
        StatusCode::UNAUTHORIZED,
        "the validator ended the stored session, not merely refused it once"
    );
}

// ── The validator in the guarded slot ───────────────────────────────────────

/// The reasons the session layer's sink was told, in order.
#[derive(Default)]
struct Ends(std::sync::Mutex<Vec<&'static str>>);

impl axess::session::SessionEndAudit for Ends {
    fn session_ended<'a>(
        &'a self,
        ended: &'a axess::session::LayerSessionEnded,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        self.0
            .lock()
            .expect("not poisoned")
            .push(ended.reason.as_str());
        Box::pin(async { Ok(()) })
    }
}

/// A session signed in on `clock` and then dropped from the registry: its
/// store, the service's validator, which consults the registry, and its
/// cookie.
async fn unregistered_session(
    clock: &axess::testing::MockClock,
) -> (MemorySessionStore, axess::authn::SessionValidator, String) {
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let validator = AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .with_registry(registry.clone())
    .build()
    .session_validator();
    let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
    let reg = registry.clone();
    let signer = serve_session_only(
        Router::new().route(
            "/login",
            get(move |s: AuthSession| {
                let reg = reg.clone();
                async move {
                    let user = axess::testing::user("alice");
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
        ),
        Sessions::without_registry_insecure(
            store.clone(),
            axess::testing::test_signing_key(42),
            axess::session::UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false),
    );
    let cookie = login(&signer).await;
    registry
        .invalidate_user(&axess::testing::user("alice"))
        .await
        .unwrap();
    (store, validator, cookie)
}

/// A POST with no CSRF token, by the session of `cookie` over `store`, to a
/// route inside CSRF behind `gate` in the guarded slot, with sessions on
/// `clock`, and the reasons the session layer's sink was told.
async fn post_behind_slot_gate<G, M>(
    store: MemorySessionStore,
    cookie: &str,
    gate: G,
    clock: &axess::testing::MockClock,
) -> (axum::http::Response<Body>, Vec<&'static str>)
where
    G: axess::stack::IntoGate<axess::BeforeCsrf, axess::Edge, M> + axess::stack::RouterWide,
    M: 'static,
{
    let ends = Arc::new(Ends::default());
    let sessions = Sessions::without_registry_insecure(
        store,
        axess::testing::test_signing_key(42),
        ends.clone(),
    )
    .with_clock(clock.clone())
    .with_secure(false);
    let routes: Router<axess::Stacked<axess::Guarded>> =
        Router::new().route("/guarded", axum::routing::post(|| async { "ok" }));
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .guarded(routes)
        .csrf(axess::testing::test_csrf())
        .gate(gate)
        .sessions(sessions, axess::SessionPrincipals::session())
        .expect("the test's settings stand");
    let response = stack
        .edge(routes)
        .serve()
        .into_test_router(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)))
        .oneshot(
            Request::post("/guarded")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let told = ends.0.lock().expect("not poisoned").clone();
    (response, told)
}

/// An authorization gate in the guarded slot asks the validator before CSRF
/// runs: a session the registry no longer holds is answered 401, not CSRF's
/// 403, the response replaces the session cookie, and the ending is
/// recorded once, as `session_not_registered`.
#[tokio::test]
async fn an_authz_gate_in_the_slot_ends_an_unregistered_session_before_csrf() {
    let clock = axess::testing::MockClock::at_reference();
    let (store, validator, cookie) = unregistered_session(&clock).await;
    let gates = AuthzGates::new(
        Arc::new(
            PolicyStore::from_text("permit (principal, action, resource);", SCHEMA)
                .expect("policy"),
        ),
        Arc::new(Provider),
        None,
        validator,
        "App",
    )
    .expect("the policy does not read `context`");

    let (response, told) = post_behind_slot_gate(
        store,
        &cookie,
        require_authz!(gates, "Manage", "Platform:global"),
        &clock,
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        response.headers().contains_key(header::SET_COOKIE),
        "the response replaces the session cookie"
    );
    assert_eq!(told, ["session_not_registered"]);
}

/// The same with `AuthGate::live` in the slot.
#[tokio::test]
async fn a_live_gate_in_the_slot_ends_an_unregistered_session_before_csrf() {
    let clock = axess::testing::MockClock::at_reference();
    let (store, validator, cookie) = unregistered_session(&clock).await;

    let (response, told) =
        post_behind_slot_gate(store, &cookie, AuthGate::live(validator), &clock).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        response.headers().contains_key(header::SET_COOKIE),
        "the response replaces the session cookie"
    );
    assert_eq!(told, ["session_not_registered"]);
}
