// Invariant: a resource id is the one path value, taken whole. Arbitrary
// bytes, percent-encoded into the path of a `Doc:{id}` gate, are either not
// UTF-8 once decoded, and the gate refuses on its 403 path without asking the
// entity provider, or the provider sees a resource of the template's type
// whose id equals them, byte for byte, and the policy, which permits every
// document, lets the request through.
// Drives the real gate end to end: require_authz! through an axum Router
// inside the stack's sessions, with an entity provider that records each resource
// it is asked about. An empty input names no route (`/doc/` matches none),
// so it is skipped.
#![no_main]

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axess_core::authn::{AuthnService, TenantId, UserId};
use axess_core::authz::{AuthzError, AuthzGates, PolicyStore, RequestEntityProvider};
use axess_core::principal::SessionPrincipals;
use axess_core::require_authz;
use axess_core::session::store::MemorySessionStore;
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::stack::{AuthStack, SessionOnly, Stacked};
use axess_core::testing::{
    AuthSessionTestExt, MockClock, MockFactorStore, MockIdentityStore, test_edge, test_signing_key,
};
use axess_core::{AuthSession, ReadOnlySession, SystemRng};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::{get, post};
use cedar_policy::{Entities, EntityUid};
use libfuzzer_sys::fuzz_target;
use tower::ServiceExt as _;

const POLICY: &str = r#"permit (principal, action == App::Action::"View", resource);"#;

const SCHEMA: &str = r#"{"App": {"entityTypes": {"User": {}, "Doc": {}},
    "actions": {"View": {"appliesTo": {"principalTypes": ["User"], "resourceTypes": ["Doc"]}}}}}"#;

/// The type and the id of every resource the provider was asked about.
static SEEN: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

/// Records the resource and builds no entity: the policy reads none.
struct Recording;

impl RequestEntityProvider for Recording {
    fn entities_for<'a>(
        &'a self,
        session: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        action: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Entities, AuthzError>> + Send + 'a>> {
        // Only the resource is recorded.
        let _ = (session, principal, action);
        SEEN.lock().expect("not poisoned").push((
            resource.type_name().to_string(),
            resource.id().unescaped().to_owned(),
        ));
        Box::pin(async { Ok(Entities::empty()) })
    }
}

/// The gated router, the runtime it runs on and the cookie of a session
/// signed in on it, built once.
struct Fixture {
    rt: tokio::runtime::Runtime,
    app: Router,
    cookie: String,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let clock = MockClock::at_reference();
    let validator = AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .build()
    .session_validator();
    let store = Arc::new(PolicyStore::from_text(POLICY, SCHEMA).expect("the policy parses"));
    let gates = AuthzGates::new(store, Arc::new(Recording), None, validator, "App")
        .expect("the policy does not read `context`");
    let sessions = Sessions::without_registry_insecure(
        MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        test_signing_key(42),
        UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false);
    let routes: Router<Stacked<SessionOnly>> = Router::new().route(
        "/login",
        post(|session: AuthSession| async move {
            session
                .set_authenticated(
                    UserId::new(&SystemRng),
                    TenantId::new(&SystemRng),
                    MockClock::reference_time(),
                )
                .await;
            StatusCode::NO_CONTENT
        }),
    );
    let routes = axess_core::route_gate!(routes, "/doc/{id}",
        get(|| async { "ok" }) => require_authz!(gates, "View", "Doc:{id}"),
    );
    let stack = AuthStack::new((), test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions, SessionPrincipals::session())
        .expect("the fixture's session settings stand");
    let app = stack
        .edge(routes)
        .serve()
        .into_test_router(SocketAddr::from(([127, 0, 0, 1], 40_000)));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let login = Request::post("/login")
        .body(Body::empty())
        .expect("a valid request");
    let response = rt.block_on(app.clone().oneshot(login)).expect("infallible");
    assert_eq!(
        response.status(),
        StatusCode::NO_CONTENT,
        "the login answers"
    );
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .expect("the cookie is text")
        .split(';')
        .next()
        .expect("the cookie has a value")
        .to_owned();
    Fixture { rt, app, cookie }
});

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let fixture = &*FIXTURE;
    SEEN.lock().expect("not poisoned").clear();
    let encoded: String = data.iter().map(|b| format!("%{b:02X}")).collect();
    let request = Request::get(format!("/doc/{encoded}"))
        .header(header::COOKIE, &fixture.cookie)
        .body(Body::empty())
        .expect("a percent-encoded path is a valid target");
    let status = fixture
        .rt
        .block_on(fixture.app.clone().oneshot(request))
        .expect("infallible")
        .status();
    let seen = std::mem::take(&mut *SEEN.lock().expect("not poisoned"));
    match std::str::from_utf8(data) {
        Err(_) => {
            assert_eq!(status, StatusCode::FORBIDDEN, "{data:?}");
            assert!(seen.is_empty(), "{data:?}: {seen:?}");
        }
        Ok(value) => {
            assert_eq!(status, StatusCode::OK, "{value:?}");
            assert_eq!(
                seen,
                [("App::Doc".to_owned(), value.to_owned())],
                "{value:?}"
            );
        }
    }
});
