//! Where a gate stands, and what the hooks it reaches are given.
//!
//! A gate on one method's handler (`post(create.gate(manage))`) wraps that
//! handler alone, as 0.20's `post(create.layer(manage))` did, and a gate on a
//! method router (`get(list).gate(view)`) wraps its methods and its 405
//! fallback, as the method router's `layer` did: each case answers the same
//! on the gates and on the same shape written with tower layers. A gate
//! whose resource id is a path placeholder is the exception: `route_gate!`
//! puts it on the method router, around the 405 fallback that 0.20's
//! `post(approve.layer(gate))` left outside it. And an
//! authorization gate in the guarded slot, before CSRF, hands its entity
//! provider and the cache decorator over it the session read only.

#![cfg(all(feature = "testing", feature = "authz"))]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess::authz::{AuthzGates, PolicyStore, RequestEntityProvider};
use axess::prelude::*;
use axess::testing::MockClock;
use axess::{
    AuthSession, Guarded, MemorySessionStore, ReadOnlySession, SessionOnly, Sessions, Stacked,
    require_authz,
};
use axess_core::authz::ProviderError;
use axess_core::authz::cache::EntityCache;
use axum::Router;
use axum::body::Body;
use axum::extract::Path;
use axum::handler::Handler;
use axum::http::{Method, Request, StatusCode, header};
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use cedar_policy::{Entities, Entity, EntityUid};
use tower::ServiceExt;

const SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User":  { "shape": { "type": "Record", "attributes": {} } },
            "Items": { "shape": { "type": "Record", "attributes": {} } }
        },
        "actions": {
            "View":   { "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Items"] } },
            "Manage": { "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Items"] } }
        }
    }
}"#;

/// The caller who holds `View` and not `Manage`, and one who holds neither.
const VIEWER: &str = "viewer";
const STRANGER: &str = "stranger";

fn policy() -> String {
    let viewer = axess::testing::user(VIEWER).to_string();
    format!(
        r#"permit (principal == App::User::"{viewer}", action == App::Action::"View", resource);"#
    )
}

/// The principal and the resource, with no attributes. Records the tenant
/// the cache decorator's discriminator was given to read, through the
/// session it is handed read only.
#[derive(Default)]
struct Provider {
    tenants: Arc<Mutex<Vec<Option<String>>>>,
}

impl RequestEntityProvider for Provider {
    fn entities_for<'a>(
        &'a self,
        session: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        action: &'a EntityUid,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Entities, ProviderError>> + Send + 'a>,
    > {
        // The entity set names only the two uids it is given.
        let _ = (session, action);
        let build = |uid: &EntityUid| {
            Entity::new(uid.clone(), HashMap::new(), HashSet::new())
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        };
        let entities = build(principal).and_then(|user| {
            let items = build(resource)?;
            Entities::from_entities([user, items], None)
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        });
        Box::pin(async move { entities })
    }

    fn cache_discriminator<'a>(
        &'a self,
        session: &'a ReadOnlySession,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + 'a>> {
        Box::pin(async move {
            let tenant = session.tenant_id().await.map(|tenant| tenant.to_string());
            self.tenants.lock().expect("not poisoned").push(tenant);
            None
        })
    }
}

fn gates(provider: Arc<dyn RequestEntityProvider>, clock: &MockClock) -> AuthzGates {
    let validator = axess::authn::AuthnService::builder(
        axess::testing::MockIdentityStore::new().with_clock(clock.clone()),
        axess::testing::MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .build()
    .session_validator();
    let store = PolicyStore::from_text(&policy(), SCHEMA).expect("the policy parses");
    AuthzGates::new(Arc::new(store), provider, None, validator, "App")
        .expect("the policy does not read `context`")
}

/// Sessions over `store`, so a cookie one router sets is read by another.
fn sessions(store: &MemorySessionStore, clock: &MockClock) -> Sessions<MemorySessionStore> {
    Sessions::without_registry_insecure(
        store.clone(),
        axess::testing::test_signing_key(42),
        axess::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false)
}

fn peer() -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], 40_000))
}

/// The sign-in of the caller the path names, outside CSRF.
fn sign_in_router(store: &MemorySessionStore, clock: &MockClock) -> Router {
    use axess::testing::AuthSessionTestExt;
    let routes: Router<Stacked<SessionOnly>> = Router::new().route(
        "/login/{user}",
        get(
            |Path(user): Path<String>, session: AuthSession| async move {
                session
                    .set_authenticated(
                        axess::testing::user(&user),
                        axess::testing::tenant("acme"),
                        axess::testing::MockClock::reference_time(),
                    )
                    .await;
                StatusCode::NO_CONTENT
            },
        ),
    );
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions(store, clock), axess::SessionPrincipals::session())
        .expect("the test's session settings stand");
    stack.edge(routes).serve().into_test_router(peer())
}

/// The session cookie of `user`, signed in over `store`.
async fn cookie_of(store: &MemorySessionStore, user: &str, clock: &MockClock) -> String {
    let response = sign_in_router(store, clock)
        .oneshot(
            Request::get(format!("/login/{user}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// `routes` inside CSRF, with the test presenter, and sessions over `store`.
fn guarded(
    routes: Router<Stacked<Guarded>>,
    store: &MemorySessionStore,
    clock: &MockClock,
) -> Router {
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .guarded(routes)
        .csrf_with_test_presenter(axess::testing::test_csrf())
        .sessions(sessions(store, clock), axess::SessionPrincipals::session())
        .expect("the test's settings stand");
    stack.edge(routes).serve().into_test_router(peer())
}

async fn list() -> &'static str {
    "list"
}

async fn create() -> &'static str {
    "created"
}

/// The routes, gated with `.gate(..)`.
fn on_gates(store: &MemorySessionStore, clock: &MockClock) -> Router {
    let gates = gates(Arc::new(Provider::default()), clock);
    let view = require_authz!(gates, "View", "Items:all");
    let manage = require_authz!(gates, "Manage", "Items:all");
    let routes: Router<Stacked<Guarded>> = Router::new()
        .route(
            "/items",
            get(list).gate(view).post(create.gate(manage.clone())),
        )
        .route("/create-only", post(create.gate(manage)));
    let routes = axess::route_gate!(routes, "/items/{id}/approve",
        post(create) => require_authz!(gates, "View", "Items:{id}"),
    );
    guarded(routes, store, clock)
}

/// The grants of the caller a request names in `x-caller`, for the routes
/// written with tower layers.
fn grants(caller: &str) -> &'static [&'static str] {
    if caller == VIEWER { &["View"] } else { &[] }
}

/// A tower layer that answers as the gates do: 401 to a request that names
/// no caller, 403 to one whose caller lacks `grant`.
async fn needs(grant: &'static str, request: Request<Body>, next: Next) -> Response {
    let caller = request
        .headers()
        .get("x-caller")
        .and_then(|value| value.to_str().ok());
    match caller {
        None => StatusCode::UNAUTHORIZED.into_response(),
        Some(caller) if grants(caller).contains(&grant) => next.run(request).await,
        Some(_) => StatusCode::FORBIDDEN.into_response(),
    }
}

/// The routes in 0.20's shape: `get(list).layer(view).post(create.layer(manage))`,
/// and the placeholder gate on the handler, `post(create.layer(view))`.
fn on_layers(store: &MemorySessionStore, clock: &MockClock) -> Router {
    let view = from_fn(|request: Request<Body>, next: Next| needs("View", request, next));
    let manage = from_fn(|request: Request<Body>, next: Next| needs("Manage", request, next));
    let routes: Router<Stacked<Guarded>> = Router::new()
        .route(
            "/items",
            get(list)
                .layer(view.clone())
                .post(create.layer(manage.clone())),
        )
        .route("/create-only", post(create.layer(manage)))
        .route("/items/{id}/approve", post(create.layer(view)));
    guarded(routes, store, clock)
}

/// What `method` on `path` answers, for `caller` (`None`: anonymous), on
/// the gates and on the layers.
async fn answers(
    method: Method,
    path: &str,
    caller: Option<&str>,
    clock: &MockClock,
) -> (StatusCode, StatusCode) {
    let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
    let mut on_gates_request = Request::builder().method(method.clone()).uri(path);
    if let Some(caller) = caller {
        on_gates_request =
            on_gates_request.header(header::COOKIE, cookie_of(&store, caller, clock).await);
    }
    let gated = on_gates(&store, clock)
        .oneshot(on_gates_request.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status();

    let mut on_layers_request = Request::builder().method(method).uri(path);
    if let Some(caller) = caller {
        on_layers_request = on_layers_request.header("x-caller", caller);
    }
    let layered = on_layers(&store, clock)
        .oneshot(on_layers_request.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status();
    (gated, layered)
}

/// A caller who holds `View` and not `Manage`: the GET is allowed, the
/// POST's own gate refuses it, and a PUT reaches the 405 through the view
/// gate, which the POST's gate does not wrap.
#[tokio::test]
async fn a_viewer_gets_the_list_is_refused_the_post_and_gets_405_on_a_put() {
    let clock = MockClock::at_reference();
    for (method, expected) in [
        (Method::GET, StatusCode::OK),
        (Method::POST, StatusCode::FORBIDDEN),
        (Method::PUT, StatusCode::METHOD_NOT_ALLOWED),
    ] {
        assert_eq!(
            answers(method.clone(), "/items", Some(VIEWER), &clock).await,
            (expected, expected),
            "{method}"
        );
    }
}

/// The view gate, on the method router, wraps its 405 fallback: an
/// anonymous PUT is 401, and a caller without `View` is 403.
#[tokio::test]
async fn the_method_router_s_gate_wraps_its_405() {
    let clock = MockClock::at_reference();
    assert_eq!(
        answers(Method::PUT, "/items", None, &clock).await,
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        answers(Method::PUT, "/items", Some(STRANGER), &clock).await,
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN)
    );
}

#[tokio::test]
async fn an_anonymous_post_is_401() {
    let clock = MockClock::at_reference();
    assert_eq!(
        answers(Method::POST, "/items", None, &clock).await,
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
    );
}

/// A gate on a handler never wraps the method router's fallback: with the
/// POST's gate alone, an anonymous PUT is 405.
#[tokio::test]
async fn a_handler_gate_alone_leaves_the_405_ungated() {
    let clock = MockClock::at_reference();
    assert_eq!(
        answers(Method::PUT, "/create-only", None, &clock).await,
        (
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::METHOD_NOT_ALLOWED
        )
    );
}

/// A gate whose resource id is a path placeholder stands where
/// `route_gate!` puts it, on the method router and around its 405
/// fallback, where 0.20's gate on the handler stood inside it: a method the
/// path does not route meets the gate. An anonymous caller is 401, one the
/// policies deny is 403 with a decision event, and only one they permit
/// gets the 405, which 0.20 gave every caller.
#[tokio::test]
async fn a_placeholder_gate_meets_a_method_its_path_does_not_route() {
    let clock = MockClock::at_reference();
    let path = "/items/42/approve";
    assert_eq!(
        answers(Method::GET, path, None, &clock).await,
        (StatusCode::UNAUTHORIZED, StatusCode::METHOD_NOT_ALLOWED)
    );
    assert_eq!(
        answers(Method::GET, path, Some(VIEWER), &clock).await,
        (
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::METHOD_NOT_ALLOWED
        )
    );

    let capture = axess_testing::mock_tracing::TracingCapture::install();
    assert_eq!(
        answers(Method::GET, path, Some(STRANGER), &clock).await,
        (StatusCode::FORBIDDEN, StatusCode::METHOD_NOT_ALLOWED)
    );
    let decisions: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.target == "axess::authz::decision")
        .collect();
    assert_eq!(decisions.len(), 1, "one decision event: {decisions:?}");
    for needle in ["decision=deny", "View", "42"] {
        assert!(
            decisions[0].message.contains(needle),
            "{needle} not in {}",
            decisions[0].message
        );
    }
}

/// An authorization gate in the guarded slot, before CSRF, over the cache
/// decorator: the provider's discriminator reads the session's tenant
/// through the read-only session it is handed, and the gate decides.
#[tokio::test]
async fn a_slot_gate_over_the_entity_cache_decides_and_its_discriminator_reads_the_tenant() {
    let clock = MockClock::at_reference();
    let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
    let provider = Provider::default();
    let tenants = Arc::clone(&provider.tenants);
    let cached: Arc<dyn RequestEntityProvider> =
        Arc::new(EntityCache::new(provider).with_clock(Arc::new(clock.clone())));
    let gates = gates(cached, &clock);
    let routes: Router<Stacked<Guarded>> = Router::new().route("/items", get(list));
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .guarded(routes)
        .csrf_with_test_presenter(axess::testing::test_csrf())
        .gate(require_authz!(gates, "View", "Items:all"))
        .sessions(
            sessions(&store, &clock),
            axess::SessionPrincipals::session(),
        )
        .expect("the test's settings stand");
    let app = stack.edge(routes).serve().into_test_router(peer());

    let response = app
        .oneshot(
            Request::get("/items")
                .header(header::COOKIE, cookie_of(&store, VIEWER, &clock).await)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        tenants.lock().expect("not poisoned").as_slice(),
        [Some(axess::testing::tenant("acme").to_string())]
    );
}
