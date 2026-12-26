//! What a `require_authz!` gate hands its context provider: the session,
//! read only; the request's method, URI and headers; the parameters of the
//! route it matched, as axum hands them to the handler's `Path`; and the
//! client address the stack's edge resolved. Nothing else of the request
//! reaches it.

#![cfg(all(feature = "memory", feature = "authz", feature = "testing"))]

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axess::authz::{
    AuthzGates, ContextRequest, PolicyStore, RequestContextProvider, RequestEntityProvider,
};
use axess::client_address::Source;
use axess::prelude::*;
use axess::testing::AuthSessionTestExt;
use axess::{MemorySessionStore, ReadOnlySession, SessionOnly, Sessions, Stacked, require_authz};
use axess_core::authz::ProviderError;
use axess_testing::mock_tracing::{CapturedEvent, TracingCapture};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::routing::{get, post};
use cedar_policy::{Context, Entities, Entity, EntityUid};
use tower::ServiceExt;
use tower::util::MapRequestLayer;

const SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User": { "shape": { "type": "Record", "attributes": {} } },
            "Doc":  { "shape": { "type": "Record", "attributes": {} } }
        },
        "actions": {
            "View": { "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Doc"] } }
        }
    }
}"#;

const POLICY: &str = "permit (principal, action, resource);";

/// The peer every request of these tests comes from.
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 40_000);

/// What the provider read of one request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    user: Option<String>,
    method: Method,
    path: String,
    region: Option<String>,
    id: Option<String>,
    other: Option<String>,
    address: Option<(IpAddr, Source)>,
}

/// A provider that records what it read and supplies an empty context.
#[derive(Default, Clone)]
struct Recording(Arc<Mutex<Vec<Seen>>>);

impl Recording {
    fn seen(&self) -> Vec<Seen> {
        self.0.lock().unwrap().clone()
    }
}

impl RequestContextProvider for Recording {
    fn context_for<'a>(
        &'a self,
        request: &'a ContextRequest<'_>,
    ) -> Pin<Box<dyn Future<Output = Result<Context, ProviderError>> + Send + 'a>> {
        Box::pin(async move {
            let seen = Seen {
                user: request
                    .session()
                    .user_id()
                    .await
                    .map(|user| user.to_string()),
                method: request.method().clone(),
                path: request.uri().path().to_owned(),
                region: request
                    .headers()
                    .get("x-region")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned),
                id: request.path_param("id").map(str::to_owned),
                other: request.path_param("other").map(str::to_owned),
                address: request
                    .address()
                    .map(|address| (address.ip(), address.source())),
            };
            self.0.lock().unwrap().push(seen);
            Ok(Context::empty())
        })
    }
}

/// The principal and the resource, with no attributes.
struct PrincipalAndResource;

impl RequestEntityProvider for PrincipalAndResource {
    fn entities_for<'a>(
        &'a self,
        _: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        _: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Entities, ProviderError>> + Send + 'a>> {
        let entities = [principal.clone(), resource.clone()]
            .map(|uid| Entity::new_no_attrs(uid, HashSet::new()));
        Box::pin(async move {
            Entities::from_entities(entities, None)
                .map_err(|e| ProviderError::undecided(e.to_string()))
        })
    }
}

fn sessions(clock: &axess::testing::MockClock) -> Sessions<MemorySessionStore> {
    Sessions::without_registry_insecure(
        MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        axess::testing::test_signing_key(42),
        axess::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_secure(false)
}

/// A gate whose resource is the route's `id` on `/docs/{id}`, and one whose
/// resource is a literal on `/catalogue`, both with `provider`; and the
/// literal's gate on two routes that hold `id` twice, one nested under
/// `/orgs/{id}` and `/pairs/{id}/docs/{id}`.
/// Signs `alice` in to tenant `t1`.
async fn login(session: axess::AuthSession) -> StatusCode {
    session
        .set_authenticated(
            axess::testing::user("alice"),
            axess::testing::tenant("t1"),
            axess::testing::MockClock::reference_time(),
        )
        .await;
    StatusCode::NO_CONTENT
}

/// The gates of these tests, on `clock`, with `provider`.
fn gates(provider: &Recording, clock: &axess::testing::MockClock) -> AuthzGates {
    let validator = axess::authn::AuthnService::builder(
        axess::testing::MockIdentityStore::new().with_clock(clock.clone()),
        axess::testing::MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .build()
    .session_validator();
    AuthzGates::new(
        Arc::new(PolicyStore::from_text(POLICY, SCHEMA).expect("policies")),
        Arc::new(PrincipalAndResource),
        Some(Arc::new(provider.clone())),
        validator,
        "App",
    )
    .expect("the handle accepts this setup")
}

fn app(provider: &Recording) -> Router {
    let clock = axess::testing::MockClock::at_reference();
    let gates = gates(provider, &clock);
    let routes: Router<Stacked<SessionOnly>> = Router::new()
        .route("/login", post(login))
        .route(
            "/catalogue",
            get(|| async { "catalogue" }).gate(require_authz!(gates, "View", "Doc:catalogue")),
        )
        .route(
            "/pairs/{id}/docs/{id}",
            get(|| async { "pair" }).gate(require_authz!(gates, "View", "Doc:catalogue")),
        )
        .nest(
            "/orgs/{id}",
            Router::new().route(
                "/docs/{id}",
                get(|| async { "org doc" }).gate(require_authz!(gates, "View", "Doc:catalogue")),
            ),
        );
    let routes = axess::route_gate!(routes, "/docs/{id}",
        get(|| async { "doc" }) => require_authz!(gates, "View", "Doc:{id}"),
    );
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions(&clock), axess::SessionPrincipals::session())
        .expect("the test's session settings stand");
    stack.edge(routes).serve().into_test_router(PEER)
}

/// Signs in, then sends `GET path` with an `X-Region` header; the status.
async fn signed_in_get(app: &Router, path: &str) -> StatusCode {
    let login = app
        .clone()
        .oneshot(Request::post("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::NO_CONTENT, "login fixture");
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    app.clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .header("x-region", "eu-north")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn a_context_provider_reads_the_session_the_request_and_the_edge_s_address() {
    let provider = Recording::default();
    let app = app(&provider);
    assert_eq!(signed_in_get(&app, "/docs/d%201").await, StatusCode::OK);
    assert_eq!(
        provider.seen(),
        [Seen {
            user: Some(axess::testing::user("alice").to_string()),
            method: Method::GET,
            path: "/docs/d%201".to_owned(),
            region: Some("eu-north".to_owned()),
            id: Some("d 1".to_owned()),
            other: None,
            address: Some((PEER.ip(), Source::Peer)),
        }],
        "the route's parameter as the handler's Path gets it, percent-decoded; a name the \
         route does not hold is None"
    );
}

#[tokio::test]
async fn a_context_provider_on_a_route_without_parameters_reads_none() {
    let provider = Recording::default();
    let app = app(&provider);
    assert_eq!(signed_in_get(&app, "/catalogue").await, StatusCode::OK);
    let seen = provider.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].id, None);
    assert_eq!(seen[0].path, "/catalogue");
    assert_eq!(seen[0].address, Some((PEER.ip(), Source::Peer)));
}

/// A route nested under a prefix that names its parameter alike holds the
/// parameter twice, and so does a route that names it twice itself. A
/// handler may read either value (a map keeps the last, a tuple reads
/// both), so the provider reads none, as a gate whose resource names such
/// a parameter refuses the route: a provider that describes the first
/// value cannot describe another than the handler serves.
#[tokio::test]
async fn a_context_provider_reads_no_value_for_a_parameter_the_route_holds_twice() {
    for path in ["/orgs/readable/docs/victim", "/pairs/readable/docs/victim"] {
        let provider = Recording::default();
        let app = app(&provider);
        assert_eq!(signed_in_get(&app, path).await, StatusCode::OK, "{path}");
        let seen = provider.seen();
        assert_eq!(seen.len(), 1, "{path}: {seen:?}");
        assert_eq!(seen[0].id, None, "{path}");
    }
}

/// A provider is tested in a handler of the test's own, over the request
/// the handler is handed: the session, read only, and the head, its
/// matched parameters and the edge's address included.
#[tokio::test]
async fn a_context_provider_reads_a_request_a_test_builds_in_a_handler() {
    let provider = Recording::default();
    let in_handler = provider.clone();
    let routes: Router<Stacked<SessionOnly>> = Router::new().route("/login", post(login)).route(
        "/probe/{id}",
        get(
            move |session: axess::AuthSession, mut head: axum::http::request::Parts| {
                let provider = in_handler.clone();
                async move {
                    let request = ContextRequest::for_test(&session, &mut head);
                    provider.context_for(&request).await.expect("a context");
                    StatusCode::OK
                }
            },
        ),
    );
    let clock = axess::testing::MockClock::at_reference();
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions(&clock), axess::SessionPrincipals::session())
        .expect("the test's session settings stand");
    let app = stack.edge(routes).serve().into_test_router(PEER);
    assert_eq!(signed_in_get(&app, "/probe/p%201").await, StatusCode::OK);
    assert_eq!(
        provider.seen(),
        [Seen {
            user: Some(axess::testing::user("alice").to_string()),
            method: Method::GET,
            path: "/probe/p%201".to_owned(),
            region: Some("eu-north".to_owned()),
            id: Some("p 1".to_owned()),
            other: None,
            address: Some((PEER.ip(), Source::Peer)),
        }]
    );
}

/// `req` with its method, URI, headers and body, and none of its
/// extensions.
fn without_extensions(req: Request<Body>) -> Request<Body> {
    let (parts, body) = req.into_parts();
    let mut rebuilt = Request::new(body);
    *rebuilt.method_mut() = parts.method;
    *rebuilt.uri_mut() = parts.uri;
    *rebuilt.headers_mut() = parts.headers;
    rebuilt
}

/// The literal gate on `/catalogue` with `provider`, in sessions held to no
/// binding, behind a layer of the application's between the edge and the
/// session layer that rebuilds the request without its extensions: the
/// session layer admits the request, and the gate finds the session it
/// inserted, but the address the edge resolved is gone.
fn app_behind_a_dropping_layer(provider: &Recording) -> Router {
    let clock = axess::testing::MockClock::at_reference();
    let gates = gates(provider, &clock);
    let routes: Router<Stacked<SessionOnly>> = Router::new().route("/login", post(login)).route(
        "/catalogue",
        get(|| async { "catalogue" }).gate(require_authz!(gates, "View", "Doc:catalogue")),
    );
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions(&clock), axess::SessionPrincipals::session())
        .expect("the test's session settings stand")
        .layer(MapRequestLayer::new(without_extensions));
    stack.edge(routes).serve().into_test_router(PEER)
}

/// A provider that asks for the client address of a request the edge's
/// address did not reach reads none, and the request logs an error line
/// naming what was missed, as every other reader of that address does: a
/// provider whose context answers a rule from the address is never handed
/// a missing one in silence.
#[tokio::test]
async fn a_context_provider_without_the_edge_s_address_reads_none_with_an_error_line() {
    let provider = Recording::default();
    let app = app_behind_a_dropping_layer(&provider);
    let capture = TracingCapture::install();
    assert_eq!(signed_in_get(&app, "/catalogue").await, StatusCode::OK);
    let seen = provider.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].address, None);
    let errors: Vec<CapturedEvent> = capture
        .events()
        .into_iter()
        .filter(|e| e.level == axess_core::tracing::Level::ERROR)
        .collect();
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

/// A provider reads the method the request was sent with, so a context that
/// tells a write from a read is built from the request itself. The gate on
/// the method router wraps its 405, so it is asked for these methods too.
#[tokio::test]
async fn a_context_provider_reads_the_method_the_request_was_sent_with() {
    let provider = Recording::default();
    let app = app(&provider);
    let login = app
        .clone()
        .oneshot(Request::post("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::NO_CONTENT, "login fixture");
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    for method in [Method::POST, Method::DELETE] {
        let answered = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri("/catalogue")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            answered.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
    }
    let methods: Vec<Method> = provider
        .seen()
        .into_iter()
        .map(|seen| seen.method)
        .collect();
    assert_eq!(methods, [Method::POST, Method::DELETE]);
}
