//! A `require_authz!` resource id is one path value, taken whole.
//!
//! The gate on `/doc/{id}` names the resource `Document:{id}`: the id is the
//! value of `id` as the route hands it to a handler, percent-decoded, with
//! every character it holds. The tenant a document belongs to is not in its
//! id: the entity provider loads it from where the document is stored, and
//! the policy compares it with the principal's.

#![cfg(all(feature = "memory", feature = "testing", feature = "authz"))]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess::authz::{AuthzGates, PolicyStore, RequestEntityProvider};
use axess::prelude::*;
use axess::testing::AuthSessionTestExt;
use axess::{
    AuthSession, MemorySessionStore, ReadOnlySession, SessionOnly, Sessions, Stacked, require_authz,
};
use axess_core::authz::ProviderError;
use axess_core::authz::audit::DECISION_TARGET;
use axess_testing::mock_tracing::{CapturedEvent, TracingCapture};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::{get, post};
use cedar_policy::{Entities, Entity, EntityId, EntityUid, RestrictedExpression};
use tower::ServiceExt;

const SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User": {
                "shape": { "type": "Record", "attributes": { "tenant": { "type": "String" } } }
            },
            "Document": {
                "shape": { "type": "Record", "attributes": { "tenant": { "type": "String" } } }
            }
        },
        "actions": {
            "ReadDocument": {
                "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Document"] }
            }
        }
    }
}"#;

/// Any document of the caller's tenant may be read.
const POLICY: &str = r#"
    permit (principal, action == App::Action::"ReadDocument", resource)
    when { resource.tenant == principal.tenant };
"#;

/// The label of the tenant a session signs in to.
const TENANT_A: &str = "tenant-a";
const TENANT_B: &str = "tenant-b";

/// Documents as an application stores them, each under its tenant, and the
/// resources the gate asked the provider about, in order.
struct Documents {
    stored: HashMap<String, String>,
    seen: Mutex<Vec<(String, String)>>,
}

impl Documents {
    /// `ids`, each stored under the tenant `label` names.
    fn under(label: &str, ids: &[&str]) -> Arc<Self> {
        let tenant = axess::testing::tenant(label).to_string();
        Arc::new(Self {
            stored: ids
                .iter()
                .map(|id| ((*id).to_owned(), tenant.clone()))
                .collect(),
            seen: Mutex::new(Vec::new()),
        })
    }

    /// The type and the id of every resource the provider was asked about.
    fn seen(&self) -> Vec<(String, String)> {
        self.seen.lock().unwrap().clone()
    }
}

/// The provider loads the principal with the session's tenant and the
/// document with the tenant it is stored under; a document stored nowhere
/// is refused by the provider, which the gate answers as a denial.
struct DocumentProvider(Arc<Documents>);

impl RequestEntityProvider for DocumentProvider {
    fn entities_for<'a>(
        &'a self,
        session: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        action: &'a EntityUid,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Entities, ProviderError>> + Send + 'a>,
    > {
        // The entity set does not depend on the action.
        let _ = action;
        Box::pin(async move {
            let id = resource.id().unescaped().to_owned();
            self.0
                .seen
                .lock()
                .unwrap()
                .push((resource.type_name().to_string(), id.clone()));
            let Some(owner) = self.0.stored.get(&id) else {
                return Err(ProviderError::deny("no document is stored under this id"));
            };
            let tenant = session
                .tenant_id()
                .await
                .ok_or_else(|| ProviderError::undecided("a gate admits a session with a tenant"))?
                .to_string();
            let user = entity(principal, &tenant)?;
            let document = entity(resource, owner)?;
            Entities::from_entities(vec![user, document], None)
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        })
    }
}

/// An entity with one attribute, its tenant.
fn entity(uid: &EntityUid, tenant: &str) -> Result<Entity, ProviderError> {
    let attributes = HashMap::from([(
        "tenant".to_owned(),
        RestrictedExpression::new_string(tenant.to_owned()),
    )]);
    Entity::new(uid.clone(), attributes, HashSet::new())
        .map_err(|e| ProviderError::undecided(format!("{e:?}")))
}

fn session_layer(clock: &axess::testing::MockClock) -> Sessions<MemorySessionStore> {
    Sessions::without_registry_insecure(
        MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        axess::testing::test_signing_key(42),
        axess::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false)
}

/// A validator without a registry: the session record decides.
fn validator(clock: &axess::testing::MockClock) -> axess::authn::SessionValidator {
    axess::authn::AuthnService::builder(
        axess::testing::MockIdentityStore::new().with_clock(clock.clone()),
        axess::testing::MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .build()
    .session_validator()
}

/// What the gates over `documents` decide with, on `clock`.
fn gates(clock: &axess::testing::MockClock, documents: &Arc<Documents>) -> AuthzGates {
    let store = Arc::new(PolicyStore::from_text(POLICY, SCHEMA).expect("the policy parses"));
    AuthzGates::new(
        store,
        Arc::new(DocumentProvider(Arc::clone(documents))),
        None,
        validator(clock),
        "App",
    )
    .expect("the policy does not read `context`")
}

/// The documents router on `clock`: `Document:{id}` on `/doc/{id}`, the
/// literal `Document:catalogue` on `/catalogue` and on `/x/{name}`, whose
/// parameter the gate does not name, and a login into the tenant `tenant`
/// names.
fn app(
    clock: &axess::testing::MockClock,
    documents: &Arc<Documents>,
    tenant: &'static str,
) -> Router {
    let gates = gates(clock, documents);
    let routes: Router<Stacked<SessionOnly>> = Router::new()
        .route(
            "/catalogue",
            get(|| async { "catalogue" }).gate(require_authz!(
                gates,
                "ReadDocument",
                "Document:catalogue"
            )),
        )
        .route(
            "/x/{name}",
            get(|| async { "catalogue" }).gate(require_authz!(
                gates,
                "ReadDocument",
                "Document:catalogue"
            )),
        );
    let routes = axess::route_gate!(routes, "/doc/{id}",
        get(|| async { "document" }) => require_authz!(gates, "ReadDocument", "Document:{id}"),
    );
    serve(routes, clock, tenant)
}

/// `routes` beside a login into the tenant `tenant` names, behind the
/// session layer on `clock`.
fn serve(
    routes: Router<Stacked<SessionOnly>>,
    clock: &axess::testing::MockClock,
    tenant: &'static str,
) -> Router {
    let routes = routes.route(
        "/login",
        post(move |session: AuthSession| async move {
            session
                .set_authenticated(
                    axess::testing::user("alice"),
                    axess::testing::tenant(tenant),
                    axess::testing::MockClock::reference_time(),
                )
                .await;
            StatusCode::NO_CONTENT
        }),
    );
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(session_layer(clock), axess::SessionPrincipals::session())
        .expect("the test's session settings stand");
    stack
        .edge(routes)
        .serve()
        .into_test_router(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)))
}

/// Sign in, then send `GET path` with the session's cookie.
async fn signed_in_get(app: Router, path: &str) -> StatusCode {
    let login = app
        .clone()
        .oneshot(Request::post("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::NO_CONTENT, "the login fixture");
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let request = Request::get(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    app.oneshot(request).await.unwrap().status()
}

/// Every byte of `value` percent-encoded, as a client sends a path segment
/// it does not want read.
fn percent_encoded(value: &str) -> String {
    value.bytes().map(|b| format!("%{b:02X}")).collect()
}

/// The decision events the capture holds.
fn decisions(capture: &TracingCapture) -> Vec<CapturedEvent> {
    capture
        .events()
        .into_iter()
        .filter(|e| e.target == DECISION_TARGET)
        .collect()
}

/// The resource field of a decision event on the document `id`.
fn resource_field(id: &str) -> String {
    let uid = EntityUid::from_type_name_and_id("App::Document".parse().unwrap(), EntityId::new(id));
    format!("resource={uid}")
}

/// A value holding `:`, `/`, a percent sign, or 300 characters of Latin,
/// CJK and emoji reaches the provider and the policy as the id, exactly as
/// the route decoded it, and the policy allows it.
#[tokio::test]
async fn a_path_value_reaches_the_policy_byte_for_byte() {
    let clock = axess::testing::MockClock::at_reference();
    let long = "a\u{6587}\u{1F980}".repeat(100);
    assert_eq!(long.chars().count(), 300);
    let cases = [
        ("/doc/doc:tpl:x".to_owned(), "doc:tpl:x"),
        ("/doc/a%2Fb".to_owned(), "a/b"),
        ("/doc/%252F".to_owned(), "%2F"),
        (format!("/doc/{}", percent_encoded(&long)), long.as_str()),
    ];
    let ids: Vec<&str> = cases.iter().map(|(_, id)| *id).collect();
    for (path, id) in &cases {
        let documents = Documents::under(TENANT_A, &ids);
        let capture = TracingCapture::install();
        let status = signed_in_get(app(&clock, &documents, TENANT_A), path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(
            documents.seen(),
            [("App::Document".to_owned(), (*id).to_owned())],
            "{path}"
        );
        let decisions = decisions(&capture);
        assert_eq!(decisions.len(), 1, "{path}: {decisions:?}");
        for needle in ["decision=allow", &resource_field(id)] {
            assert!(
                decisions[0].message.contains(needle),
                "{needle} not in {}",
                decisions[0].message
            );
        }
    }
}

/// A document stored under another tenant is refused by the policy's
/// comparison of the two tenants; the same id stored under the caller's
/// tenant is allowed; an id stored nowhere is refused by the provider.
#[tokio::test]
async fn a_document_is_scoped_by_the_tenant_it_is_stored_under() {
    let clock = axess::testing::MockClock::at_reference();
    let elsewhere = Documents::under(TENANT_B, &["d-1"]);
    let capture = TracingCapture::install();
    let status = signed_in_get(app(&clock, &elsewhere, TENANT_A), "/doc/d-1").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let refused = decisions(&capture);
    assert_eq!(refused.len(), 1, "{refused:?}");
    for needle in ["decision=deny", &resource_field("d-1")] {
        assert!(
            refused[0].message.contains(needle),
            "{needle} not in {}",
            refused[0].message
        );
    }
    assert!(
        !refused[0].message.contains("reason="),
        "{}",
        refused[0].message
    );
    drop(capture);

    let own = Documents::under(TENANT_A, &["d-1"]);
    assert_eq!(
        signed_in_get(app(&clock, &own, TENANT_A), "/doc/d-1").await,
        StatusCode::OK
    );

    let nowhere = Documents::under(TENANT_A, &[]);
    let capture = TracingCapture::install();
    let status = signed_in_get(app(&clock, &nowhere, TENANT_A), "/doc/d-1").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let refused = decisions(&capture);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(
        refused[0].message.contains("reason=entity_provider_denied"),
        "{}",
        refused[0].message
    );
}

/// Path parameters that are not UTF-8 once percent-decoded cannot form the
/// id: an authenticated caller is refused with 403 and the denial is in the
/// audit trail, and the provider is never asked.
#[tokio::test]
async fn a_path_value_that_is_not_utf8_is_refused_with_an_audited_403() {
    let clock = axess::testing::MockClock::at_reference();
    let documents = Documents::under(TENANT_A, &["d-1"]);
    let capture = TracingCapture::install();
    let status = signed_in_get(app(&clock, &documents, TENANT_A), "/doc/%FF").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let refused = decisions(&capture);
    assert_eq!(refused.len(), 1, "{refused:?}");
    for needle in ["decision=deny", "reason=invalid_resource"] {
        assert!(
            refused[0].message.contains(needle),
            "{needle} not in {}",
            refused[0].message
        );
    }
    assert!(documents.seen().is_empty());
}

/// An anonymous caller is answered 401 before the path is read, and a 401
/// is not an authorization decision.
#[tokio::test]
async fn an_anonymous_caller_is_answered_401_whatever_the_path() {
    let clock = axess::testing::MockClock::at_reference();
    let documents = Documents::under(TENANT_A, &["d-1"]);
    let capture = TracingCapture::install();
    let response = app(&clock, &documents, TENANT_A)
        .oneshot(Request::get("/doc/%FF").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(decisions(&capture).is_empty(), "{:?}", capture.events());
}

/// A gate whose id is a literal reads no path parameter: on a route whose
/// own parameter is not UTF-8 it decides on its literal id.
#[tokio::test]
async fn a_literal_id_gate_decides_whatever_the_route_parameters_hold() {
    let clock = axess::testing::MockClock::at_reference();
    let documents = Documents::under(TENANT_A, &["catalogue"]);
    let status = signed_in_get(app(&clock, &documents, TENANT_A), "/x/%FF").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        documents.seen(),
        [("App::Document".to_owned(), "catalogue".to_owned())]
    );
}

/// One router holds the one-parameter gate and a literal-id gate of the
/// same type. A stored id that holds colons, as an application's system
/// documents do, reaches the policy whole beside the literal, and is
/// allowed for a caller of its tenant.
#[tokio::test]
async fn an_id_with_colons_beside_a_literal_id_of_the_same_type_is_allowed() {
    let clock = axess::testing::MockClock::at_reference();
    let documents = Documents::under(TENANT_A, &["doc:tpl:catalogue", "catalogue"]);
    let router = app(&clock, &documents, TENANT_A);
    assert_eq!(
        signed_in_get(router.clone(), "/doc/doc:tpl:catalogue").await,
        StatusCode::OK
    );
    assert_eq!(signed_in_get(router, "/catalogue").await, StatusCode::OK);
    assert_eq!(
        documents.seen(),
        [
            ("App::Document".to_owned(), "doc:tpl:catalogue".to_owned()),
            ("App::Document".to_owned(), "catalogue".to_owned()),
        ]
    );
}

/// A route nested under a prefix that names its parameter alike holds the
/// parameter twice, and so does a route that names it twice itself. A
/// handler may read either value (a map keeps the last, a tuple reads
/// both), so no one value is the id: an authenticated caller is refused
/// with 403, an audited denial and an error naming the route and the
/// parameter, and the provider is never asked. An id the caller may read
/// cannot carry a request for another tenant's document.
#[tokio::test]
async fn a_parameter_the_route_holds_twice_is_refused_with_an_audited_403() {
    let clock = axess::testing::MockClock::at_reference();
    let documents = Arc::new(Documents {
        stored: HashMap::from([
            (
                "readable".to_owned(),
                axess::testing::tenant(TENANT_A).to_string(),
            ),
            (
                "victim".to_owned(),
                axess::testing::tenant(TENANT_B).to_string(),
            ),
        ]),
        seen: Mutex::new(Vec::new()),
    });
    let gates = gates(&clock, &documents);
    let nested: Router<Stacked<SessionOnly>> = axess::route_gate!(Router::new(), "/docs/{id}",
        get(|| async { "document" }) => require_authz!(gates, "ReadDocument", "Document:{id}"),
    );
    let routes: Router<Stacked<SessionOnly>> = Router::new().nest("/orgs/{id}", nested);
    let routes = axess::route_gate!(routes, "/pairs/{id}/docs/{id}",
        get(|| async { "document" }) => require_authz!(gates, "ReadDocument", "Document:{id}"),
    );
    let router = serve(routes, &clock, TENANT_A);
    for (path, route) in [
        ("/orgs/readable/docs/victim", "route=/orgs/{id}/docs/{id}"),
        ("/pairs/readable/docs/victim", "route=/pairs/{id}/docs/{id}"),
    ] {
        let capture = TracingCapture::install();
        let status = signed_in_get(router.clone(), path).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        let refused = decisions(&capture);
        assert_eq!(refused.len(), 1, "{path}: {refused:?}");
        for needle in ["decision=deny", "reason=invalid_resource"] {
            assert!(
                refused[0].message.contains(needle),
                "{path}: {needle} not in {}",
                refused[0].message
            );
        }
        let errors: Vec<_> = capture
            .events()
            .into_iter()
            .filter(|e| e.level == axess_core::tracing::Level::ERROR)
            .collect();
        assert_eq!(errors.len(), 1, "{path}: {errors:?}");
        for needle in [route, "parameter=id"] {
            assert!(
                errors[0].message.contains(needle),
                "{path}: {needle} not in {}",
                errors[0].message
            );
        }
        assert!(documents.seen().is_empty(), "{path}");
    }
}

/// The lines the gate logs when it refuses name the route the request
/// matched, as registered, and never the path the client sent: a path can
/// carry a credential. Each refusal is read on its own: a document stored
/// nowhere, which the provider refuses, and a value that is not UTF-8.
#[tokio::test]
async fn the_gates_refusal_lines_name_the_route_template_and_not_the_path() {
    let clock = axess::testing::MockClock::at_reference();
    let documents = Documents::under(TENANT_A, &[]);
    for path in ["/doc/marker-5e1d", "/doc/%FF"] {
        let capture = TracingCapture::install();
        let status = signed_in_get(app(&clock, &documents, TENANT_A), path).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        let gate_lines: Vec<_> = capture
            .events()
            .into_iter()
            .filter(|e| e.target == "axess_core::authz::gate")
            .collect();
        assert_eq!(gate_lines.len(), 1, "{path}: {gate_lines:?}");
        assert!(
            gate_lines[0].message.contains("route=/doc/{id}"),
            "{path}: {}",
            gate_lines[0]
        );
        for event in capture.events() {
            assert!(!event.message.contains(path), "{event}");
        }
    }
}
