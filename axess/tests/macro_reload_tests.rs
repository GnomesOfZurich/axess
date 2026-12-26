//! `require_authz!` and live policy reload: the gate must decide on the
//! policy set a reload put in force, with the wiring the examples show (one
//! `Arc<PolicyStore>` handed to both the gates handle and the store).
//!
//! The handle checks its context provider against the policies in force
//! when it is built, and holds its store against a reload that would bring
//! a read of `context` in afterwards. The last group holds the reload to
//! refusing such a set while a handle without a provider lives, so the gate
//! keeps deciding with the set in force, and the gate to deciding it with
//! the provider when one was given up front.

#![cfg(all(feature = "memory", feature = "authz", feature = "testing"))]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axess::authz::{AuthzGates, PolicyStore, RequestContextProvider, RequestEntityProvider};
use axess::testing::AuthSessionTestExt;
use axess::{MemorySessionStore, ReadOnlySession, SessionOnly, Sessions, Stacked};
use axess_core::authz::{
    AuthzEntityProvider, AuthzError, AuthzStore, ProviderError, make_entity_uid,
};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
    routing::get,
};
use cedar_policy::{Context, Entities, Entity, EntityUid, RestrictedExpression, Schema};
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
            "User": { "shape": { "type": "Record", "attributes": {} } },
            "Doc":  { "shape": { "type": "Record", "attributes": {} } }
        },
        "actions": {
            "View": {
                "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Doc"] }
            }
        }
    }
}"#;

const PERMIT_ALL: &str = "permit (principal, action, resource);";
const FORBID_VIEW: &str = r#"
    permit (principal, action, resource);
    forbid (principal, action == App::Action::"View", resource);
"#;

fn session_validator(clock: &axess::testing::MockClock) -> axess::authn::SessionValidator {
    axess::authn::AuthnService::builder(
        axess::testing::MockIdentityStore::new().with_clock(clock.clone()),
        axess::testing::MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .build()
    .session_validator()
}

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
            let build =
                |e: Result<Entity, _>| e.map_err(|e| ProviderError::undecided(format!("{e:?}")));
            Entities::from_entities(
                [
                    build(Entity::new(principal, HashMap::new(), HashSet::new()))?,
                    build(Entity::new(resource, HashMap::new(), HashSet::new()))?,
                ],
                None,
            )
            .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        })
    }
}

impl AuthzEntityProvider for Provider {
    type ResourceId = String;

    async fn entities_for(
        &self,
        _: &EntityUid,
        _: &String,
        _: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        Ok(Entities::empty())
    }

    async fn entities_for_tenant(
        &self,
        _: &EntityUid,
        _: Option<&str>,
        _: &String,
        _: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        Ok(Entities::empty())
    }

    fn resource_uid(&self, id: &String) -> Result<EntityUid, AuthzError> {
        make_entity_uid("App", "Doc", id)
    }

    fn validate_schema(&self, _: &Schema) -> Result<(), AuthzError> {
        Ok(())
    }
}

/// The gates of a policy store that reads no `context`: no context
/// provider.
fn installed(ps: Arc<PolicyStore>, clock: &axess::testing::MockClock) -> AuthzGates {
    gates_with(ps, None, clock).expect("the policies in force read no `context`")
}

/// The gates of `ps`, with `context`, their validator on `clock`.
fn gates_with(
    ps: Arc<PolicyStore>,
    context: Option<Arc<dyn RequestContextProvider>>,
    clock: &axess::testing::MockClock,
) -> Result<AuthzGates, AuthzError> {
    AuthzGates::new(
        ps,
        Arc::new(Provider),
        context,
        session_validator(clock),
        "App",
    )
}

fn router(gates: AuthzGates, clock: &axess::testing::MockClock) -> Router {
    let routes: Router<Stacked<SessionOnly>> = Router::new().route(
        "/login",
        axum::routing::post(|session: axess::AuthSession| async move {
            session
                .set_authenticated(
                    axess::testing::user("alice"),
                    axess::testing::tenant("t1"),
                    axess::testing::MockClock::reference_time(),
                )
                .await;
            StatusCode::NO_CONTENT
        }),
    );
    let routes = axess::route_gate!(routes, "/doc/{id}",
        get(|| async { "ok" }) => require_authz!(gates, "View", "Doc:{id}"),
    );
    serve_session_only(
        routes,
        Sessions::without_registry_insecure(
            MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
            axess::testing::test_signing_key(42),
            axess::session::UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_ttl(std::time::Duration::from_secs(3600))
        .with_secure(false),
    )
}

async fn login_cookie(app: &Router) -> String {
    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::NO_CONTENT, "login fixture");
    login
        .headers()
        .get(header::SET_COOKIE)
        .expect("cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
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

#[tokio::test]
async fn a_reload_to_a_forbid_reaches_the_gate_with_the_shared_policy_store() {
    let ps = Arc::new(PolicyStore::from_text(PERMIT_ALL, SCHEMA).unwrap());
    let authz = AuthzStore::try_new(ps.clone(), Arc::new(Provider), "App").unwrap();
    let clock = axess::testing::MockClock::at_reference();
    let app = router(installed(ps, &clock), &clock);
    let cookie = login_cookie(&app).await;
    assert_eq!(status(&app, &cookie, "/doc/1").await, StatusCode::OK);

    authz.reload_policies(FORBID_VIEW, SCHEMA).await.unwrap();

    assert_eq!(status(&app, &cookie, "/doc/1").await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_second_reload_back_to_a_permit_reaches_the_gate() {
    let ps = Arc::new(PolicyStore::from_text(PERMIT_ALL, SCHEMA).unwrap());
    let authz = AuthzStore::try_new(ps.clone(), Arc::new(Provider), "App").unwrap();
    let clock = axess::testing::MockClock::at_reference();
    let app = router(installed(ps.clone(), &clock), &clock);
    let cookie = login_cookie(&app).await;

    authz.reload_policies(FORBID_VIEW, SCHEMA).await.unwrap();
    assert_eq!(status(&app, &cookie, "/doc/1").await, StatusCode::FORBIDDEN);
    let back = authz.reload_policies(PERMIT_ALL, SCHEMA).await.unwrap();

    assert_eq!(status(&app, &cookie, "/doc/1").await, StatusCode::OK);
    assert_eq!(authz.policy_digest().as_deref(), Some(back.digest.as_str()));
    assert_eq!(ps.digest(), back.digest);
}

#[tokio::test]
async fn the_shared_policy_store_reports_the_reloaded_digest_and_schema() {
    let ps = Arc::new(PolicyStore::from_text(PERMIT_ALL, SCHEMA).unwrap());
    let original = ps.original_digest().to_string();
    let authz = AuthzStore::try_new(ps.clone(), Arc::new(Provider), "App").unwrap();

    let reloaded = authz.reload_policies(FORBID_VIEW, SCHEMA).await.unwrap();

    assert_eq!(ps.digest(), reloaded.digest);
    assert_ne!(ps.digest(), original);
    assert_eq!(ps.original_digest(), original);
    assert_eq!(
        ps.schema().action_entities().unwrap().iter().count(),
        PolicyStore::from_text(FORBID_VIEW, SCHEMA)
            .unwrap()
            .original_schema()
            .action_entities()
            .unwrap()
            .iter()
            .count()
    );
}

#[tokio::test]
async fn a_policy_store_behind_the_trait_reports_the_reloaded_schema() {
    use axess::authz::PolicyEvaluator;
    const WIDER: &str = r#"{
        "App": {
            "entityTypes": {
                "User": { "shape": { "type": "Record", "attributes": {} } },
                "Doc":  { "shape": { "type": "Record", "attributes": {} } }
            },
            "actions": {
                "View": { "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Doc"] } },
                "Edit": { "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Doc"] } }
            }
        }
    }"#;
    let ps = Arc::new(PolicyStore::from_text(PERMIT_ALL, SCHEMA).unwrap());
    let evaluator: Arc<dyn PolicyEvaluator> = ps.clone();
    let authz = AuthzStore::try_new(ps, Arc::new(Provider), "App").unwrap();
    let before = evaluator
        .schema()
        .unwrap()
        .action_entities()
        .unwrap()
        .iter()
        .count();

    authz.reload_policies(PERMIT_ALL, WIDER).await.unwrap();

    let after = evaluator
        .schema()
        .unwrap()
        .action_entities()
        .unwrap()
        .iter()
        .count();
    assert_eq!((before, after), (1, 2));
}

/// The schema of the group below: `View` takes an optional `mfa_verified`.
const CONTEXT_SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User": { "shape": { "type": "Record", "attributes": {} } },
            "Doc":  { "shape": { "type": "Record", "attributes": {} } }
        },
        "actions": {
            "View": {
                "appliesTo": {
                    "principalTypes": ["User"],
                    "resourceTypes": ["Doc"],
                    "context": {
                        "type": "Record",
                        "attributes": {
                            "mfa_verified": { "type": "Boolean", "required": false }
                        }
                    }
                }
            }
        }
    }
}"#;

/// A forbid that guards an optional attribute. On an empty context the
/// guard is false, the forbid matches nothing and the permit allows: the
/// set a gate must never decide without its context.
const OPTIONAL_GUARD: &str = r#"
    permit (principal, action, resource);
    forbid (principal, action, resource)
        when { context has mfa_verified && !context.mfa_verified };
"#;

/// Reports a fixed MFA status.
struct Mfa(bool);

impl RequestContextProvider for Mfa {
    fn context_for<'a>(
        &'a self,
        _: &'a axess::authz::ContextRequest<'_>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Context, ProviderError>> + Send + 'a>,
    > {
        let mfa = self.0;
        Box::pin(async move {
            Context::from_pairs([(
                "mfa_verified".to_string(),
                RestrictedExpression::new_bool(mfa),
            )])
            .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        })
    }
}

/// The path a reload takes to the gate: `AuthzStore::reload_policies` builds
/// the new set and the `PolicyStore` the gates handle also holds adopts it.
/// The handle was built, and accepted without a provider, while the
/// policies read nothing; the reloaded set reads `context`, which a gate
/// without a provider would decide on an empty context. The reload is
/// refused while the handle lives, and the gate goes on deciding with the
/// set in force.
#[tokio::test]
async fn a_reload_that_begins_to_read_context_is_refused_while_a_handle_without_a_provider_lives() {
    let ps = Arc::new(PolicyStore::from_text(FORBID_VIEW, CONTEXT_SCHEMA).unwrap());
    let authz = AuthzStore::try_new(ps.clone(), Arc::new(Provider), "App").unwrap();
    let clock = axess::testing::MockClock::at_reference();
    let app = router(installed(ps.clone(), &clock), &clock);
    let cookie = login_cookie(&app).await;
    assert_eq!(status(&app, &cookie, "/doc/1").await, StatusCode::FORBIDDEN);

    let refused = authz.reload_policies(OPTIONAL_GUARD, CONTEXT_SCHEMA).await;

    assert!(
        matches!(refused, Err(AuthzError::ContextProviderRequired)),
        "{:?}",
        refused.map(|reloaded| reloaded.digest)
    );
    assert!(
        !ps.mentions_context(),
        "the set in force reads no `context`"
    );
    assert_eq!(
        status(&app, &cookie, "/doc/1").await,
        StatusCode::FORBIDDEN,
        "the gate decides with the set in force"
    );

    authz
        .reload_policies(PERMIT_ALL, CONTEXT_SCHEMA)
        .await
        .expect("a set that reads no `context` is taken");
    assert_eq!(status(&app, &cookie, "/doc/1").await, StatusCode::OK);
}

/// A handle given a provider up front decides the reloaded set with it:
/// what an application that reloads policies is told to do.
#[tokio::test]
async fn a_reload_that_begins_to_read_context_is_decided_with_a_provider_given_up_front() {
    for (mfa, expected) in [(false, StatusCode::FORBIDDEN), (true, StatusCode::OK)] {
        let ps = Arc::new(PolicyStore::from_text(PERMIT_ALL, CONTEXT_SCHEMA).unwrap());
        let authz = AuthzStore::try_new(ps.clone(), Arc::new(Provider), "App").unwrap();
        let clock = axess::testing::MockClock::at_reference();
        let gates =
            gates_with(ps, Some(Arc::new(Mfa(mfa))), &clock).expect("a provider is never refused");
        let app = router(gates, &clock);
        let cookie = login_cookie(&app).await;
        assert_eq!(status(&app, &cookie, "/doc/1").await, StatusCode::OK);

        authz
            .reload_policies(OPTIONAL_GUARD, CONTEXT_SCHEMA)
            .await
            .unwrap();

        assert_eq!(status(&app, &cookie, "/doc/1").await, expected, "mfa {mfa}");
    }
}
