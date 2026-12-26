//! The gates axess decides on the session, `AuthGate::authenticated` and
//! `AuthGate::partial`, and the authorization gate `require_authz!` builds,
//! attached with `.gate(..)`, `route_gate!` and `gate_unchecked_path`.
//!
//! The gates and the macros are defined in `axess-core`; these tests reach
//! them through the `axess` facade's paths, the ones adopters use.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess::prelude::*;
#[cfg(feature = "authz")]
use axess::testing::AuthSessionTestExt;
use axess::{AuthGate, MemorySessionStore, Sessions};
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

fn session_layer(clock: &axess::testing::MockClock) -> Sessions<MemorySessionStore> {
    Sessions::without_registry_insecure(
        MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
        axess::testing::test_signing_key(42),
        axess::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false)
}

// ── AuthGate::authenticated and AuthGate::partial ───────────────────────────

#[tokio::test]
async fn the_authenticated_gate_answers_401_to_a_guest() {
    let clock = axess::testing::MockClock::at_reference();
    let app = serve_session_only(
        Router::new()
            .route("/protected", get(|| async { "secret" }))
            .gate(AuthGate::authenticated()),
        session_layer(&clock),
    );

    let response = app
        .oneshot(Request::get("/protected").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_authenticated_gate_with_a_redirect_answers_307() {
    let clock = axess::testing::MockClock::at_reference();
    let app = serve_session_only(
        Router::new()
            .route("/protected", get(|| async { "secret" }))
            .gate(AuthGate::authenticated().redirect_to("/login", "next")),
        session_layer(&clock),
    );

    let response = app
        .oneshot(Request::get("/protected").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(location.contains("/login"), "should redirect to /login");
    assert!(
        location.contains("next="),
        "should include next query param"
    );
}

#[tokio::test]
async fn the_redirect_names_the_parameter_it_was_given() {
    let clock = axess::testing::MockClock::at_reference();
    let app = serve_session_only(
        Router::new()
            .route("/protected", get(|| async { "secret" }))
            .gate(AuthGate::authenticated().redirect_to("/auth/login", "return_to")),
        session_layer(&clock),
    );

    let response = app
        .oneshot(Request::get("/protected").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        location.contains("return_to="),
        "should use custom redirect field name"
    );
}

#[tokio::test]
async fn the_partial_gate_answers_401_to_a_guest() {
    let clock = axess::testing::MockClock::at_reference();
    let app = serve_session_only(
        Router::new()
            .route("/mfa", get(|| async { "mfa page" }))
            .gate_routes(AuthGate::partial()),
        session_layer(&clock),
    );

    let response = app
        .oneshot(Request::get("/mfa").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ── require_authz! ──────────────────────────────────────────────────────────

#[cfg(feature = "authz")]
mod authz_tests {
    use super::*;
    use axess::authz::{AuthzGates, PolicyStore, RequestEntityProvider, ResourceTemplate};
    use axess::{ReadOnlySession, SessionOnly, Stacked, require_authz};
    use axess_core::authz::ProviderError;
    use axum::routing::MethodRouter;
    use axum::{Extension, http::Method};
    use cedar_policy::{Entities, Entity, EntityUid, RestrictedExpression};
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;

    /// A validator without a registry: the session record decides, which is
    /// all these tests exercise.
    fn session_validator(clock: &axess::testing::MockClock) -> axess::authn::SessionValidator {
        axess::authn::AuthnService::builder(
            axess::testing::MockIdentityStore::new().with_clock(clock.clone()),
            axess::testing::MockFactorStore::new(),
        )
        .with_clock(clock.clone())
        .build()
        .session_validator()
    }

    // The policy pins a single principal id; must match the v5-derived
    // hyphenated UUID that `axess::testing::user("alice")` produces, since
    // `UserId` is a Uuid newtype and the gate takes `principal.to_string()`
    // (hyphenated UUID) as the Cedar entity uid.
    fn policy_text() -> String {
        let alice = axess::testing::user("alice").to_string();
        format!(
            r#"
            permit (
                principal == App::User::"{alice}",
                action    == App::Action::"View",
                resource  == App::Doc::"doc-1"
            );
            permit (
                principal == App::User::"{alice}",
                action    == App::Action::"Manage",
                resource  == App::Platform::"global"
            );
            "#,
        )
    }

    const SCHEMA: &str = r#"{
        "App": {
            "entityTypes": {
                "User":   { "shape": { "type": "Record", "attributes": {} } },
                "Doc":    { "shape": { "type": "Record", "attributes": {} } },
                "Platform": { "shape": { "type": "Record", "attributes": {} } }
            },
            "actions": {
                "View": {
                    "appliesTo": {
                        "principalTypes": ["User"],
                        "resourceTypes":  ["Doc"]
                    }
                },
                "Manage": {
                    "appliesTo": {
                        "principalTypes": ["User"],
                        "resourceTypes":  ["Platform"]
                    }
                }
            }
        }
    }"#;

    fn policy_store() -> Arc<PolicyStore> {
        Arc::new(PolicyStore::from_text(&policy_text(), SCHEMA).expect("policy parse"))
    }

    /// A store whose policies permit nothing.
    fn deny_all() -> Arc<PolicyStore> {
        Arc::new(
            PolicyStore::from_text("forbid (principal, action, resource);", SCHEMA)
                .expect("policy parse"),
        )
    }

    /// Test entity provider; builds the entity set on each call.
    struct TestProvider;

    impl RequestEntityProvider for TestProvider {
        fn entities_for<'a>(
            &'a self,
            session: &'a ReadOnlySession,
            principal: &'a EntityUid,
            resource: &'a EntityUid,
            action: &'a EntityUid,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Entities, ProviderError>> + Send + 'a>,
        > {
            // Synthetic test fixture; doesn't read session/action; explicit
            // acknowledgment per the axess no-`_`-prefix convention.
            let _ = (session, action);
            let principal = principal.clone();
            let resource = resource.clone();
            Box::pin(async move {
                let user = Entity::new(
                    principal,
                    HashMap::<String, RestrictedExpression>::new(),
                    HashSet::new(),
                )
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))?;
                let res = Entity::new(resource, HashMap::new(), HashSet::new())
                    .map_err(|e| ProviderError::undecided(format!("{e:?}")))?;
                Entities::from_entities(vec![user, res], None)
                    .map_err(|e| ProviderError::undecided(format!("{e:?}")))
            })
        }
    }

    fn provider() -> Arc<dyn RequestEntityProvider> {
        Arc::new(TestProvider)
    }

    /// What the gates decide with, over `store`. The policies never read
    /// `context`, so no context provider is given.
    fn gates_over(clock: &axess::testing::MockClock, store: Arc<PolicyStore>) -> AuthzGates {
        AuthzGates::new(store, provider(), None, session_validator(clock), "App")
            .expect("the policies do not read `context`")
    }

    fn gates(clock: &axess::testing::MockClock) -> AuthzGates {
        gates_over(clock, policy_store())
    }

    /// One-step helper: log in via `/login`, then call the protected
    /// route reusing the session cookie.
    async fn call_protected(app: Router, path: &str) -> (StatusCode, Vec<u8>) {
        call_protected_with(app, Method::GET, path).await
    }

    /// Log in via `/login`, then send `method` to `path` with the session
    /// cookie.
    async fn call_protected_with(app: Router, method: Method, path: &str) -> (StatusCode, Vec<u8>) {
        let login_resp = app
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
        assert_eq!(login_resp.status(), StatusCode::NO_CONTENT, "login fixture");

        let cookie = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .expect("login should set cookie")
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let resp = app
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, body)
    }

    /// The login route of these tests, signing in `user_id`.
    fn sign_in(user_id: &'static str) -> MethodRouter<Stacked<SessionOnly>> {
        axum::routing::post(move |session: axess::AuthSession| async move {
            session
                .set_authenticated(
                    axess::testing::user(user_id),
                    axess::testing::tenant("t1"),
                    axess::testing::MockClock::reference_time(),
                )
                .await;
            StatusCode::NO_CONTENT
        })
    }

    fn build_app(clock: &axess::testing::MockClock, user_id: &'static str) -> Router {
        let gates = gates(clock);
        let routes: Router<Stacked<SessionOnly>> = Router::new()
            .route(
                "/admin",
                get(|| async { "admin body" }).gate(require_authz!(
                    gates,
                    "Manage",
                    "Platform:global"
                )),
            )
            .fallback(get(|| async { "fallback body" }).gate(require_authz!(
                gates,
                "Manage",
                "Platform:global"
            )))
            .route("/login", sign_in(user_id));
        let routes = axess::route_gate!(routes, "/docs/{id}",
            get(|| async { "doc body" }) => require_authz!(gates, "View", "Doc:{id}"),
        );
        serve_session_only(routes, session_layer(clock))
    }

    #[tokio::test]
    async fn require_authz_allows_when_cedar_permits() {
        let clock = axess::testing::MockClock::at_reference();
        let app = build_app(&clock, "alice");
        let (status, _) = call_protected(app, "/docs/doc-1").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "alice on doc-1 is permitted by the policy"
        );
    }

    #[tokio::test]
    async fn require_authz_denies_with_403_when_cedar_forbids() {
        let clock = axess::testing::MockClock::at_reference();
        let app = build_app(&clock, "alice");
        // Policy only permits doc-1; doc-2 should deny.
        let (status, _) = call_protected(app, "/docs/doc-2").await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "alice on doc-2 should be denied"
        );
    }

    #[tokio::test]
    async fn require_authz_denies_with_403_for_other_user() {
        let clock = axess::testing::MockClock::at_reference();
        let app = build_app(&clock, "bob");
        // Bob is not in the policy's permit; should deny even on doc-1.
        let (status, _) = call_protected(app, "/docs/doc-1").await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "bob on doc-1 should be denied (not in policy)"
        );
    }

    #[tokio::test]
    async fn require_authz_path_param_escape_does_not_decode_into_another_resource() {
        let clock = axess::testing::MockClock::at_reference();
        let app = build_app(&clock, "alice");
        // `doc-\u{31}` would parse as `doc-1` if the id were spliced into
        // UID text; as an opaque id it is a different, unpermitted resource.
        let (status, _) = call_protected(app, "/docs/doc-%5Cu%7B31%7D").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn require_authz_quote_in_path_param_is_denied_not_an_error() {
        let clock = axess::testing::MockClock::at_reference();
        let app = build_app(&clock, "alice");
        let (status, _) = call_protected(app, "/docs/x%22%20or%20%22").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn require_authz_returns_401_for_unauthenticated() {
        let clock = axess::testing::MockClock::at_reference();
        let app = build_app(&clock, "alice");
        // Skip the /login step → no session cookie → should 401.
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/docs/doc-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// A malformed path parameter does not tell an anonymous caller more
    /// than a well-formed one: not authenticated is 401 either way.
    #[tokio::test]
    async fn require_authz_answers_an_anonymous_caller_401_for_a_malformed_path_parameter() {
        let clock = axess::testing::MockClock::at_reference();
        let resp = build_app(&clock, "alice")
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/docs/%FF")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// Path parameters that are not UTF-8 once decoded cannot form the
    /// resource id: an authenticated caller is refused with 403, and the
    /// denial is in the audit trail.
    #[tokio::test]
    async fn require_authz_answers_an_authenticated_caller_403_for_a_malformed_path_parameter() {
        let clock = axess::testing::MockClock::at_reference();
        let capture = axess_testing::mock_tracing::TracingCapture::install();
        let (status, _) = call_protected(build_app(&clock, "alice"), "/docs/%FF").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let decisions: Vec<_> = capture
            .events()
            .into_iter()
            .filter(|e| e.target == "axess::authz::decision")
            .collect();
        assert_eq!(decisions.len(), 1, "one decision event: {decisions:?}");
        for needle in ["decision=deny", "reason=invalid_resource"] {
            assert!(
                decisions[0].message.contains(needle),
                "{needle} not in {}",
                decisions[0].message
            );
        }
    }

    /// The gate decides with the handle it was built from, and reads
    /// nothing of what it decides with from the request: another handle and
    /// its policy store, put into the request's extensions the way a gate
    /// once read an installation, do not reach it.
    #[tokio::test]
    async fn the_gate_decides_with_its_own_handle_when_another_handle_s_store_is_in_the_request() {
        let clock = axess::testing::MockClock::at_reference();
        let other = gates_over(&clock, deny_all());
        let routes: Router<Stacked<SessionOnly>> = Router::new()
            .route(
                "/admin",
                get(|| async { "admin body" }).gate(require_authz!(
                    gates(&clock),
                    "Manage",
                    "Platform:global"
                )),
            )
            .route("/login", sign_in("alice"))
            .layer(Extension(other.store().clone()))
            .layer(Extension(other.clone()));
        let app = serve_session_only(routes, session_layer(&clock));

        let (status, _) = call_protected(app, "/admin").await;
        assert_eq!(status, StatusCode::OK);
    }

    /// Two gates in one router, built from two handles over two stores,
    /// each decide with their own: the one whose store permits allows, the
    /// one whose store permits nothing denies, on the same session.
    #[tokio::test]
    async fn two_gates_from_two_handles_decide_independently() {
        let clock = axess::testing::MockClock::at_reference();
        let permitting = gates(&clock);
        let denying = gates_over(&clock, deny_all());
        let app = || {
            let routes: Router<Stacked<SessionOnly>> = Router::new()
                .route(
                    "/permitting",
                    get(|| async { "body" }).gate(require_authz!(
                        permitting,
                        "Manage",
                        "Platform:global"
                    )),
                )
                .route(
                    "/denying",
                    get(|| async { "body" }).gate(require_authz!(
                        denying,
                        "Manage",
                        "Platform:global"
                    )),
                )
                .route("/login", sign_in("alice"));
            serve_session_only(routes, session_layer(&clock))
        };

        assert_eq!(call_protected(app(), "/permitting").await.0, StatusCode::OK);
        assert_eq!(
            call_protected(app(), "/denying").await.0,
            StatusCode::FORBIDDEN
        );
    }

    /// A placeholder that comes from a `nest` prefix is attached by name
    /// with `gate_unchecked_path`. Under a prefix that lacks the name the
    /// request forms no resource: the gate answers 403, the audit trail
    /// records the denial with the principal and action as strings, and one
    /// error line names the route template and the parameter, for the
    /// operator to see, and never the path the client sent.
    #[tokio::test]
    async fn gate_unchecked_path_under_a_prefix_that_lacks_the_name_answers_an_audited_403() {
        let clock = axess::testing::MockClock::at_reference();
        let gates = gates(&clock);
        let reviewers: Router<Stacked<SessionOnly>> = Router::new().route(
            "/reviewers",
            get(|| async { "reviewers" })
                .gate_unchecked_path(require_authz!(gates, "View", "Doc:{id}")),
        );
        let routes: Router<Stacked<SessionOnly>> = Router::new()
            .nest("/docs/{doc}", reviewers)
            .route("/login", sign_in("alice"));
        let app = serve_session_only(routes, session_layer(&clock));

        let capture = axess_testing::mock_tracing::TracingCapture::install();
        let (status, _) = call_protected(app, "/docs/doc-1/reviewers").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let decisions: Vec<_> = capture
            .events()
            .into_iter()
            .filter(|e| e.target == "axess::authz::decision")
            .collect();
        assert_eq!(decisions.len(), 1, "one decision event: {decisions:?}");
        let event = &decisions[0].message;
        for needle in [
            "decision=deny",
            "reason=invalid_resource",
            &format!("principal={}", axess::testing::user("alice")),
            "action=View",
        ] {
            assert!(event.contains(needle), "{needle} not in {event}");
        }
        let errors: Vec<_> = capture
            .events()
            .into_iter()
            .filter(|e| e.level == axess_core::tracing::Level::ERROR)
            .collect();
        assert_eq!(errors.len(), 1, "one error line: {errors:?}");
        for needle in ["route=/docs/{doc}/reviewers", "parameter=id"] {
            assert!(
                errors[0].message.contains(needle),
                "{needle} not in {}",
                errors[0].message
            );
        }
        for event in capture.events() {
            assert!(!event.message.contains("/docs/doc-1"), "{event}");
        }
    }

    /// The purpose `gate_unchecked_path` exists for: under a `nest` prefix
    /// that holds the placeholder, the gate reads the prefix's parameter,
    /// as the route decoded it, and decides on that value: the document the
    /// policies permit is served, and another is refused.
    #[tokio::test]
    async fn gate_unchecked_path_under_a_prefix_that_holds_the_name_decides_on_its_value() {
        let clock = axess::testing::MockClock::at_reference();
        let app = || {
            let gates = gates(&clock);
            let reviewers: Router<Stacked<SessionOnly>> = Router::new().route(
                "/reviewers",
                get(|| async { "reviewers" })
                    .gate_unchecked_path(require_authz!(gates, "View", "Doc:{id}")),
            );
            let routes: Router<Stacked<SessionOnly>> = Router::new()
                .nest("/docs/{id}", reviewers)
                .route("/login", sign_in("alice"));
            serve_session_only(routes, session_layer(&clock))
        };

        let (status, body) = call_protected(app(), "/docs/doc-1/reviewers").await;
        assert_eq!(status, StatusCode::OK, "doc-1 is permitted");
        assert_eq!(body, b"reviewers");
        let (status, _) = call_protected(app(), "/docs/doc-2/reviewers").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "doc-2 is not");
    }

    /// The arms of `route_gate!` are merged into one method router, which
    /// keeps the last arm's 405 fallback: a method no arm routes meets the
    /// last arm's gates. Its authorization gate decides first, so one that
    /// denies answers 403 where one that admits lets the 405 through; and
    /// under an ungated last arm an anonymous caller gets the 405 with no
    /// gate, as on a route with none.
    #[tokio::test]
    async fn a_method_no_arm_routes_meets_the_gates_of_the_last_arm() {
        let clock = axess::testing::MockClock::at_reference();
        let app = |first: &AuthzGates, last: &AuthzGates| {
            let routes: Router<Stacked<SessionOnly>> =
                Router::new().route("/login", sign_in("alice"));
            let routes = axess::route_gate!(routes, "/docs/{id}",
                get(|| async { "read" }) => require_authz!(first, "View", "Doc:{id}"),
                axum::routing::post(|| async { "write" }) => require_authz!(last, "View", "Doc:{id}"),
            );
            serve_session_only(routes, session_layer(&clock))
        };
        let permitting = gates(&clock);
        let denying = gates_over(&clock, deny_all());

        let (status, _) =
            call_protected_with(app(&permitting, &denying), Method::PUT, "/docs/doc-1").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "the last arm's gate denies");
        let (status, _) =
            call_protected_with(app(&denying, &permitting), Method::PUT, "/docs/doc-1").await;
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "the last arm's gate admits; the first arm's is not asked"
        );

        let routes: Router<Stacked<SessionOnly>> = Router::new();
        let routes = axess::route_gate!(routes, "/docs/{id}",
            get(|| async { "read" }) => require_authz!(permitting, "View", "Doc:{id}"),
            axum::routing::post(|| async { "public" }),
        );
        let response = serve_session_only(routes, session_layer(&clock))
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/docs/doc-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    /// `route_gated` called by hand, as the macro's expansion calls it,
    /// with a path that lacks the placeholder of an arm's template, panics
    /// where the router is built, before any request.
    #[test]
    #[should_panic(expected = "names a path placeholder that the route `/docs` does not have")]
    fn a_hand_call_of_route_gated_whose_path_lacks_the_placeholder_panics_where_the_router_is_built()
     {
        let clock = axess::testing::MockClock::at_reference();
        let gates = gates(&clock);
        let arm = axess_core::__private::GatedArm::new(
            get(|| async { "doc body" }),
            require_authz!(gates, "View", "Doc:{id}"),
        );
        let _: Router<Stacked<SessionOnly>> =
            axess_core::__private::route_gated(Router::new(), "/docs", [arm]);
    }

    /// A limiter inside the authorization gate leaves the gate's template
    /// readable: `route_gated` still refuses a path without the placeholder
    /// where the router is built, and not with a 403 for every request.
    #[test]
    #[should_panic(expected = "names a path placeholder that the route `/docs` does not have")]
    fn a_gate_with_a_limiter_inside_keeps_its_placeholder_check_where_the_router_is_built() {
        let clock = axess::testing::MockClock::at_reference();
        let gates = gates(&clock);
        let limiter = axess::RateLimiter::by_user(
            axess::RateLimitConfig::builder()
                .clock(clock.clone())
                .build(),
        );
        let arm = axess_core::__private::GatedArm::new(
            get(|| async { "doc body" }),
            require_authz!(gates, "View", "Doc:{id}").then(limiter),
        );
        let _: Router<Stacked<SessionOnly>> =
            axess_core::__private::route_gated(Router::new(), "/docs", [arm]);
    }

    /// A placeholder template checked as a literal one in a `let`, where no
    /// compiler sees it, panics where the router is built.
    #[test]
    #[should_panic(expected = "ResourceTemplate<false> takes a template whose id is a literal")]
    fn a_placeholder_template_checked_as_a_literal_one_in_a_let_panics_where_the_router_is_built() {
        let clock = axess::testing::MockClock::at_reference();
        let template = ResourceTemplate::<false>::checked("Doc:{id}");
        let _: Router<Stacked<SessionOnly>> = Router::new().route(
            "/docs/{id}",
            get(|| async { "doc body" }).gate(gates(&clock).gate("View", template)),
        );
    }

    #[tokio::test]
    async fn require_authz_route_without_path_params_authorizes() {
        let clock = axess::testing::MockClock::at_reference();
        let (status, body) = call_protected(build_app(&clock, "alice"), "/admin").await;
        assert_eq!(status, StatusCode::OK, "body: {body:?}");
        let (status, _) = call_protected(build_app(&clock, "bob"), "/admin").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// The type comes from the template (`App::Doc`), and a path value that
    /// names another type is an id of that type, byte for byte: the
    /// policy decides on it, and denies, since it permits `doc-1` alone.
    #[tokio::test]
    async fn require_authz_path_value_is_an_id_of_the_templates_type() {
        let clock = axess::testing::MockClock::at_reference();
        for (path, value) in [
            ("/docs/Platform::global", "Platform::global"),
            (
                "/docs/App::Platform::%22global%22",
                r#"App::Platform::"global""#,
            ),
        ] {
            let capture = axess_testing::mock_tracing::TracingCapture::install();
            let (status, _) = call_protected(build_app(&clock, "alice"), path).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
            let decisions: Vec<_> = capture
                .events()
                .into_iter()
                .filter(|e| e.target == "axess::authz::decision")
                .collect();
            assert_eq!(
                decisions.len(),
                1,
                "one decision event for {path}: {decisions:?}"
            );
            let resource = EntityUid::from_type_name_and_id(
                "App::Doc".parse().unwrap(),
                cedar_policy::EntityId::new(value),
            );
            let event = &decisions[0].message;
            for needle in ["decision=deny", &format!("resource={resource}")] {
                assert!(event.contains(needle), "{needle} not in {event}");
            }
            assert!(!event.contains("reason="), "{event}");
        }
    }

    #[tokio::test]
    async fn require_authz_service_without_matched_route_params_authorizes() {
        let clock = axess::testing::MockClock::at_reference();
        // A fallback is reached without any matched-route parameters at
        // all; a gate with a literal id reads none and still evaluates.
        let (status, body) = call_protected(build_app(&clock, "alice"), "/nowhere").await;
        assert_eq!(status, StatusCode::OK, "body: {body:?}");
        let (status, _) = call_protected(build_app(&clock, "bob"), "/nowhere").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}
