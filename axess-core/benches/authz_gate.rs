//! The `require_authz!` gate per request: the gate service against the
//! `from_fn` gate of 0.20.0 at 1, 8 and 32 tasks, on one route whose
//! resource id is a literal and on one whose id is its path parameter; the
//! gate on one method's handler against the same gate on the method router,
//! at 1, 8 and 32 tasks; and the gate service on 64 gate sites, each its own
//! route with its own gate, round-robin at 32 tasks against one of those
//! sites at 32 tasks.
//!
//! The 0.20.0 gate read every route's parameters into a map, cloned it with
//! the session's tenant and user beside them, and filled the template from
//! it after a check of every value for separators. The gate service reads
//! no parameter for a literal id and the one value it names for a
//! placeholder, so the two routes show what that read costs and saves.
//!
//! A gate on a handler is applied with the handler's own `layer`, which
//! axum calls on every request, where a method router's gate is applied
//! once per route: the handler route shows what that per-request call
//! costs against the router path.
//!
//! Every request carries the cookie of one signed-in session and passes its
//! gate, so the allow path is what is timed. The policies, the entity
//! provider and the session layer are the same for both gates.
//!
//! The one-site and the 64-site runs share one gates handle, whose clones
//! every site holds, so every counter it holds is touched by every request
//! in both runs. The runs differ in each site's own state alone, which the
//! one-site run puts under all 32 tasks at once. A gap between them is
//! contention on a site's own state; a counter that every site shares adds
//! the same cost to both runs and shows in neither gap.

use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;

use axess_core::authn::{AuthnService, SessionValidator, TenantId, UserId};
use axess_core::authz::{
    AuthzGates, PolicyStore, ProviderError, RequestEntityProvider, make_entity_uid,
};
use axess_core::axum::body::Body;
use axess_core::axum::http::{Request, StatusCode, header};
use axess_core::axum::routing::{get, post};
use axess_core::axum::{Extension, Router};
use axess_core::require_authz;
use axess_core::session::store::MemorySessionStore;
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::stack::prelude::*;
use axess_core::stack::{SessionOnly, Stacked};
use axess_core::testing::{AuthSessionTestExt, MockClock, MockFactorStore, MockIdentityStore};
use axess_core::{AuthSession, RateLimitConfig, RateLimiter, ReadOnlySession, SystemRng};
use cedar_policy::{Entities, Entity, EntityUid};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use tower::ServiceExt;

/// What the 0.20.0 gate read from the request on every request: the policy
/// store and the entity provider, which its installation layer put there.
#[derive(Clone)]
struct Installation0_20 {
    store: Arc<PolicyStore>,
    entities: Arc<dyn RequestEntityProvider>,
}

/// The gate `require_authz!` expanded to in 0.20.0, written out as it was
/// there less its compile-time template checks and the log lines and audit
/// events of its refusals, which no request here reaches: a `from_fn`
/// closure per site, which reads the route's parameters and the
/// installation from the request and builds the three names on every
/// request ([`build_uids_0_20`]). The closure runs as a gate of the routes'
/// level, which is axum's `from_fn_with_state` under a state of the
/// stack's, as the session is read under that state alone.
macro_rules! require_authz_from_fn {
    ($namespace:expr, $action:literal, $resource:literal, $validator:expr) => {{
        let validator = $validator;
        axess_core::stack::gate_fn(
            move |auth_session: axess_core::AuthSession,
                  req: axess_core::axum::extract::Request,
                  next: axess_core::axum::middleware::Next| {
                let validator = validator.clone();
                async move {
                    use axess_core::axum::response::IntoResponse;

                    if validator.enforce(&auth_session).await != Ok(true) {
                        return axess_core::axum::http::StatusCode::UNAUTHORIZED.into_response();
                    }
                    let (user_id, tenant_id) = match auth_session.snapshot().await {
                        Some(snapshot) => {
                            (snapshot.user_id.to_string(), snapshot.tenant_id.to_string())
                        }
                        None => {
                            return axess_core::axum::http::StatusCode::UNAUTHORIZED
                                .into_response();
                        }
                    };

                    let (mut req_parts, req_body) = req.into_parts();
                    let path_params = match path_params_0_20(&mut req_parts).await {
                        Some(p) => p,
                        None => {
                            return axess_core::axum::http::StatusCode::BAD_REQUEST.into_response();
                        }
                    };
                    let req = axess_core::axum::extract::Request::from_parts(req_parts, req_body);

                    let installation = match req.extensions().get::<Installation0_20>() {
                        Some(i) => i.clone(),
                        None => {
                            return axess_core::axum::http::StatusCode::INTERNAL_SERVER_ERROR
                                .into_response();
                        }
                    };
                    let store = &installation.store;

                    let Some((principal, action_uid_parsed, resource)) = build_uids_0_20(
                        $namespace,
                        $action,
                        $resource,
                        &path_params,
                        &user_id,
                        &tenant_id,
                    ) else {
                        return axess_core::axum::http::StatusCode::INTERNAL_SERVER_ERROR
                            .into_response();
                    };

                    let read: &ReadOnlySession = &auth_session;
                    let Ok(entities) = installation
                        .entities
                        .shared_entities_for(read, &principal, &resource, &action_uid_parsed)
                        .await
                    else {
                        return axess_core::authz::AuthzDenied.into_response();
                    };

                    // 0.20.0 asked the policies for a read of `context` on
                    // every request without a context provider.
                    if store.mentions_context() {
                        return axess_core::axum::http::StatusCode::INTERNAL_SERVER_ERROR
                            .into_response();
                    }
                    let context = cedar_policy::Context::empty();

                    let decision = axess_core::authz::PolicyEvaluator::is_authorized(
                        &**store,
                        &entities,
                        principal,
                        action_uid_parsed,
                        resource,
                        context,
                    );
                    match decision {
                        axess_core::authz::AuthzDecision::Allow => next.run(req).await,
                        axess_core::authz::AuthzDecision::Deny => {
                            axess_core::authz::AuthzDenied.into_response()
                        }
                    }
                }
            },
        )
    }};
}

/// The route's parameters as 0.20.0's gate read them on every request,
/// whatever its template: a map of every name to its decoded value, `None`
/// when one is not UTF-8.
async fn path_params_0_20(
    parts: &mut axess_core::axum::http::request::Parts,
) -> Option<HashMap<String, String>> {
    use axess_core::axum::extract::rejection::RawPathParamsRejection;
    use axess_core::axum::extract::{FromRequestParts, RawPathParams};
    match RawPathParams::from_request_parts(parts, &()).await {
        Ok(raw) => Some(
            raw.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        ),
        Err(RawPathParamsRejection::MissingPathParams(_)) => Some(HashMap::new()),
        Err(_) => None,
    }
}

/// The three names as 0.20.0's gate built them on every request: the
/// template split at its type, the parameter map cloned with the session's
/// tenant and user beside it, the template's placeholders looked up, every
/// value checked for a separator, and the id filled in from the map.
fn build_uids_0_20(
    namespace: &str,
    action: &str,
    template: &str,
    params: &HashMap<String, String>,
    user_id: &str,
    tenant_id: &str,
) -> Option<(EntityUid, EntityUid, EntityUid)> {
    let split = template.find(':')?;
    let (resource_type, id_template) = (&template[..split], &template[split + 1..]);
    if resource_type.contains(['{', '}']) {
        return None;
    }
    let path_placeholders = id_template
        .match_indices('{')
        .filter(|(at, _)| !id_template[at + 1..].starts_with('$'))
        .count();
    if path_placeholders > 1 {
        return None;
    }
    let mut values = params.clone();
    values.insert("$tenant".to_string(), tenant_id.to_string());
    values.insert("$user".to_string(), user_id.to_string());
    let names = placeholders_0_20(id_template)?;
    if names.iter().any(|name| !values.contains_key(*name)) {
        return None;
    }
    let separators: String = if names.len() < 2 {
        "/:".to_string()
    } else {
        id_template.split(['{', '}']).step_by(2).collect()
    };
    if names
        .iter()
        .any(|name| values[*name].chars().any(|c| separators.contains(c)))
    {
        return None;
    }
    let mut resource_id = id_template.to_string();
    for name in &names {
        resource_id = resource_id.replace(&format!("{{{name}}}"), &values[*name]);
    }
    let principal = make_entity_uid(namespace, "User", user_id).ok()?;
    let action = make_entity_uid(namespace, "Action", action).ok()?;
    let resource = make_entity_uid(namespace, resource_type, &resource_id).ok()?;
    Some((principal, action, resource))
}

/// The placeholder names of an id template, `None` when one is not closed
/// or two touch.
fn placeholders_0_20(id_template: &str) -> Option<Vec<&str>> {
    let mut names = Vec::new();
    let mut rest = id_template;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let close = after.find('}')?;
        names.push(&after[..close]);
        rest = &after[close + 1..];
        if rest.starts_with('{') {
            return None;
        }
    }
    Some(names)
}

/// Requests each task sends, one after another, per iteration.
const REQUESTS_PER_TASK: usize = 16;

/// Gate sites of the many-site router.
const SITES: usize = 64;

const POLICY: &str =
    r#"permit (principal, action == App::Action::"View", resource == App::Doc::"global");"#;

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

/// The principal and the resource, with no attributes.
struct Provider;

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
        let principal = principal.clone();
        let resource = resource.clone();
        Box::pin(async move {
            let user = Entity::new(principal, HashMap::new(), HashSet::new())
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))?;
            let doc = Entity::new(resource, HashMap::new(), HashSet::new())
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))?;
            Entities::from_entities(vec![user, doc], None)
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        })
    }
}

/// The policies over which both gates decide.
fn policies() -> Arc<PolicyStore> {
    Arc::new(PolicyStore::from_text(POLICY, SCHEMA).expect("the policy parses"))
}

/// What the gate service decides with: one handle every site holds.
fn gates(validator: &SessionValidator) -> AuthzGates {
    AuthzGates::new(
        policies(),
        Arc::new(Provider),
        None,
        validator.clone(),
        "App",
    )
    .expect("the policy does not read `context`")
}

/// What the 0.20.0 gate read from the request, as its installation layer
/// put it there.
fn installation_0_20() -> Extension<Installation0_20> {
    Extension(Installation0_20 {
        store: policies(),
        entities: Arc::new(Provider),
    })
}

fn session_layer(clock: &MockClock) -> Sessions<MemorySessionStore> {
    Sessions::without_registry_insecure(
        MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        axess_core::testing::test_signing_key(42),
        UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false)
}

/// A validator without a registry: the session record decides.
fn validator(clock: &MockClock) -> SessionValidator {
    AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .build()
    .session_validator()
}

/// `sites` routes, `/site/0` to `/site/{sites - 1}`, each behind its own
/// gate service, on the method router.
fn gate_service_sites(sites: usize, gates: &AuthzGates) -> Router<Stacked<SessionOnly>> {
    (0..sites).fold(Router::new(), |router, site| {
        router.route(
            &format!("/site/{site}"),
            get(|| async { "ok" }).gate(require_authz!(gates, "View", "Doc:global")),
        )
    })
}

/// `/site/0` behind the gate service on its one method's handler.
fn gate_service_handler(gates: &AuthzGates) -> Router<Stacked<SessionOnly>> {
    Router::new().route(
        "/site/0",
        get((|| async { "ok" }).gate(require_authz!(gates, "View", "Doc:global"))),
    )
}

/// The paths of the many-site router's first `sites` routes.
fn site_paths(sites: usize) -> Vec<String> {
    (0..sites).map(|site| format!("/site/{site}")).collect()
}

/// `/doc/{id}` behind the gate service, its resource the path value.
fn gate_service_parameter(gates: &AuthzGates) -> Router<Stacked<SessionOnly>> {
    axess_core::route_gate!(Router::new(), "/doc/{id}",
        get(|| async { "ok" }) => require_authz!(gates, "View", "Doc:{id}"),
    )
}

/// `/doc/{id}` behind the 0.20.0 gate.
fn from_fn_parameter(validator: &SessionValidator) -> Router<Stacked<SessionOnly>> {
    Router::new()
        .route(
            "/doc/{id}",
            get(|| async { "ok" }).gate(require_authz_from_fn!(
                "App",
                "View",
                "Doc:{id}",
                validator.clone()
            )),
        )
        .layer(installation_0_20())
}

/// The path of the parameter routes, whose value the policy permits.
const PARAMETER_PATH: &str = "/doc/global";

/// `/site/0` behind the 0.20.0 gate.
fn from_fn_site(validator: &SessionValidator) -> Router<Stacked<SessionOnly>> {
    Router::new()
        .route(
            "/site/0",
            get(|| async { "ok" }).gate(require_authz_from_fn!(
                "App",
                "View",
                "Doc:global",
                validator.clone()
            )),
        )
        .layer(installation_0_20())
}

/// One router and the cookie of a session signed in on it.
struct Fixture {
    app: Router,
    cookie: Arc<str>,
    paths: Arc<[String]>,
}

impl Fixture {
    fn new(
        rt: &tokio::runtime::Runtime,
        clock: &MockClock,
        gated: Router<Stacked<SessionOnly>>,
        paths: Vec<String>,
    ) -> Self {
        let gated = gated.route(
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
        let app = axess_core::testing::fixtures::serve_session_only(gated, session_layer(clock));
        let login = Request::post("/login")
            .body(Body::empty())
            .expect("a valid request");
        let Ok(response) = rt.block_on(app.clone().oneshot(login));
        assert_eq!(
            response.status(),
            StatusCode::NO_CONTENT,
            "the login answers"
        );
        let cookie: Arc<str> = response
            .headers()
            .get(header::SET_COOKIE)
            .expect("the login sets the session cookie")
            .to_str()
            .expect("the cookie is text")
            .split(';')
            .next()
            .expect("the cookie has a value")
            .into();
        let paths: Arc<[String]> = paths.into();
        let fixture = Self { app, cookie, paths };
        for path in fixture.paths.iter() {
            let status = rt.block_on(send(fixture.app.clone(), path, &fixture.cookie));
            assert_eq!(status, StatusCode::OK, "{path} lets the session through");
        }
        fixture
    }

    /// `tasks` tasks at once, each sending its requests in turn, round-robin
    /// over the first `sites` paths.
    async fn burst(&self, tasks: usize, sites: usize) {
        let handles: Vec<_> = (0..tasks)
            .map(|task| {
                let app = self.app.clone();
                let cookie = Arc::clone(&self.cookie);
                let paths = Arc::clone(&self.paths);
                tokio::spawn(async move {
                    for request in 0..REQUESTS_PER_TASK {
                        let path = &paths[(task * REQUESTS_PER_TASK + request) % sites];
                        black_box(send(app.clone(), path, &cookie).await);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.await.expect("a request task completes");
        }
    }
}

async fn send(app: Router, path: &str, cookie: &str) -> StatusCode {
    let request = Request::get(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("a valid request");
    let Ok(response) = app.oneshot(request).await;
    response.status()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .build()
        .expect("a runtime")
}

/// One gated route whose resource id is a literal: the gate service against
/// the `from_fn` gate.
fn bench_one_route(c: &mut Criterion) {
    let rt = runtime();
    let clock = MockClock::at_reference();
    let validator = validator(&clock);
    let service = Fixture::new(
        &rt,
        &clock,
        gate_service_sites(1, &gates(&validator)),
        site_paths(1),
    );
    let from_fn = Fixture::new(&rt, &clock, from_fn_site(&validator), site_paths(1));

    let mut group = c.benchmark_group("authz_gate_one_route");
    for tasks in [1, 8, 32] {
        group.throughput(Throughput::Elements((tasks * REQUESTS_PER_TASK) as u64));
        group.bench_with_input(BenchmarkId::new("gate_service", tasks), &tasks, |b, &n| {
            b.to_async(&rt).iter(|| service.burst(n, 1));
        });
        group.bench_with_input(BenchmarkId::new("from_fn_0_20", tasks), &tasks, |b, &n| {
            b.to_async(&rt).iter(|| from_fn.burst(n, 1));
        });
    }
    group.finish();
}

/// One gated route whose resource id is its path parameter: the gate
/// service against the `from_fn` gate.
fn bench_path_parameter(c: &mut Criterion) {
    let rt = runtime();
    let clock = MockClock::at_reference();
    let validator = validator(&clock);
    let paths = || vec![PARAMETER_PATH.to_owned()];
    let service = Fixture::new(
        &rt,
        &clock,
        gate_service_parameter(&gates(&validator)),
        paths(),
    );
    let from_fn = Fixture::new(&rt, &clock, from_fn_parameter(&validator), paths());

    let mut group = c.benchmark_group("authz_gate_path_parameter");
    for tasks in [1, 8, 32] {
        group.throughput(Throughput::Elements((tasks * REQUESTS_PER_TASK) as u64));
        group.bench_with_input(BenchmarkId::new("gate_service", tasks), &tasks, |b, &n| {
            b.to_async(&rt).iter(|| service.burst(n, 1));
        });
        group.bench_with_input(BenchmarkId::new("from_fn_0_20", tasks), &tasks, |b, &n| {
            b.to_async(&rt).iter(|| from_fn.burst(n, 1));
        });
    }
    group.finish();
}

/// One gated route whose resource id is a literal: the gate on its one
/// method's handler against the gate on the method router.
fn bench_handler_gate(c: &mut Criterion) {
    let rt = runtime();
    let clock = MockClock::at_reference();
    let gates = gates(&validator(&clock));
    let router = Fixture::new(&rt, &clock, gate_service_sites(1, &gates), site_paths(1));
    let handler = Fixture::new(&rt, &clock, gate_service_handler(&gates), site_paths(1));

    let mut group = c.benchmark_group("authz_gate_on_a_handler");
    for tasks in [1, 8, 32] {
        group.throughput(Throughput::Elements((tasks * REQUESTS_PER_TASK) as u64));
        group.bench_with_input(BenchmarkId::new("method_router", tasks), &tasks, |b, &n| {
            b.to_async(&rt).iter(|| router.burst(n, 1));
        });
        group.bench_with_input(BenchmarkId::new("handler", tasks), &tasks, |b, &n| {
            b.to_async(&rt).iter(|| handler.burst(n, 1));
        });
    }
    group.finish();
}

/// 64 gate sites round-robin against one of them, at 32 tasks.
fn bench_gate_sites(c: &mut Criterion) {
    let rt = runtime();
    let clock = MockClock::at_reference();
    let sites = Fixture::new(
        &rt,
        &clock,
        gate_service_sites(SITES, &gates(&validator(&clock))),
        site_paths(SITES),
    );

    let tasks = 32;
    let mut group = c.benchmark_group("authz_gate_sites_32_tasks");
    group.throughput(Throughput::Elements((tasks * REQUESTS_PER_TASK) as u64));
    group.bench_function("one_site", |b| {
        b.to_async(&rt).iter(|| sites.burst(tasks, 1));
    });
    group.bench_function("64_sites", |b| {
        b.to_async(&rt).iter(|| sites.burst(tasks, SITES));
    });
    group.finish();
}

/// The routes of the anonymous flood.
const FLOOD_ROUTES: usize = 8;

/// An anonymous flood on a direct `by_user` limiter over eight routes: each
/// request is keyed on its client address, and the record that the route
/// saw no principal is read on every request and written once a route.
fn bench_anonymous_flood(c: &mut Criterion) {
    let rt = runtime();
    let clock = MockClock::at_reference();
    let unlimited = RateLimitConfig::builder()
        .max_requests(u32::MAX)
        .window(Duration::from_secs(60))
        .build();
    let routes = (0..FLOOD_ROUTES).fold(Router::new(), |router, site| {
        router.route(
            &format!("/site/{site}"),
            get(|| async { "ok" }).gate(RateLimiter::by_user(unlimited.clone())),
        )
    });
    let app = axess_core::testing::fixtures::serve_session_only(routes, session_layer(&clock));
    let paths: Arc<[String]> = site_paths(FLOOD_ROUTES).into();

    let tasks = 32;
    let mut group = c.benchmark_group("ratelimit_anonymous_flood_by_user");
    group.throughput(Throughput::Elements((tasks * REQUESTS_PER_TASK) as u64));
    group.bench_function("8_routes_32_tasks", |b| {
        b.to_async(&rt).iter(|| {
            let app = app.clone();
            let paths = Arc::clone(&paths);
            async move {
                let handles: Vec<_> = (0..tasks)
                    .map(|task| {
                        let app = app.clone();
                        let paths = Arc::clone(&paths);
                        tokio::spawn(async move {
                            for request in 0..REQUESTS_PER_TASK {
                                let path =
                                    &paths[(task * REQUESTS_PER_TASK + request) % FLOOD_ROUTES];
                                let request = Request::get(path.as_str())
                                    .body(Body::empty())
                                    .expect("a valid request");
                                let Ok(response) = app.clone().oneshot(request).await;
                                black_box(response.status());
                            }
                        })
                    })
                    .collect();
                for handle in handles {
                    handle.await.expect("a request task completes");
                }
            }
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_one_route,
    bench_path_parameter,
    bench_handler_gate,
    bench_gate_sites,
    bench_anonymous_flood
);
criterion_main!(benches);
