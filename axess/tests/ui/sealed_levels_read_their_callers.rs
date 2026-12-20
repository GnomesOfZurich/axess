// Each sealed level reads the caller its check proves, and keys a limiter
// on it, on a router, on a method router and on a handler; the workload
// level reads its principal; a login handler that `limit_logins` wraps
// reads them as any handler of the level does; and each check takes the
// level's routes and gives back a sessionless router.
use axess::bearer::{BearerConfig, BearerTokenCheck, BearerWorkload};
use axess::client_address::TrustedProxies;
use axess::prelude::*;
use axess::service_secret::{ServiceSecretCaller, ServiceSecretCheck, ServiceSecrets};
use axess::{
    AuthStack, Edge, LimitedLogin, LoginIdentified, Presented, RateLimitConfig, RateLimiter,
    Sessionless, Stacked, WorkloadSteps, level,
};
use axess::testing::{MockClock, MockResolver};
use axess_core::principal::{AuthPrincipal, AuthWorkloadPrincipal};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::borrow::Cow;
use std::sync::Arc;

#[derive(serde::Deserialize)]
struct LoginForm {
    username: String,
}

impl LoginIdentified for LoginForm {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
    fn fold(normalised: String) -> String {
        normalised
    }
}

async fn caller(caller: ServiceSecretCaller) -> String {
    caller.name()
}

async fn bearer(workload: BearerWorkload) -> String {
    workload.subject()
}

async fn maybe_bearer(workload: Option<BearerWorkload>) -> String {
    workload.map(|w| w.issuer()).unwrap_or_default()
}

async fn workload(workload: AuthWorkloadPrincipal) -> String {
    workload.workload_id.to_string()
}

async fn anyone(_: AuthPrincipal) {}

async fn caller_login(
    caller: ServiceSecretCaller,
    LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>,
) -> String {
    caller.name()
}

async fn bearer_login(
    workload: BearerWorkload,
    LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>,
) -> String {
    workload.subject()
}

async fn maybe_bearer_login(
    workload: Option<BearerWorkload>,
    LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>,
) -> String {
    workload.map(|w| w.issuer()).unwrap_or_default()
}

async fn workload_login(
    workload: AuthWorkloadPrincipal,
    LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>,
) -> String {
    workload.workload_id.to_string()
}

fn steps(_: &Presented<'_>) -> Option<MockResolver> {
    None
}

fn main() {
    let clock = MockClock::at_reference();
    let cfg = || RateLimitConfig::builder().clock(clock.clone()).build();
    let per_login = || RateLimiter::by_login_identifier(cfg(), 16 * 1024);
    let stack = AuthStack::new((), Edge::new(TrustedProxies::default()));

    let machine: Router<Stacked<level::ServiceSecret>> = Router::new()
        .route("/machine/a", post(caller))
        .route("/machine/b", post(caller).gate(RateLimiter::by_service_caller(cfg())))
        .route("/machine/c", post(caller.gate(RateLimiter::by_service_caller(cfg()))))
        .route("/machine/login", post(caller_login.limit_logins(per_login())))
        .gate(RateLimiter::by_service_caller(cfg()));
    let machine: Router<Stacked<Sessionless>> =
        stack.service_secrets(ServiceSecretCheck::bearer(ServiceSecrets::new()), machine);

    let api: Router<Stacked<level::Bearer>> = Router::new()
        .route("/api/a", post(bearer))
        .route("/api/b", get(maybe_bearer).gate(RateLimiter::by_bearer_workload(cfg())))
        .route("/api/c", post(bearer.gate(RateLimiter::by_bearer_workload(cfg()))))
        .route("/api/login", post(bearer_login.limit_logins(per_login())))
        .route("/api/maybe-login", post(maybe_bearer_login.limit_logins(per_login())))
        .gate(RateLimiter::by_bearer_workload(cfg()));
    let bearer_config = BearerConfig::new(Vec::new()).with_clock(Arc::new(clock.clone()));
    let api: Router<Stacked<Sessionless>> =
        stack.bearer_tokens(BearerTokenCheck::new(bearer_config), api);

    let services: Router<Stacked<level::Workload>> = Router::new()
        .route("/services/a", get(workload))
        .route("/services/b", get(anyone).gate(RateLimiter::by_workload(cfg())))
        .route("/services/c", get(workload.gate(RateLimiter::by_workload(cfg()))))
        .route("/services/login", post(workload_login.limit_logins(per_login())))
        .gate(RateLimiter::by_workload(cfg()));
    let services: Router<Stacked<Sessionless>> = stack
        .workloads(WorkloadSteps::new(steps), services)
        .gate(RateLimiter::by_client_address(cfg()));

    let _ = stack.edge(machine.merge(api).merge(services)).serve();
}
