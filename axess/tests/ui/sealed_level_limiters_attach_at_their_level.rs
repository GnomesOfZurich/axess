// A limiter keyed on the caller a sealed level's check proves attaches at
// that level alone: not at another sealed level, not at a session level or
// in the guarded slot, not at the sessionless level or in the edge slot, and
// not inside a session gate.
use axess::client_address::TrustedProxies;
use axess::csrf::CsrfConfig;
use axess::prelude::*;
use axess::{
    AuthGate, AuthStack, Edge, Guarded, RateLimitConfig, RateLimiter, SessionOnly, Sessionless, Stacked,
    level,
};
use axess::testing::MockClock;
use axum::Router;

fn main() {
    let clock = MockClock::at_reference();
    let cfg = || RateLimitConfig::builder().clock(clock.clone()).build();
    let stack = AuthStack::new((), Edge::new(TrustedProxies::default()));

    let _: Router<Stacked<Sessionless>> = Router::new().gate(RateLimiter::by_service_caller(cfg()));
    let _ = stack
        .edge(Router::new())
        .gate(RateLimiter::by_service_caller(cfg()));
    let _ = stack
        .guarded(Router::new())
        .csrf(CsrfConfig::new([7u8; 32]))
        .gate(RateLimiter::by_service_caller(cfg()));
    let _: Router<Stacked<SessionOnly>> = Router::new().gate(RateLimiter::by_service_caller(cfg()));
    let _: Router<Stacked<Guarded>> = Router::new().gate(RateLimiter::by_service_caller(cfg()));
    let _: Router<Stacked<level::Bearer>> =
        Router::new().gate(RateLimiter::by_service_caller(cfg()));
    let _: Router<Stacked<level::Workload>> =
        Router::new().gate(RateLimiter::by_service_caller(cfg()));

    let _: Router<Stacked<Sessionless>> = Router::new().gate(RateLimiter::by_bearer_workload(cfg()));
    let _ = stack
        .edge(Router::new())
        .gate(RateLimiter::by_bearer_workload(cfg()));
    let _ = stack
        .guarded(Router::new())
        .csrf(CsrfConfig::new([7u8; 32]))
        .gate(RateLimiter::by_bearer_workload(cfg()));
    let _: Router<Stacked<SessionOnly>> =
        Router::new().gate(RateLimiter::by_bearer_workload(cfg()));
    let _: Router<Stacked<Guarded>> = Router::new().gate(RateLimiter::by_bearer_workload(cfg()));
    let _: Router<Stacked<level::ServiceSecret>> =
        Router::new().gate(RateLimiter::by_bearer_workload(cfg()));
    let _: Router<Stacked<level::Workload>> =
        Router::new().gate(RateLimiter::by_bearer_workload(cfg()));

    let _: Router<Stacked<Sessionless>> = Router::new().gate(RateLimiter::by_workload(cfg()));
    let _ = stack
        .edge(Router::new())
        .gate(RateLimiter::by_workload(cfg()));
    let _ = stack
        .guarded(Router::new())
        .csrf(CsrfConfig::new([7u8; 32]))
        .gate(RateLimiter::by_workload(cfg()));
    let _: Router<Stacked<SessionOnly>> = Router::new().gate(RateLimiter::by_workload(cfg()));
    let _: Router<Stacked<Guarded>> = Router::new().gate(RateLimiter::by_workload(cfg()));
    let _: Router<Stacked<level::ServiceSecret>> =
        Router::new().gate(RateLimiter::by_workload(cfg()));
    let _: Router<Stacked<level::Bearer>> = Router::new().gate(RateLimiter::by_workload(cfg()));

    let _ = AuthGate::authenticated().then(RateLimiter::by_service_caller(cfg()));
    let _ = AuthGate::authenticated().then(RateLimiter::by_bearer_workload(cfg()));
    let _ = AuthGate::authenticated().then(RateLimiter::by_workload(cfg()));
}
