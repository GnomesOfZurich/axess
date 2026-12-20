// An authorization gate whose resource is a path placeholder keeps that
// kind with a limiter inside it: not on a whole router, not in a slot.
use axess::authz::AuthzGates;
use axess::client_address::TrustedProxies;
use axess::prelude::*;
use axess::{AuthStack, Edge, Guarded, RateLimitConfig, RateLimiter, Stacked};
use axess::testing::MockClock;
use axum::Router;

fn gates() -> AuthzGates {
    unimplemented!()
}

fn main() {
    let clock = MockClock::at_reference();
    let limiter = RateLimiter::by_user(RateLimitConfig::builder().clock(clock.clone()).build());
    let _: Router<Stacked<Guarded>> = Router::new()
        .gate(axess::require_authz!(gates(), "A", "Doc:{id}").then(limiter.clone()));
    let _ = AuthStack::new((), Edge::new(TrustedProxies::default()))
        .guarded(Router::new())
        .csrf(unimplemented!())
        .gate(axess::require_authz!(gates(), "A", "Doc:{id}").then(limiter));
}
