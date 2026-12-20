// The extensions at every level outside the session, and the host and the route's
// parameters at every level.
use axess::{KeyRequest, RateLimitConfig, RateLimiter, level};
use axess::testing::MockClock;

#[derive(Clone)]
struct ApiKeyUser(String);

fn cfg(clock: &MockClock) -> RateLimitConfig {
    RateLimitConfig::builder().clock(clock.clone()).build()
}

fn main() {
    let clock = MockClock::at_reference();
    let _ = RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::Sessionless>| {
        r.extensions().get::<ApiKeyUser>().map(|u| u.0.clone())
    });
    let _ = RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::ServiceSecret>| {
        r.extensions().get::<ApiKeyUser>().map(|u| u.0.clone())
    });
    let _ = RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::Bearer>| {
        r.extensions().get::<ApiKeyUser>().map(|u| u.0.clone())
    });
    let _ = RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::Workload>| {
        r.extensions().get::<ApiKeyUser>().map(|u| u.0.clone())
    });
    let _ = RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::Guarded>| {
        let _ = r.host();
        r.path_param("t").map(str::to_owned)
    });
    let _ = RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::Sessionless>| {
        let _ = r.host();
        r.path_param("t").map(str::to_owned)
    });
}
