// A custom key reads the request's extensions only outside the session, and
// the session only inside it.
use axess::{KeyRequest, RateLimitConfig, RateLimiter, level};
use axess::testing::MockClock;

#[derive(Clone)]
struct ApiKeyUser(String);

fn cfg(clock: &MockClock) -> RateLimitConfig {
    RateLimitConfig::builder().clock(clock.clone()).build()
}

fn main() {
    let clock = MockClock::at_reference();
    let _ = RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::Guarded>| {
        r.extensions().get::<ApiKeyUser>().map(|u| u.0.clone())
    });
    let _ = RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::BeforeCsrf>| {
        r.extensions().get::<ApiKeyUser>().map(|u| u.0.clone())
    });
    let _ = RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::SessionOnly>| {
        r.extensions().get::<ApiKeyUser>().map(|u| u.0.clone())
    });
    let _ = RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::Sessionless>| {
        r.session().map(|_| String::new())
    });
}
