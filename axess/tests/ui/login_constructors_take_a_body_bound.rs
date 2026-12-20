// Both login constructors take the body bound, and the tenant function
// takes the head alone: the earlier forms, a body argument, and the body
// format of an earlier design do not compile.
use axess::{BodyFormat, LoginBody, RateLimitConfig, RateLimiter};
use axess::testing::MockClock;

fn cfg(clock: &MockClock) -> RateLimitConfig {
    RateLimitConfig::builder().clock(clock.clone()).build()
}

fn main() {
    let clock = MockClock::at_reference();
    let _ = RateLimiter::by_login_identifier(cfg(&clock));
    let _ = RateLimiter::by_login_identifier_in_tenant(cfg(&clock), |_| None);
    let _ = RateLimiter::by_login_identifier_in_tenant(cfg(&clock), 16 * 1024, |_, _: &[u8]| None);
    let _ = RateLimiter::by_login_identifier(cfg(&clock), 16 * 1024, (), ());
}
