// No code outside axess writes a value of a marker, and a custom key of a
// level outside the session does not go inside a session gate.
use axess::testing::MockClock;
use axess::{AuthGate, KeyRequest, RateLimitConfig, RateLimiter, gate_kind, level, limit_key};

fn main() {
    let clock = MockClock::at_reference();
    let _ = limit_key::Peer(());
    let _ = level::Guarded(());
    let _ = gate_kind::Authenticating(());
    let _ = AuthGate::authenticated().then(RateLimiter::by_key(
        RateLimitConfig::builder().clock(clock.clone()).build(),
        |_: &KeyRequest<'_, level::Sessionless>| None,
    ));
    let _ = AuthGate::authenticated().then(RateLimiter::by_key(
        RateLimitConfig::builder().clock(clock).build(),
        |_: &KeyRequest<'_, level::Bearer>| None,
    ));
}
