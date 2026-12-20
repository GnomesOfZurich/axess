// A configuration holds what is not the key, behind private fields, and a
// limiter is one of its constructors: no `new`, no `Default`, no key or
// shared-bucket setting, no sinks on the limiter, and no tower layer.
use axess::{MetricSinks, RateLimitConfig, RateLimiter, Sessionless, Stacked};
use axess::testing::MockClock;
use axum::Router;

fn main() {
    let clock = MockClock::at_reference();
    let _ = RateLimitConfig::builder().clock(clock.clone()).key(());
    let _ = RateLimitConfig::builder().clock(clock.clone()).allow_shared_bucket();
    let cfg = RateLimitConfig::builder().clock(clock.clone()).build();
    let _ = cfg.key_extractor;
    let _ = cfg.allow_shared_bucket;
    let _ = cfg.max_requests;
    let _ = RateLimitConfig {
        max_requests: 10,
    };
    let _ = RateLimiter::new(cfg.clone());
    let _: RateLimiter<axess::limit_key::Peer> = RateLimiter::default();
    let _ = RateLimiter::by_peer(cfg.clone()).with_metrics(MetricSinks::noop());
    let _: Router<Stacked<Sessionless>> = Router::new().layer(RateLimiter::by_peer(cfg));
}
