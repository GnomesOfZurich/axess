// The sinks go on the configuration, a header limiter takes a header name,
// and the strict profile's builder reads its numbers back.
use axess::prelude::*;
use axess::profile::SecurityProfile;
use axess::{AuthStack, Edge, Guarded, MetricSinks, RateLimitConfig, RateLimiter, Stacked};
use axess::client_address::TrustedProxies;
use axess::testing::MockClock;
use axum::Router;
use axum::http::HeaderName;
use axum::routing::get;

async fn page() -> &'static str {
    "page"
}

fn main() {
    let clock = MockClock::at_reference();
    let limiter = RateLimiter::by_header(
        RateLimitConfig::builder().clock(clock.clone()).build().with_metrics(MetricSinks::noop()),
        HeaderName::from_static("x-client"),
    );
    let routes: Router<Stacked<Guarded>> = Router::new().route("/", get(page)).gate(limiter);
    let _ = AuthStack::new((), Edge::new(TrustedProxies::default())).guarded(routes);
    let config = SecurityProfile::Strict.values().auth_rate_limit_builder().build();
    let _: u32 = config.max_requests();
    let _: std::time::Duration = config.window();
}
