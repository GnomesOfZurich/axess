// The six keys a limiter may have inside an authenticating gate, at
// `Guarded` under `Edge::new`; and a stacked router of every level meets
// `Router`'s `Clone`.
use axess::prelude::*;
use axess::{
    AuthGate, Guarded, KeyRequest, RateLimitConfig, RateLimiter, SessionOnly, Sessionless,
    Stacked, level,
};
use axess::testing::MockClock;
use axum::Router;
use axum::http::HeaderName;
use axum::routing::get;

async fn page() -> &'static str {
    "page"
}

fn cfg(clock: &MockClock) -> RateLimitConfig {
    RateLimitConfig::builder().clock(clock.clone()).build()
}

fn main() {
    let clock = MockClock::at_reference();
    let routes: Router<Stacked<Guarded>> = Router::new()
        .route("/", get(page))
        .gate(AuthGate::authenticated().then(RateLimiter::by_client_address(cfg(&clock))))
        .gate(AuthGate::authenticated().then(RateLimiter::by_peer(cfg(&clock))))
        .gate(AuthGate::authenticated().then(RateLimiter::by_user(cfg(&clock))))
        .gate(AuthGate::authenticated().then(RateLimiter::by_tenant(cfg(&clock))))
        .gate(AuthGate::authenticated().then(RateLimiter::by_header(
            cfg(&clock),
            HeaderName::from_static("x-client"),
        )))
        .gate(AuthGate::authenticated().then(RateLimiter::by_key(
            cfg(&clock),
            |r: &KeyRequest<'_, level::Guarded>| r.path_param("id").map(str::to_owned),
        )));
    let _: Router<Stacked<Guarded>> = Router::new()
        .nest("/a", routes.clone())
        .nest("/b", routes.clone())
        .merge(routes);
    let _: Router<Stacked<SessionOnly>> = Router::new().clone();
    let _: Router<Stacked<Sessionless>> = Router::new().clone();
}
