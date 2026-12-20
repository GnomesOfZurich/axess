// A limiter attaches only where its key can be read: no tower layer; no
// principal key or header key at a sessionless level; no peer key under an
// edge whose peer has no address.
use axess::client_address::TrustedProxies;
use axess::prelude::*;
use axess::{
    AuthGate, Edge, Guarded, RateLimitConfig, RateLimiter, Sessionless, Stacked, UnixPeer,
};
use axess::testing::MockClock;
use axum::Router;
use axum::http::HeaderName;
use axum::routing::get;

type Unix = Edge<UnixPeer>;

async fn page() -> &'static str {
    "page"
}

fn cfg(clock: &MockClock) -> RateLimitConfig {
    RateLimitConfig::builder().clock(clock.clone()).build()
}

fn main() {
    let clock = MockClock::at_reference();
    let _: Router<Stacked<Sessionless>> = Router::new().layer(RateLimiter::by_client_address(cfg(&clock)));
    let _: Router<Stacked<Sessionless>> = Router::new()
        .route("/", get(page))
        .gate(RateLimiter::by_user(cfg(&clock)));
    let _: Router<Stacked<Sessionless>> = Router::new()
        .route("/", get(page))
        .gate(RateLimiter::by_header(cfg(&clock), HeaderName::from_static("x-client")));
    let _: Router<Stacked<Sessionless, (), Unix>> = Router::new()
        .route("/", get(page))
        .gate(RateLimiter::by_peer(cfg(&clock)));
    let _: Router<Stacked<Guarded, (), Unix>> = Router::new()
        .route("/", get(page))
        .gate(AuthGate::authenticated().then(RateLimiter::by_peer(cfg(&clock))));
    let _ = Edge::unix(TrustedProxies::private_transport());
}
