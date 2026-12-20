// Under an edge whose peer has no address, every limiter that does not key
// on the peer attaches: the login limit, a custom key, the client address,
// a direct user key, a direct header key, and a header key inside an
// authenticating gate.
use axess::prelude::*;
use axess::{
    AuthGate, Edge, Guarded, KeyRequest, LimitedLogin, LoginIdentified, LoginKeyRequest,
    RateLimitConfig, RateLimiter, Sessionless, Stacked, UnixPeer, level,
};
use axess::testing::MockClock;
use axum::Json;
use axum::Router;
use axum::http::HeaderName;
use axum::routing::{get, post};
use std::borrow::Cow;

type Unix = Edge<UnixPeer>;

#[derive(serde::Deserialize)]
struct LoginForm {
    username: String,
}

impl LoginIdentified for LoginForm {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
    fn fold(normalised: String) -> String {
        normalised
    }
}

async fn login(LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>) -> &'static str {
    "ok"
}

async fn page() -> &'static str {
    "page"
}

fn cfg(clock: &MockClock) -> RateLimitConfig {
    RateLimitConfig::builder().clock(clock.clone()).build()
}

fn main() {
    let clock = MockClock::at_reference();
    let per_login = RateLimiter::by_login_identifier_in_tenant(cfg(&clock), 16 * 1024, |req| {
        let _ = req.head();
        let _ = req.host();
        let _ = req.path_param("t");
        None
    });
    let _ = |_: &LoginKeyRequest<'_>| ();
    let _: Router<Stacked<Sessionless, (), Unix>> = Router::new()
        .route("/login", post(login.limit_logins(per_login)))
        .route("/custom", get(page))
        .gate(RateLimiter::by_key(cfg(&clock), |r: &KeyRequest<'_, level::Sessionless>| {
            Some(r.client_address().to_string())
        }))
        .gate(RateLimiter::by_client_address(cfg(&clock)));
    let _: Router<Stacked<Guarded, (), Unix>> = Router::new()
        .route("/", get(page))
        .gate(RateLimiter::by_user(cfg(&clock)))
        .gate(RateLimiter::by_header(cfg(&clock), HeaderName::from_static("x-device")))
        .gate(AuthGate::authenticated().then(RateLimiter::by_header(
            cfg(&clock),
            HeaderName::from_static("x-client"),
        )));
}
