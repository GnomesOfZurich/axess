// The login limit sits in a login handler's last argument, through
// `limit_logins`: a handler taking `LimitedLogin` routed without it, a gate
// function taking it, a handler that reads its body another way, an
// `Option` or a `Result` of it, a handler gated first, the limiter given as
// a gate, and a handler of a router outside the stack do not compile.
use axess::prelude::*;
use axess::{
    AuthGate, AuthStack, Edge, Guarded, LimitedLogin, LimitedLoginRejection, LoginIdentified,
    RateLimitConfig, RateLimiter, Stacked, gate_fn,
};
use axess::client_address::TrustedProxies;
use axess::testing::MockClock;
use axum::Json;
use axum::Router;
use axum::extract::Request;
use axum::extract::rejection::JsonRejection;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};
use std::borrow::Cow;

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

async fn plain(Json(_): Json<LoginForm>) -> &'static str {
    "ok"
}

async fn optional(_: Option<LimitedLogin<Json<LoginForm>>>) -> &'static str {
    "ok"
}

async fn result(
    _: Result<LimitedLogin<Json<LoginForm>>, LimitedLoginRejection<JsonRejection>>,
) -> &'static str {
    "ok"
}

async fn pass(request: Request, next: Next) -> Response {
    next.run(request).await
}

async fn in_gate(_: LimitedLogin<Json<LoginForm>>, request: Request, next: Next) -> Response {
    next.run(request).await
}

fn per_login(clock: &MockClock) -> RateLimiter<axess::limit_key::LoginIdentifier> {
    RateLimiter::by_login_identifier(RateLimitConfig::builder().clock(clock.clone()).build(), 16 * 1024)
}

fn main() {
    let clock = MockClock::at_reference();
    let _: Router<Stacked<Guarded>> = Router::new().route("/login", post(login));
    let _: Router<Stacked<Guarded>> = Router::new()
        .route("/", get(|| async { "page" }))
        .gate(gate_fn(in_gate));
    let _: Router<Stacked<Guarded>> =
        Router::new().route("/login", post(plain.limit_logins(per_login(&clock))));
    let _: Router<Stacked<Guarded>> =
        Router::new().route("/login", post(optional.limit_logins(per_login(&clock))));
    let _: Router<Stacked<Guarded>> =
        Router::new().route("/login", post(result.limit_logins(per_login(&clock))));
    let _: Router<Stacked<Guarded>> = Router::new()
        .route("/login", post(login.gate(gate_fn(pass)).limit_logins(per_login(&clock))));
    let _: Router<Stacked<Guarded>> = Router::new().route("/", get(|| async { "page" })).gate(per_login(&clock));
    let _: Router<Stacked<Guarded>> =
        Router::new().route("/", get(|| async { "page" }).gate(per_login(&clock)));
    let _: Router<Stacked<Guarded>> =
        Router::new().route("/", get(|| async { "page" })).gate_routes(per_login(&clock));
    let _ = AuthStack::new((), Edge::new(TrustedProxies::default()))
        .guarded(Router::new())
        .csrf(unimplemented!())
        .gate(per_login(&clock));
    let _ = AuthGate::authenticated().then(per_login(&clock));
    let _: Router = Router::new().route("/login", post(login.limit_logins(per_login(&clock))));
}
