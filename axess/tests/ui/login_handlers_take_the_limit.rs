// The login handlers the examples write, a form login, the transparent
// wrappers over a map and a JSON value, a folding form, a forwarding
// newtype, an extractor of the application's own generic over its state,
// and a login handler beside a gated page on one method router.
use axess::authn::RequestAudit;
use axess::prelude::*;
use axess::{
    App, AuthSession, Guarded, LimitedLogin, LoginIdentified, RateLimitConfig, RateLimiter,
    Stacked, gate_fn,
};
use axess::testing::MockClock;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use std::borrow::Cow;
use std::collections::HashMap;

#[derive(Clone, Default)]
struct Db;

#[derive(Clone, Default)]
struct AppState {
    db: Db,
}

impl axum::extract::FromRef<AppState> for Db {
    fn from_ref(state: &AppState) -> Self {
        state.db.clone()
    }
}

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

#[derive(serde::Deserialize)]
#[serde(transparent)]
struct LoginFields(HashMap<String, String>);

impl LoginIdentified for LoginFields {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        self.0.get("username").map(|name| Cow::Borrowed(name.as_str()))
    }
    fn fold(normalised: String) -> String {
        normalised
    }
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
struct LoginValue(serde_json::Value);

impl LoginIdentified for LoginValue {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        self.0["username"].as_str().map(Cow::Borrowed)
    }
    fn fold(normalised: String) -> String {
        normalised
    }
}

#[derive(serde::Deserialize)]
struct EmailLogin {
    email: String,
}

impl LoginIdentified for EmailLogin {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.email))
    }
    fn fold(normalised: String) -> String {
        match normalised.rsplit_once('@') {
            Some((local, domain)) if local.contains('.') => {
                let mut folded = String::with_capacity(normalised.len());
                folded.extend(local.split('.'));
                folded.push('@');
                folded.push_str(domain);
                folded
            }
            _ => normalised,
        }
    }
}

struct MyJson<T>(T);

impl<T, S> FromRequest<S> for MyJson<T>
where
    Json<T>: FromRequest<S>,
    S: Send + Sync,
{
    type Rejection = StatusCode;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(req, state)
            .await
            .map(|Json(value)| MyJson(value))
            .map_err(|_| StatusCode::BAD_REQUEST)
    }
}

impl<T: LoginIdentified> LoginIdentified for MyJson<T> {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        self.0.login_identifier()
    }
    fn fold(normalised: String) -> String {
        T::fold(normalised)
    }
}

struct Resolved(String);

impl<S> FromRequest<S> for Resolved
where
    App<Db>: FromRequestParts<S>,
    S: Send + Sync,
{
    type Rejection = StatusCode;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, _) = req.into_parts();
        let App(_) = App::<Db>::from_request_parts(&mut parts, state)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok(Resolved("account".into()))
    }
}

impl LoginIdentified for Resolved {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.0))
    }
    fn fold(normalised: String) -> String {
        normalised
    }
}

struct Deps;

impl<S: Send + Sync> FromRequestParts<S> for Deps {
    type Rejection = StatusCode;

    async fn from_request_parts(
        _: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Deps)
    }
}

async fn json_login(
    _: AuthSession,
    _: RequestAudit,
    App(_): App<Db>,
    LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>,
) -> &'static str {
    "ok"
}
async fn form_login(LimitedLogin(Form(_)): LimitedLogin<Form<LoginForm>>) -> &'static str {
    "ok"
}
async fn map_login(LimitedLogin(Form(_)): LimitedLogin<Form<LoginFields>>) -> &'static str {
    "ok"
}
async fn value_login(LimitedLogin(Json(_)): LimitedLogin<Json<LoginValue>>) -> &'static str {
    "ok"
}
async fn email_login(LimitedLogin(Json(_)): LimitedLogin<Json<EmailLogin>>) -> &'static str {
    "ok"
}
async fn newtype_login(LimitedLogin(MyJson(_)): LimitedLogin<MyJson<EmailLogin>>) -> &'static str {
    "ok"
}
async fn resolved_login(_: Deps, LimitedLogin(_): LimitedLogin<Resolved>) -> &'static str {
    "ok"
}

async fn pass(request: Request, next: Next) -> Response {
    next.run(request).await
}

fn per_login(clock: &MockClock) -> RateLimiter<axess::limit_key::LoginIdentifier> {
    RateLimiter::by_login_identifier(RateLimitConfig::builder().clock(clock.clone()).build(), 16 * 1024)
}

fn main() {
    let clock = MockClock::at_reference();
    let _: Router<Stacked<Guarded, AppState>> = Router::new()
        .route("/json", post(json_login.limit_logins(per_login(&clock))))
        .route("/form", post(form_login.limit_logins(per_login(&clock))))
        .route("/map", post(map_login.limit_logins(per_login(&clock))))
        .route("/value", post(value_login.limit_logins(per_login(&clock))))
        .route("/email", post(email_login.limit_logins(per_login(&clock))))
        .route("/newtype", post(newtype_login.limit_logins(per_login(&clock))))
        .route("/resolved", post(resolved_login.limit_logins(per_login(&clock))))
        .route(
            "/login",
            get((|| async { "page" }).gate(gate_fn(pass)))
                .post(json_login.limit_logins(per_login(&clock)).gate(gate_fn(pass))),
        );
}
