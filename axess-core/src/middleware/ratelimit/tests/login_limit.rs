//! The per-account login limit, read from the login handler's own body
//! value: one deserialisation, the identifier the handler logs in, the
//! fallbacks per client address, the body bound and the tenant.

use super::fixtures::*;
use crate::middleware::ratelimit::login::{LENGTH_TRIP_TEXT, holds_length_limit};
use crate::middleware::ratelimit::{
    LimitedLogin, LoginHandlers, LoginIdentified, LoginKeyRequest, RateLimiter, limit_key,
};
use crate::stack::{Sessionless, Stacked};
use axess_identity::TenantId;
use axess_testing::mock_tracing::TracingCapture;
use axum::body::Body;
use axum::extract::DefaultBodyLimit;
use axum::http::{Request, StatusCode, header};
use axum::routing::post;
use axum::{Form, Json, Router};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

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
        self.0
            .get("username")
            .map(|name| Cow::Borrowed(name.as_str()))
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
        self.0.get("username")?.as_str().map(Cow::Borrowed)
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

type Seen = Arc<Mutex<Vec<String>>>;

type Login = RateLimiter<limit_key::LoginIdentifier>;

fn per_login(n: u32) -> Login {
    RateLimiter::by_login_identifier(cfg(n), 16 * 1024)
}

/// A served router whose `/login` handler takes `B` and records the
/// identifier it logs in.
fn app_of<B>(limiter: Login, seen: Seen) -> Router
where
    B: LoginIdentified + Send + 'static,
    B: axum::extract::FromRequest<
            crate::middleware::ratelimit::login::LoginCtx<Sessionless, (), crate::stack::Edge>,
        >,
{
    let handler = move |LimitedLogin(value): LimitedLogin<B>| {
        let seen = Arc::clone(&seen);
        async move {
            let name = value
                .login_identifier()
                .map(Cow::into_owned)
                .unwrap_or_default();
            seen.lock().unwrap().push(name);
            "ok"
        }
    };
    Router::<Stacked<Sessionless>>::new()
        .route("/login", post(handler.limit_logins(limiter)))
        .with_state(Stacked::new(()))
}

fn login(content_type: &str, body: impl Into<Body>, ip: [u8; 4]) -> Request<Body> {
    as_served(
        Request::post("/login")
            .header(header::CONTENT_TYPE, content_type)
            .body(body.into())
            .unwrap(),
        ip,
        None,
    )
}

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

fn peer(n: u8) -> [u8; 4] {
    [198, 51, 100, n]
}

fn store_keys(limiter: &Login) -> Vec<String> {
    let mut keys: Vec<String> = limiter.shared.store.keys();
    keys.sort();
    keys
}

#[tokio::test]
async fn each_name_has_its_own_bucket_and_the_handler_reads_the_counted_value() {
    let seen = Seen::default();
    let app = app_of::<Form<LoginForm>>(per_login(1), seen.clone());
    let status = |body: &'static str, n| {
        let app = app.clone();
        async move { send(&app, login(FORM, body, peer(n))).await }
    };
    assert_eq!(status("username=alice&password=x", 1).await, StatusCode::OK);
    assert_eq!(status("username=bob&password=x", 2).await, StatusCode::OK);
    assert_eq!(
        status("username=ALICE&password=x", 3).await,
        StatusCode::TOO_MANY_REQUESTS,
        "alice's bucket, from another address"
    );
    assert_eq!(*seen.lock().unwrap(), ["alice", "bob"]);
}

#[tokio::test]
async fn a_map_login_with_a_repeated_username_draws_on_the_name_it_logs_in() {
    for json in [false, true] {
        let seen = Seen::default();
        let limiter = per_login(3);
        let app = if json {
            app_of::<Json<LoginValue>>(limiter.clone(), seen.clone())
        } else {
            app_of::<Form<LoginFields>>(limiter.clone(), seen.clone())
        };
        let mut statuses = Vec::new();
        for n in 0..5u8 {
            let request = if json {
                login(
                    JSON,
                    format!(r#"{{"username":"r-{n}","username":"victim","password":"g"}}"#),
                    peer(n),
                )
            } else {
                login(
                    FORM,
                    format!("username=r-{n}&username=victim&password=g"),
                    peer(n),
                )
            };
            statuses.push(send(&app, request).await);
        }
        assert!(seen.lock().unwrap().iter().all(|name| name == "victim"));
        assert_eq!(
            statuses[3..],
            [StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS],
            "json: {json}"
        );
        assert_eq!(store_keys(&limiter), ["login:u:victim"], "json: {json}");
    }
}

#[tokio::test]
async fn a_derived_form_refuses_a_repeated_username_and_is_limited_per_address() {
    let capture = TracingCapture::install();
    let limiter = per_login(100);
    let app = app_of::<Form<LoginForm>>(limiter.clone(), Seen::default());
    for n in 0..3u8 {
        let request = login(
            FORM,
            format!("username=r-{n}&username=victim&password=g"),
            peer(n),
        );
        assert_eq!(send(&app, request).await, StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert!(
        store_keys(&limiter)
            .iter()
            .all(|key| key.starts_with("anon:"))
    );
    let warnings = capture
        .events()
        .iter()
        .filter(|e| e.level == tracing::Level::WARN)
        .count();
    assert_eq!(warnings, 1, "one warning for the route");
}

#[tokio::test]
async fn a_polyglot_body_counts_on_the_name_the_handler_reads() {
    let limiter = per_login(2);
    let seen = Seen::default();
    let app = app_of::<Json<LoginForm>>(limiter.clone(), seen.clone());
    for n in 0..3u8 {
        let body = format!(r#"{{"username":"victim","password":"g-{n}","x":"&username=r-{n}"}}"#);
        send(
            &app,
            login("application/x-www-form-urlencoded+json", body, peer(n)),
        )
        .await;
    }
    assert_eq!(store_keys(&limiter), ["login:u:victim"]);
}

#[tokio::test]
async fn a_media_type_the_extractor_refuses_gets_its_answer_per_address() {
    let limiter = per_login(100);
    let app = app_of::<Json<LoginForm>>(limiter.clone(), Seen::default());
    let status = send(
        &app,
        login("text/plain", r#"{"username":"victim"}"#, peer(1)),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let form = app_of::<Form<LoginForm>>(limiter.clone(), Seen::default());
    let status = send(&form, login(JSON, r#"{"username":"victim"}"#, peer(1))).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(
        store_keys(&limiter)
            .iter()
            .all(|key| key.starts_with("anon:"))
    );
}

#[tokio::test]
async fn a_get_form_is_counted_on_the_name_its_query_holds() {
    let limiter = per_login(1);
    let handler = |LimitedLogin(Form(_)): LimitedLogin<Form<LoginForm>>| async { "ok" };
    let app = Router::<Stacked<Sessionless>>::new()
        .route(
            "/login",
            axum::routing::get(handler.limit_logins(limiter.clone())),
        )
        .with_state(Stacked::new(()));
    let request = as_served(
        Request::get("/login?username=victim&password=g")
            .body(Body::empty())
            .unwrap(),
        peer(1),
        None,
    );
    assert_eq!(send(&app, request).await, StatusCode::OK);
    assert_eq!(store_keys(&limiter), ["login:u:victim"]);
}

#[tokio::test]
async fn two_causes_give_two_warnings_and_no_error() {
    let capture = TracingCapture::install();
    let app = app_of::<Form<LoginFields>>(per_login(100), Seen::default());
    for n in 0..4u8 {
        send(&app, login(JSON, "{}", peer(n))).await;
        send(&app, login(FORM, "password=only", peer(n))).await;
    }
    let events = capture.events();
    let warnings = events
        .iter()
        .filter(|e| e.level == tracing::Level::WARN)
        .count();
    let errors = events
        .iter()
        .filter(|e| e.level == tracing::Level::ERROR)
        .count();
    assert_eq!((warnings, errors), (2, 0), "{events:?}");
}

#[tokio::test]
async fn past_the_limit_the_handler_does_not_run() {
    let seen = Seen::default();
    let app = app_of::<Json<LoginForm>>(per_login(1), seen.clone());
    let body = r#"{"username":"victim","password":"g"}"#;
    send(&app, login(JSON, body, peer(1))).await;
    let refused = app
        .clone()
        .oneshot(login(JSON, body, peer(2)))
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(refused.headers().contains_key("retry-after"));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// A login limited on the caller's own per-address bucket reports what is
/// left of it, whatever the handler or the extractor answers; a login drawn
/// on its account's bucket, which every address naming the account shares,
/// does not.
#[tokio::test]
async fn a_login_limited_per_address_reports_the_requests_left_and_one_per_account_does_not() {
    let app = app_of::<Json<LoginFields>>(per_login(3), Seen::default());
    let remaining = |request: Request<Body>| {
        let app = app.clone();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let left = response
                .headers()
                .get("x-ratelimit-remaining")
                .map(|value| value.to_str().unwrap().to_owned());
            (response.status(), left)
        }
    };
    assert_eq!(
        remaining(login(JSON, r#"{"password":"g"}"#, peer(1))).await,
        (StatusCode::OK, Some("2".to_owned())),
        "a value that names no identifier"
    );
    assert_eq!(
        remaining(login("text/plain", "{}", peer(1))).await,
        (StatusCode::UNSUPPORTED_MEDIA_TYPE, Some("1".to_owned())),
        "a body the extractor refuses"
    );
    assert_eq!(
        remaining(login(JSON, r#"{"username":"victim"}"#, peer(1))).await,
        (StatusCode::OK, None),
        "the account's bucket"
    );
}

async fn body_text(response: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn json_of_size(size: usize) -> String {
    let filler = "x".repeat(size.saturating_sub(48));
    format!(r#"{{"username":"victim","password":"{filler}"}}"#)
}

/// A body that declares no length, as a chunked one does.
fn chunked(text: String) -> Body {
    Body::from(text)
}

#[tokio::test]
async fn the_body_is_held_to_the_smaller_bound() {
    let limiter = per_login(100);
    let app = app_of::<Json<LoginForm>>(limiter.clone(), Seen::default());
    let over = app
        .clone()
        .oneshot(login(JSON, chunked(json_of_size(20 * 1024)), peer(1)))
        .await
        .unwrap();
    assert_eq!(over.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body_text(over).await, LENGTH_TRIP_TEXT);
    assert!(
        store_keys(&limiter)
            .iter()
            .any(|key| key.starts_with("anon:"))
    );
    assert_eq!(
        send(&app, login(JSON, json_of_size(15 * 1024), peer(2))).await,
        StatusCode::OK
    );
    for route_limit in [
        DefaultBodyLimit::max(8 * 1024),
        DefaultBodyLimit::max(1024 * 1024),
        DefaultBodyLimit::disable(),
    ] {
        let handler = |LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>| async { "ok" };
        let app = Router::<Stacked<Sessionless>>::new()
            .route("/login", post(handler.limit_logins(per_login(100))))
            .layer(route_limit)
            .with_state(Stacked::new(()));
        let over = send(&app, login(JSON, chunked(json_of_size(20 * 1024)), peer(3))).await;
        assert_eq!(over, StatusCode::PAYLOAD_TOO_LARGE);
    }
}

#[tokio::test]
async fn a_declared_length_over_the_bound_is_answered_413_and_draws_no_bucket() {
    let limiter = per_login(1);
    let app = app_of::<Json<LoginForm>>(limiter.clone(), Seen::default());
    let declared = || {
        let mut request = login(JSON, json_of_size(20 * 1024), peer(1));
        request.headers_mut().insert(
            header::CONTENT_LENGTH,
            (20 * 1024).to_string().parse().unwrap(),
        );
        request
    };
    for _ in 0..3 {
        let response = app.clone().oneshot(declared()).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body_text(response).await, LENGTH_TRIP_TEXT);
    }
    assert!(store_keys(&limiter).is_empty(), "no bucket is drawn");
    let body = serde_json::json!({ "username": "jdoe" }).to_string();
    assert_eq!(
        send(&app, login(JSON, body, peer(1))).await,
        StatusCode::OK,
        "the address keeps its budget"
    );
}

#[tokio::test]
async fn a_chunked_body_refused_on_its_head_gets_the_extractor_s_answer() {
    let limiter = per_login(100);
    let app = app_of::<Json<LoginForm>>(limiter.clone(), Seen::default());
    let status = send(
        &app,
        login("text/plain", chunked("x".repeat(20 * 1024)), peer(1)),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(!store_keys(&limiter).is_empty(), "drawn per address");
}

#[tokio::test]
async fn a_413_survives_an_outer_body_limit() {
    use tower_http::limit::RequestBodyLimitLayer;
    let handler = |LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>| async { "ok" };
    let limiter = per_login(100);
    let app = Router::<Stacked<Sessionless>>::new()
        .route("/login", post(handler.limit_logins(limiter.clone())))
        .layer(RequestBodyLimitLayer::new(16 * 1024))
        .layer(RequestBodyLimitLayer::new(32 * 1024 * 1024))
        .with_state(Stacked::new(()));
    let chunked_over = app
        .clone()
        .oneshot(login(JSON, chunked(json_of_size(20 * 1024)), peer(1)))
        .await
        .unwrap();
    assert_eq!(chunked_over.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body_text(chunked_over).await, LENGTH_TRIP_TEXT);
    let mut declared = login(JSON, json_of_size(20 * 1024), peer(2));
    declared.headers_mut().insert(
        header::CONTENT_LENGTH,
        (20 * 1024).to_string().parse().unwrap(),
    );
    assert_eq!(send(&app, declared).await, StatusCode::PAYLOAD_TOO_LARGE);
}

/// An error whose `source()` is itself.
#[derive(Debug)]
struct Looping;

impl std::fmt::Display for Looping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("looping")
    }
}

impl std::error::Error for Looping {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self)
    }
}

/// A length limit's own trip, as `Limited` yields it.
async fn trip() -> axum::BoxError {
    use http_body_util::BodyExt as _;
    http_body_util::Limited::new(Body::from("over"), 1)
        .collect()
        .await
        .err()
        .unwrap()
}

#[tokio::test]
async fn the_trip_walk_is_bounded_and_finds_a_carried_trip() {
    assert!(!holds_length_limit(&Looping), "a loop ends the walk");
    assert!(holds_length_limit(&*trip().await));
    let wrapped = axum::Error::new(axum::Error::new(trip().await));
    assert!(holds_length_limit(&wrapped));
    let io = std::io::Error::other(trip().await);
    assert!(holds_length_limit(&io), "an io::Error is stepped into");
    let reboxed: axum::BoxError = Box::new(axum::Error::new(trip().await));
    assert!(holds_length_limit(&*reboxed));
}

#[tokio::test]
async fn the_trip_walk_sees_through_a_wrapper_that_forwards_source() {
    type Shared = Arc<dyn std::error::Error + Send + Sync>;
    let shared: axum::BoxError = Box::new(Shared::from(trip().await));
    assert!(holds_length_limit(&*shared), "an Arc of the trip");
    let shared_io: axum::BoxError = Box::new(Shared::from(Box::new(std::io::Error::other(
        trip().await,
    )) as axum::BoxError));
    assert!(holds_length_limit(&*shared_io), "an Arc of an io::Error");
    let boxed: axum::BoxError = Box::new(Box::new(std::io::Error::other(trip().await)));
    assert!(holds_length_limit(&*boxed), "a Box of an io::Error");
    let held: axum::BoxError = Box::new(Arc::new(std::io::Error::other(trip().await)));
    assert!(holds_length_limit(&*held), "an Arc of an io::Error, typed");
    let in_axum = axum::Error::new(Shared::from(trip().await));
    assert!(
        holds_length_limit(&in_axum),
        "an Arc beneath an axum::Error"
    );
}

#[tokio::test]
async fn every_spelling_a_folding_store_holds_is_one_bucket() {
    let limiter = per_login(100);
    let handler = |LimitedLogin(Json(_)): LimitedLogin<Json<EmailLogin>>| async { "ok" };
    let app = Router::<Stacked<Sessionless>>::new()
        .route("/login", post(handler.limit_logins(limiter.clone())))
        .with_state(Stacked::new(()));
    for (n, email) in [
        "jdoe@example.com",
        "j.doe@example.com",
        "J.Doe@Example.com",
        "j\u{FF0E}doe@example.com",
        "j\u{2024}doe@example.com",
        "j\u{FE52}doe@example.com",
        "j.doe\u{FF20}example.com",
        "jd\u{FF0E}o\u{FF0E}e@example.com",
    ]
    .into_iter()
    .enumerate()
    {
        let body = serde_json::json!({ "email": email }).to_string();
        send(&app, login(JSON, body, peer(u8::try_from(n).unwrap()))).await;
    }
    assert_eq!(store_keys(&limiter), ["login:u:jdoe@example.com"]);
}

#[tokio::test]
async fn another_method_draws_on_no_bucket() {
    let limiter = per_login(100);
    let app = app_of::<Json<LoginForm>>(limiter.clone(), Seen::default());
    let put = as_served(
        Request::put("/login").body(Body::empty()).unwrap(),
        peer(1),
        None,
    );
    assert_eq!(send(&app, put).await, StatusCode::METHOD_NOT_ALLOWED);
    assert!(store_keys(&limiter).is_empty());
}

/// The tenant function the page documents: the host's tenant from a held
/// map, and a slug in the path.
fn by_host(tenants: Arc<HashMap<&'static str, TenantId>>) -> Login {
    RateLimiter::by_login_identifier_in_tenant(
        cfg(1),
        16 * 1024,
        move |req: &LoginKeyRequest<'_>| {
            req.host()
                .and_then(|host| tenants.get(host.name()).copied())
        },
    )
}

fn tenants() -> Arc<HashMap<&'static str, TenantId>> {
    Arc::new(HashMap::from([
        ("acme.example", axess_identity::testing::tenant("acme")),
        ("other.example", axess_identity::testing::tenant("other")),
    ]))
}

fn login_at(host: &str, body: &'static str, ip: [u8; 4]) -> Request<Body> {
    let mut request = login(JSON, body, ip);
    request
        .headers_mut()
        .insert(header::HOST, host.parse().unwrap());
    request
}

#[tokio::test]
async fn one_name_at_two_hosts_is_two_buckets_and_spellings_key_as_their_tenant() {
    let limiter = by_host(tenants());
    let app = app_of::<Json<LoginForm>>(limiter.clone(), Seen::default());
    let body = r#"{"username":"victim","password":"g"}"#;
    assert_eq!(
        send(&app, login_at("ACME.example:443", body, peer(1))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, login_at("acme.example", body, peer(2))).await,
        StatusCode::TOO_MANY_REQUESTS,
        "one tenant, however its host is spelled"
    );
    assert_eq!(
        send(&app, login_at("other.example", body, peer(3))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, login_at("unknown.example", body, peer(4))).await,
        StatusCode::OK,
        "an unknown host keys on the account"
    );
    assert_eq!(
        send(&app, login_at("acme.example.", body, peer(5))).await,
        StatusCode::TOO_MANY_REQUESTS,
        "and so does a trailing dot: the same account bucket"
    );
}

#[tokio::test]
async fn a_body_claimed_tenant_is_never_used() {
    let limiter = by_host(tenants());
    let app = app_of::<Json<LoginForm>>(limiter.clone(), Seen::default());
    let body = r#"{"username":"ceo","password":"g","tenant":"other"}"#;
    send(&app, login_at("acme.example", body, peer(1))).await;
    let keys = store_keys(&limiter);
    assert_eq!(keys.len(), 1);
    assert!(keys[0].contains(&axess_identity::testing::tenant("acme").to_string()));
}

#[tokio::test]
async fn a_slug_in_the_path_keys_as_its_tenant_whatever_its_escapes() {
    let tenants = Arc::new(HashMap::from([
        ("acme", axess_identity::testing::tenant("acme")),
        ("other", axess_identity::testing::tenant("other")),
    ]));
    let limiter = RateLimiter::by_login_identifier_in_tenant(cfg(1), 16 * 1024, {
        let tenants = Arc::clone(&tenants);
        move |req: &LoginKeyRequest<'_>| {
            req.path_param("tenant")
                .and_then(|t| tenants.get(t).copied())
        }
    });
    let handler = |LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>| async { "ok" };
    let app = Router::<Stacked<Sessionless>>::new()
        .route(
            "/t/{tenant}/login",
            post(handler.limit_logins(limiter.clone())),
        )
        .route("/org-{tenant}/login", post(handler.limit_logins(limiter)))
        .with_state(Stacked::new(()));
    let at = |path: &str, ip| {
        as_served(
            Request::post(path)
                .header(header::CONTENT_TYPE, JSON)
                .body(Body::from(r#"{"username":"victim","password":"g"}"#))
                .unwrap(),
            ip,
            None,
        )
    };
    assert_eq!(
        send(&app, at("/t/acme/login", peer(1))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, at("/t/%61cme/login", peer(2))).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send(&app, at("/t/other/login", peer(3))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, at("/org-acme/login", peer(4))).await,
        StatusCode::TOO_MANY_REQUESTS,
        "an in-segment parameter keys as the handler's Path reads it"
    );
}

/// An outer limit's trip reaches the login's extractor deeper than axum's
/// own reading finds it when a body timeout or body maps stand between: the
/// wrapper still answers 413.
#[tokio::test]
async fn a_trip_beneath_body_wrappers_is_still_413() {
    use tower_http::limit::RequestBodyLimitLayer;
    use tower_http::map_request_body::MapRequestBodyLayer;
    use tower_http::timeout::RequestBodyTimeoutLayer;
    let handler = |LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>| async { "ok" };
    let map = || {
        MapRequestBodyLayer::new(|body: Body| {
            Body::new(http_body_util::BodyExt::map_err(
                body,
                |e| -> axum::BoxError { e.into() },
            ))
        })
    };
    let routes = || {
        Router::<Stacked<Sessionless>>::new()
            .route("/login", post(handler.limit_logins(per_login(100))))
    };
    let stacks = [
        routes()
            .layer(RequestBodyTimeoutLayer::new(
                std::time::Duration::from_secs(30),
            ))
            .layer(RequestBodyLimitLayer::new(16 * 1024))
            .with_state(Stacked::new(())),
        routes()
            .layer(map())
            .layer(RequestBodyLimitLayer::new(16 * 1024))
            .with_state(Stacked::new(())),
        routes()
            .layer(map())
            .layer(map())
            .layer(map())
            .layer(RequestBodyLimitLayer::new(16 * 1024))
            .with_state(Stacked::new(())),
        routes()
            .layer(MapRequestBodyLayer::new(|body: Body| {
                Body::new(http_body_util::BodyExt::map_err(body, |e: axum::Error| {
                    std::io::Error::other(e.into_inner())
                }))
            }))
            .layer(RequestBodyLimitLayer::new(16 * 1024))
            .with_state(Stacked::new(())),
    ];
    for (n, app) in stacks.into_iter().enumerate() {
        let status = send(&app, login(JSON, chunked(json_of_size(20 * 1024)), peer(1))).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "stack {n}");
    }
}

/// The bound is the largest body served: a login that declares exactly
/// that many bytes is read, and one that declares a byte more is refused.
#[tokio::test]
async fn a_declared_length_of_exactly_the_bound_is_served_and_one_more_is_413() {
    let body = r#"{"username":"victim","password":"g"}"#;
    let limiter = RateLimiter::by_login_identifier(cfg(100), body.len());
    let app = app_of::<Json<LoginForm>>(limiter, Seen::default());
    let declared = |text: String| {
        let length = text.len();
        let mut request = login(JSON, text, peer(1));
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, length.into());
        request
    };
    assert_eq!(
        send(&app, declared(body.to_owned())).await,
        StatusCode::OK,
        "exactly the bound"
    );
    assert_eq!(
        send(&app, declared(format!("{body} "))).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "one byte over it"
    );
}
