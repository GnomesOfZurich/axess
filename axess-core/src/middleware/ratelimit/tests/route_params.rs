//! The route parameters the login limit's tenant function and a custom
//! key's function read, against the `RawPathParams` the handler receives:
//! equal for every name over plain, in-segment, catch-all and escaped
//! templates, nested routers and fallbacks, with plain, escaped and
//! non-UTF-8 values.

use super::fixtures::*;
use crate::middleware::ratelimit::{
    KeyRequest, LimitedLogin, LoginHandlers, LoginIdentified, LoginKeyRequest, RateLimiter,
    limit_key,
};
use crate::stack::{Sessionless, Stacked, level};
use axum::body::Body;
use axum::extract::rejection::RawPathParamsRejection;
use axum::extract::{Extension, RawPathParams};
use axum::http::{Request, StatusCode, header};
use axum::routing::post;
use axum::{Json, Router};
use std::borrow::Cow;
use std::sync::{Arc, Mutex};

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

/// Every name a template below declares, and one none declares.
const NAMES: [&str; 13] = [
    "a", "b", "rest", "filepath", "name", "id", "catchall", "tact", "x", "xx", "tenant", "{b}",
    "absent",
];

type Row = Vec<Option<String>>;

/// What each reader saw, one row per request.
#[derive(Clone, Default)]
struct Probe {
    handler: Arc<Mutex<Vec<Row>>>,
    login: Arc<Mutex<Vec<Row>>>,
    key: Arc<Mutex<Vec<Row>>>,
}

fn row(read: impl Fn(&str) -> Option<String>) -> Row {
    NAMES.iter().map(|name| read(name)).collect()
}

async fn record(
    Extension(probe): Extension<Probe>,
    params: Result<RawPathParams, RawPathParamsRejection>,
    LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>,
) -> &'static str {
    let seen = match params {
        Ok(params) => row(|name| {
            params
                .iter()
                .find_map(|(key, value)| (key == name).then(|| value.to_owned()))
        }),
        Err(_) => row(|_| None),
    };
    probe.handler.lock().unwrap().push(seen);
    "ok"
}

fn login_limit() -> RateLimiter<limit_key::LoginIdentifier> {
    RateLimiter::by_login_identifier_in_tenant(cfg(1000), 16 * 1024, |req: &LoginKeyRequest<'_>| {
        if let Some(probe) = req.head().extensions.get::<Probe>() {
            let seen = row(|name| req.path_param(name).map(str::to_owned));
            probe.login.lock().unwrap().push(seen);
        }
        None
    })
}

fn key_limit() -> RateLimiter<limit_key::Custom<level::Sessionless>> {
    RateLimiter::by_key(cfg(1000), |req: &KeyRequest<'_, level::Sessionless>| {
        if let Some(probe) = req.extensions().get::<Probe>() {
            let seen = row(|name| req.path_param(name).map(str::to_owned));
            probe.key.lock().unwrap().push(seen);
        }
        None
    })
}

/// `template` routed to the recording login, with a custom key's limiter
/// on the route.
fn routed(template: &str) -> Router<Stacked<Sessionless>> {
    Router::new()
        .route(template, post(record.limit_logins(login_limit())))
        .route_layer(at::<_, Sessionless>(key_limit()))
}

fn served(router: Router<Stacked<Sessionless>>) -> Router {
    router.with_state(Stacked::new(()))
}

/// Sends a login to `path`; what each reader saw.
async fn probe(app: &Router, path: &str) -> Probe {
    let probe = Probe::default();
    let mut request = as_served(
        Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"username":"victim","password":"g"}"#))
            .unwrap(),
        A,
        None,
    );
    request.extensions_mut().insert(probe.clone());
    assert_eq!(send(app, request).await, StatusCode::OK, "{path}");
    probe
}

/// Sends a login to `path` and checks that every reader saw what the
/// handler's `RawPathParams` listed; `keyed` when the route carries the
/// custom key's limiter. Answers the handler's row.
async fn differential(app: &Router, path: &str, keyed: bool) -> Row {
    let probe = probe(app, path).await;
    let handler = probe.handler.lock().unwrap().clone();
    assert_eq!(handler.len(), 1, "{path}");
    assert_eq!(
        *probe.login.lock().unwrap(),
        handler,
        "the login limit at {path}"
    );
    if keyed {
        assert_eq!(
            *probe.key.lock().unwrap(),
            handler,
            "the custom key at {path}"
        );
    }
    handler.into_iter().next().unwrap()
}

fn value(row: &Row, name: &str) -> Option<String> {
    let at = NAMES.iter().position(|n| *n == name).unwrap();
    row[at].clone()
}

#[tokio::test]
async fn every_template_reads_as_the_handler_s_raw_path_params() {
    let cases: &[(&str, &[&str])] = &[
        ("/{a}", &["/v", "/%61", "/a%2Fb", "/%FF"]),
        ("/x/{a}/y", &["/x/v/y", "/x/%2F/y"]),
        ("/x/{a}/{*rest}", &["/x/v/r/s", "/x/v/%FF", "/x/%FF/r"]),
        ("/{{b}}-{a}", &["/{b}-v"]),
        ("/x-{a}", &["/x-v", "/x-%61"]),
        ("/x/pre{*rest}", &["/x/prev/w"]),
        ("/src2{*filepath}", &["/src2abc/d.txt"]),
        ("/user_{name}", &["/user_acme", "/user_%61cme"]),
        ("/id{id}", &["/id42"]),
        ("/non-leading-{*catchall}", &["/non-leading-x/y"]),
        ("/foo/bar{*catchall}", &["/foo/barbaz/q"]),
        ("/con{tact}", &["/contact"]),
        ("/bar_{x}", &["/bar_1"]),
        ("/bar_{x}/y", &["/bar_1/y"]),
        ("/user_{name}/about", &["/user_n/about"]),
        ("/yyy{*x}", &["/yyyzzz"]),
        ("/ab/hello{*xx}", &["/ab/hello%20world"]),
        ("/{{b}}/{a}", &["/{b}/v"]),
    ];
    for (template, paths) in cases {
        let app = served(routed(template));
        for path in *paths {
            differential(&app, path, true).await;
        }
    }
    let app = served(routed("/x/{a}/{*rest}"));
    let refused = differential(&app, "/x/v/%FF", true).await;
    assert!(
        refused.iter().all(Option::is_none),
        "all or nothing: {refused:?}"
    );
    let escaped = differential(&served(routed("/{a}")), "/a%2Fb", true).await;
    assert_eq!(value(&escaped, "a").as_deref(), Some("a/b"));
}

#[tokio::test]
async fn nested_routers_read_their_prefix_s_parameters() {
    for prefix in ["/t/{tenant}", "/org-{tenant}"] {
        let app = served(Router::new().nest(prefix, routed("/login")));
        let path = prefix.replace("{tenant}", "%61cme") + "/login";
        let seen = differential(&app, &path, true).await;
        assert_eq!(value(&seen, "tenant").as_deref(), Some("acme"), "{prefix}");
    }
    let app: Router = Router::new().nest_service("/t/{tenant}", served(routed("/login")));
    let seen = differential(&app, "/t/acme/login", true).await;
    assert_eq!(value(&seen, "tenant").as_deref(), Some("acme"));
    let seen = differential(&app, "/t/%FF/login", true).await;
    assert!(seen.iter().all(Option::is_none));

    let inner = routed("/login").fallback(record.limit_logins(login_limit()));
    let app = served(Router::new().nest("/t/{tenant}", inner));
    let seen = differential(&app, "/t/acme/elsewhere", false).await;
    assert_eq!(
        value(&seen, "tenant").as_deref(),
        Some("acme"),
        "a nested router's own fallback reads its prefix's parameter"
    );
}

#[tokio::test]
async fn the_top_level_fallback_reads_no_parameter() {
    let app = served(
        Router::new()
            .route("/t/{tenant}/login", post(|| async { "other" }))
            .fallback(record.limit_logins(login_limit())),
    );
    let seen = differential(&app, "/nowhere", false).await;
    assert!(seen.iter().all(Option::is_none));
}

/// A route nested under a prefix that names its parameter alike holds the
/// parameter twice, and so does a route that names it twice itself. A
/// handler may read either value (a map keeps the last, a tuple reads
/// both), so the login tenant function and a custom key read none for the
/// name, and the other names as the handler does.
#[tokio::test]
async fn a_name_the_match_holds_twice_reads_none() {
    let nested = served(Router::new().nest("/t/{tenant}", routed("/u/{tenant}/{id}")));
    let twice = served(routed("/t/{tenant}/u/{tenant}/{id}"));
    for app in [nested, twice] {
        let probe = probe(&app, "/t/acme/u/victim/7").await;
        let login = probe.login.lock().unwrap().clone();
        let key = probe.key.lock().unwrap().clone();
        assert_eq!(login.len(), 1);
        assert_eq!(login, key, "the login limit and the custom key agree");
        assert_eq!(value(&login[0], "tenant"), None);
        assert_eq!(value(&login[0], "id").as_deref(), Some("7"));
    }
}
