//! The login limit's tenant, read from the request head alone: the host an
//! HTTP/2 target names, the route parameters a nested router hands its
//! handler, the full path a nested login reads from axum's original URI, a
//! map refreshed while the application runs, and a gate that refuses an
//! unknown host before the limit counts.

use super::fixtures::*;
use crate::middleware::ratelimit::{
    LimitedLogin, LoginHandlers, LoginIdentified, LoginKeyRequest, RateLimiter, limit_key,
};
use crate::request_target::RequestHost;
use crate::stack::prelude::*;
use crate::stack::{GateState, Sessionless, Stacked, gate_fn_with_state};
use arc_swap::ArcSwap;
use axess_identity::TenantId;
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{OriginalUri, Path};
use axum::http::{Request, StatusCode, Version, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use std::borrow::Cow;
use std::collections::HashMap;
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

type Login = RateLimiter<limit_key::LoginIdentifier>;

const BODY: &str = r#"{"username":"victim","password":"g"}"#;

fn peer(n: u8) -> [u8; 4] {
    [198, 51, 100, n]
}

fn tenant(name: &str) -> TenantId {
    axess_identity::testing::tenant(name)
}

/// The bucket key of `victim` in `tenant`, as the login limit lays it out.
fn in_tenant(name: &str) -> String {
    let tenant = tenant(name).to_string();
    format!("login:t:{}:{tenant}:victim", tenant.len())
}

const PER_ACCOUNT: &str = "login:u:victim";

fn store_keys(limiter: &Login) -> Vec<String> {
    let mut keys: Vec<String> = limiter.shared.store.keys();
    keys.sort();
    keys
}

/// A limiter whose tenant is the route parameter `tenant` (or `name`),
/// looked up in `acme` and `other`.
fn by_slug(n: u32) -> Login {
    let tenants = HashMap::from([("acme", tenant("acme")), ("other", tenant("other"))]);
    RateLimiter::by_login_identifier_in_tenant(
        cfg(n),
        16 * 1024,
        move |req: &LoginKeyRequest<'_>| {
            let slug = req
                .path_param("tenant")
                .or_else(|| req.path_param("name"))?;
            tenants.get(slug).copied()
        },
    )
}

async fn login(LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>) -> &'static str {
    "ok"
}

fn json_post(target: &str, ip: [u8; 4]) -> Request<Body> {
    as_served(
        Request::post(target)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(BODY))
            .unwrap(),
        ip,
        None,
    )
}

fn served(router: Router<Stacked<Sessionless>>) -> Router {
    router.with_state(Stacked::new(()))
}

#[tokio::test]
async fn an_http2_authority_names_the_tenant_and_a_disagreeing_host_names_none() {
    let tenants = HashMap::from([("acme.example", tenant("acme"))]);
    let limiter = RateLimiter::by_login_identifier_in_tenant(
        cfg(5),
        16 * 1024,
        move |req: &LoginKeyRequest<'_>| {
            req.host()
                .and_then(|host| tenants.get(host.name()).copied())
        },
    );
    let app = served(Router::new().route("/login", post(login.limit_logins(limiter.clone()))));
    let mut h2 = json_post("https://ACME.example:443/login", peer(1));
    *h2.version_mut() = Version::HTTP_2;
    assert_eq!(send(&app, h2).await, StatusCode::OK);
    assert_eq!(store_keys(&limiter), [in_tenant("acme")]);

    let mut disagreeing = json_post("https://acme.example/login", peer(2));
    *disagreeing.version_mut() = Version::HTTP_2;
    disagreeing
        .headers_mut()
        .insert(header::HOST, "other.example".parse().unwrap());
    assert_eq!(send(&app, disagreeing).await, StatusCode::OK);
    assert_eq!(
        store_keys(&limiter),
        [in_tenant("acme"), PER_ACCOUNT.to_owned()],
        "a host and an authority that disagree name no tenant: the account's own bucket"
    );
}

#[tokio::test]
async fn in_segment_parameters_key_as_their_tenant() {
    let limiter = by_slug(1);
    let app = served(
        Router::new()
            .route(
                "/org-{tenant}/login",
                post(login.limit_logins(limiter.clone())),
            )
            .route(
                "/user_{name}/login",
                post(login.limit_logins(limiter.clone())),
            ),
    );
    assert_eq!(
        send(&app, json_post("/org-acme/login", peer(1))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, json_post("/org-other/login", peer(2))).await,
        StatusCode::OK,
        "one name in two tenants is two buckets"
    );
    assert_eq!(
        send(&app, json_post("/user_acme/login", peer(3))).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let mut expected = [in_tenant("acme"), in_tenant("other")];
    expected.sort();
    assert_eq!(store_keys(&limiter), expected);
}

/// The `tenant` and `rest` parameters each call of a tenant function read.
type ParamReads = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;

#[tokio::test]
async fn a_parameter_that_is_not_utf8_hides_every_parameter() {
    let seen: ParamReads = Arc::default();
    let limiter = {
        let seen = Arc::clone(&seen);
        RateLimiter::by_login_identifier_in_tenant(
            cfg(5),
            16 * 1024,
            move |req: &LoginKeyRequest<'_>| {
                let tenant_slug = req.path_param("tenant").map(str::to_owned);
                seen.lock().unwrap().push((
                    tenant_slug.clone(),
                    req.path_param("rest").map(str::to_owned),
                ));
                (tenant_slug.as_deref() == Some("acme")).then(|| tenant("acme"))
            },
        )
    };
    let app = served(Router::new().route(
        "/t/{tenant}/{*rest}",
        post(login.limit_logins(limiter.clone())),
    ));
    assert_eq!(
        send(&app, json_post("/t/acme/%FF", peer(1))).await,
        StatusCode::OK
    );
    assert_eq!(*seen.lock().unwrap(), [(None, None)]);
    assert_eq!(store_keys(&limiter), [PER_ACCOUNT]);

    let with_path = |_: Path<HashMap<String, String>>,
                     LimitedLogin(Json(_)): LimitedLogin<Json<LoginForm>>| async {
        "ok"
    };
    let counted = by_slug(5);
    let app = served(Router::new().route(
        "/t/{tenant}/{*rest}",
        post(with_path.limit_logins(counted.clone())),
    ));
    assert_eq!(
        send(&app, json_post("/t/acme/%FF", peer(1))).await,
        StatusCode::BAD_REQUEST,
        "the handler's Path refuses before the limit counts"
    );
    assert!(store_keys(&counted).is_empty());
}

#[tokio::test]
async fn a_nested_login_keys_as_its_prefix_s_tenant() {
    let inner =
        |limiter: &Login| Router::new().route("/login", post(login.limit_logins(limiter.clone())));

    let nested = by_slug(1);
    let app = served(Router::new().nest("/t/{tenant}", inner(&nested)));
    assert_eq!(
        send(&app, json_post("/t/acme/login", peer(1))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, json_post("/t/%61cme/login", peer(2))).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(store_keys(&nested), [in_tenant("acme")]);

    let service = by_slug(1);
    let app: Router = Router::new().nest_service("/t/{tenant}", served(inner(&service)));
    assert_eq!(
        send(&app, json_post("/t/acme/login", peer(1))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, json_post("/t/%61cme/login", peer(2))).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(store_keys(&service), [in_tenant("acme")]);

    let in_segment = by_slug(1);
    let app = served(Router::new().nest("/org-{tenant}", inner(&in_segment)));
    assert_eq!(
        send(&app, json_post("/org-acme/login", peer(1))).await,
        StatusCode::OK
    );
    assert_eq!(store_keys(&in_segment), [in_tenant("acme")]);
}

#[tokio::test]
async fn a_nested_login_reads_the_full_path_from_the_original_uri() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let limiter = RateLimiter::by_login_identifier_in_tenant(cfg(1), 16 * 1024, {
        let seen = Arc::clone(&seen);
        move |req: &LoginKeyRequest<'_>| {
            let head = req.head();
            let path = head
                .extensions
                .get::<OriginalUri>()
                .map_or(head.uri.path(), |original| original.path());
            crate::locked::lock(&seen).push((head.uri.path().to_owned(), path.to_owned()));
            let slug = path.trim_start_matches('/').split('/').next()?;
            (slug == "acme").then(|| tenant("acme"))
        }
    });
    let inner = Router::new().route("/login", post(login.limit_logins(limiter.clone())));
    let app = served(Router::new().nest("/acme", inner));

    assert_eq!(
        send(&app, json_post("/acme/login", peer(1))).await,
        StatusCode::OK
    );
    assert_eq!(
        *crate::locked::lock(&seen),
        [("/login".to_owned(), "/acme/login".to_owned())],
        "the nested router strips its prefix from the head; the original URI keeps it"
    );
    assert_eq!(store_keys(&limiter), [in_tenant("acme")]);
}

type Tenants = Arc<ArcSwap<HashMap<Box<str>, TenantId>>>;

fn by_host(tenants: &Tenants) -> Login {
    let tenants = Arc::clone(tenants);
    RateLimiter::by_login_identifier_in_tenant(
        cfg(5),
        16 * 1024,
        move |req: &LoginKeyRequest<'_>| {
            req.host()
                .and_then(|host| tenants.load().get(host.name()).copied())
        },
    )
}

fn at_host(host: &str, ip: [u8; 4]) -> Request<Body> {
    let mut request = json_post("/login", ip);
    request
        .headers_mut()
        .insert(header::HOST, host.parse().unwrap());
    request
}

#[tokio::test]
async fn a_refreshed_map_keys_its_new_tenant_with_no_rebuild() {
    let tenants: Tenants = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let limiter = by_host(&tenants);
    let app = served(Router::new().route("/login", post(login.limit_logins(limiter.clone()))));
    send(&app, at_host("acme.example", peer(1))).await;
    assert_eq!(store_keys(&limiter), [PER_ACCOUNT]);

    tenants.store(Arc::new(HashMap::from([(
        "acme.example".into(),
        tenant("acme"),
    )])));
    send(&app, at_host("acme.example", peer(2))).await;
    assert_eq!(
        store_keys(&limiter),
        [in_tenant("acme"), PER_ACCOUNT.to_owned()]
    );
}

async fn known_host(
    host: Option<RequestHost>,
    GateState(tenants): GateState<Tenants>,
    request: Request<Body>,
    next: Next,
) -> Response {
    match host {
        Some(host) if tenants.load().contains_key(host.name()) => next.run(request).await,
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::test]
async fn an_unknown_host_refused_by_a_gate_counts_nothing() {
    let tenants: Tenants = Arc::new(ArcSwap::from_pointee(HashMap::from([(
        "acme.example".into(),
        tenant("acme"),
    )])));
    let limiter = by_host(&tenants);
    let app = served(
        Router::new().route(
            "/login",
            post(
                login
                    .limit_logins(limiter.clone())
                    .gate(gate_fn_with_state(Arc::clone(&tenants), known_host)),
            ),
        ),
    );
    assert_eq!(
        send(&app, at_host("unknown.example", peer(1))).await,
        StatusCode::NOT_FOUND
    );
    assert!(store_keys(&limiter).is_empty());
    assert_eq!(
        send(&app, at_host("ACME.example", peer(2))).await,
        StatusCode::OK
    );
    assert_eq!(store_keys(&limiter), [in_tenant("acme")]);
}
