//! The second-factor forms share one budget per client address: guesses
//! split between the TOTP form and the recovery-code form draw on one
//! bucket, so splitting them buys no second budget.

use axess_clock::testing::MockClock;
use axess_example_sqlite::models::backend::seed;
use axess_example_sqlite::web::app::{build_router_on, factor_secret_cipher_on};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use tower::ServiceExt;

async fn app() -> axum::Router {
    let clock = MockClock::at_reference();
    let opts = SqliteConnectOptions::from_str("sqlite::memory:")
        .expect("url")
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("connect");
    sqlx::migrate!().run(&pool).await.expect("migrations");
    seed(
        &clock,
        &pool,
        &factor_secret_cipher_on(Arc::new(clock.clone())).expect("cipher"),
    )
    .await
    .expect("seed");
    build_router_on(pool, Arc::new(clock.clone()))
        .await
        .expect("start")
        .0
        .into_test_router("127.0.0.1:50000".parse().unwrap())
}

/// One request from 192.0.2.7 with the cookies held so far; the cookies it
/// sets are kept. Returns the status and the body.
async fn send(
    router: &axum::Router,
    cookies: &mut BTreeMap<String, String>,
    method: &str,
    uri: &str,
    form: Option<Vec<(&str, &str)>>,
) -> (StatusCode, String) {
    let jar = cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let mut req = Request::builder().method(method).uri(uri);
    if !jar.is_empty() {
        req = req.header(header::COOKIE, jar);
    }
    let body = match form {
        Some(fields) => {
            req = req.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            Body::from(serde_urlencoded::to_string(fields).expect("form"))
        }
        None => Body::empty(),
    };
    let mut req = req.body(body).expect("request");
    req.extensions_mut().insert(ConnectInfo(
        "192.0.2.7:50000".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let res = router.clone().oneshot(req).await.expect("infallible");
    for set in res.headers().get_all(header::SET_COOKIE) {
        let pair = set
            .to_str()
            .expect("cookie")
            .split(';')
            .next()
            .expect("pair");
        let (name, value) = pair.split_once('=').expect("name=value");
        cookies.insert(name.to_owned(), value.to_owned());
    }
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .expect("body");
    (status, String::from_utf8(bytes.to_vec()).expect("utf8"))
}

/// The CSRF token of the first form on `uri`.
async fn token_from(
    router: &axum::Router,
    cookies: &mut BTreeMap<String, String>,
    uri: &str,
) -> String {
    let (_, body) = send(router, cookies, "GET", uri, None).await;
    let marker = r#"name="_csrf" value=""#;
    let start = body.find(marker).expect("csrf input") + marker.len();
    body[start..].split('"').next().expect("quote").to_owned()
}

/// Ten guesses split between `/totp` and `/recovery-code` spend the one
/// budget of ten, so the eleventh, at either form, is refused.
#[tokio::test]
async fn guesses_split_across_the_second_factor_forms_spend_one_budget() {
    let router = app().await;
    let mut cookies = BTreeMap::new();
    let token = token_from(&router, &mut cookies, "/login").await;
    for n in 0..10 {
        let path = if n % 2 == 0 {
            "/totp"
        } else {
            "/recovery-code"
        };
        let (status, body) = send(
            &router,
            &mut cookies,
            "POST",
            path,
            Some(vec![("code", "000000"), ("_csrf", token.as_str())]),
        )
        .await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "guess {n} at {path} is within the budget: {body}"
        );
    }
    for path in ["/totp", "/recovery-code"] {
        let (status, body) = send(
            &router,
            &mut cookies,
            "POST",
            path,
            Some(vec![("code", "000000"), ("_csrf", token.as_str())]),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "{path} after ten guesses across both forms: {body}"
        );
    }
}
