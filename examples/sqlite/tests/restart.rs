//! A restart keeps the sessions: the keys that sign the session cookie and
//! seal the stored rows are read from the key files the first start wrote,
//! not drawn again.

use axess_clock::testing::MockClock;
use axess_example_sqlite::models::backend::{SEED_PASSWORD, seed};
use axess_example_sqlite::web::app::{build_router_on, factor_secret_cipher_on};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use tower::ServiceExt;

struct Page {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

/// One database for both starts, seeded, and bob's TOTP secret.
async fn seeded_pool(clock: &MockClock) -> (sqlx::SqlitePool, String) {
    let opts = SqliteConnectOptions::from_str("sqlite::memory:")
        .expect("url")
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("connect");
    sqlx::migrate!().run(&pool).await.expect("migrations");
    let cipher = factor_secret_cipher_on(Arc::new(clock.clone())).expect("cipher");
    let secret = seed(clock, &pool, &cipher).await.expect("seed");
    (pool, secret)
}

/// The application as one start of the binary builds it.
async fn start(pool: &sqlx::SqlitePool, clock: &MockClock) -> axum::Router {
    build_router_on(pool.clone(), Arc::new(clock.clone()))
        .await
        .expect("start")
        .0
        .into_test_router("127.0.0.1:50000".parse().expect("address"))
}

async fn send(
    router: &axum::Router,
    cookies: &mut BTreeMap<String, String>,
    method: &str,
    uri: &str,
    form: Option<Vec<(&str, &str)>>,
) -> Page {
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
        "192.0.2.7:50000"
            .parse::<std::net::SocketAddr>()
            .expect("address"),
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
    let location = res
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().expect("location").to_owned());
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .expect("body");
    Page {
        status,
        location,
        body: String::from_utf8(bytes.to_vec()).expect("utf8"),
    }
}

/// The CSRF token of the form on `page`.
fn token_on(page: &Page) -> String {
    let marker = r#"name="_csrf" value=""#;
    let start = page.body.find(marker).expect("csrf input") + marker.len();
    page.body[start..]
        .split('"')
        .next()
        .expect("quote")
        .to_owned()
}

fn totp_code(secret: &str) -> String {
    let secret = totp_rs::Secret::try_from_base32(secret).expect("base32");
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(secret)
        .build()
        .expect("totp")
        .generate(u64::try_from(MockClock::reference_time().unix_seconds()).expect("after 1970"))
        .to_string()
}

/// A login begun before a restart finishes after it: the password was
/// checked by the first start, and the second start reads the session that
/// says so, takes the TOTP code and signs bob in. Keys drawn afresh at each
/// start would leave the cookie unverifiable and the stored row unreadable,
/// and the second start would answer with the login page.
#[tokio::test]
async fn a_login_begun_before_a_restart_finishes_after_it() {
    let clock = MockClock::at_reference();
    let (pool, secret) = seeded_pool(&clock).await;
    let mut cookies = BTreeMap::new();

    let first = start(&pool, &clock).await;
    let form = send(&first, &mut cookies, "GET", "/login", None).await;
    let token = token_on(&form);
    let login = send(
        &first,
        &mut cookies,
        "POST",
        "/login",
        Some(vec![
            ("identifier", "bob"),
            ("password", SEED_PASSWORD),
            ("_csrf", token.as_str()),
        ]),
    )
    .await;
    assert_eq!(login.location.as_deref(), Some("/totp"), "{}", login.body);
    drop(first);

    let second = start(&pool, &clock).await;
    let page = send(&second, &mut cookies, "GET", "/totp", None).await;
    assert_eq!(
        page.status,
        StatusCode::OK,
        "the session did not survive the restart: {:?} {}",
        page.location,
        page.body
    );
    let token = token_on(&page);
    let code = totp_code(&secret);
    let finish = send(
        &second,
        &mut cookies,
        "POST",
        "/totp",
        Some(vec![("code", code.as_str()), ("_csrf", token.as_str())]),
    )
    .await;
    assert_eq!(
        finish.location.as_deref(),
        Some("/dashboard"),
        "{}",
        finish.body
    );
    let dashboard = send(&second, &mut cookies, "GET", "/dashboard", None).await;
    assert_eq!(dashboard.status, StatusCode::OK, "{}", dashboard.body);
}
