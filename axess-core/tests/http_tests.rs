//! HTTP-level tests for Sessions, macros, and cookie round-trips.
//!
//! Uses `tower::ServiceExt::oneshot` to test the full Axum middleware stack
//! without binding a TCP port.
//!
//! Gated on the `memory` feature because the entire suite is built around
//! `MemorySessionStore` for round-tripping. Without the feature, the test
//! binary compiles as empty rather than failing on missing types.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::testing::fixtures as common;

use axess_core::session::{
    binding::UserAgentBinding, extractor::AuthSession, layer::Sessions, store::MemorySessionStore,
};
use axess_core::testing::AuthSessionTestExt;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use std::time::Duration;
use tower::ServiceExt;

fn test_router() -> Router {
    let clock = common::test_clock();
    let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
    let signing_key = axess_core::testing::test_key(42);
    let session_layer = Sessions::without_registry_insecure(
        store,
        axess_core::session::SigningKey::try_from(signing_key).unwrap(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false);

    axess_core::testing::fixtures::serve_session_only(
        Router::new()
            .route("/set", get(set_handler))
            .route("/get", get(get_handler))
            .route("/authed", get(authed_handler)),
        session_layer,
    )
}

async fn set_handler(session: AuthSession) -> impl IntoResponse {
    assert!(
        session
            .set_custom("test_key", serde_json::json!("hello"))
            .await
    );
    "set"
}

async fn get_handler(session: AuthSession) -> impl IntoResponse {
    let val = session.get_custom("test_key").await;
    match val {
        Some(v) => format!("got: {v}"),
        None => "empty".to_string(),
    }
}

async fn authed_handler(session: AuthSession) -> impl IntoResponse {
    if session.is_authenticated().await {
        (StatusCode::OK, "authenticated")
    } else {
        (StatusCode::UNAUTHORIZED, "not authenticated")
    }
}

// ── Sessions basic tests ─────────────────────────────────────────────────

#[tokio::test]
async fn session_layer_sets_cookie_on_first_request() {
    let app = test_router();

    let response = app
        .oneshot(Request::get("/set").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let set_cookie = response.headers().get(header::SET_COOKIE);
    assert!(set_cookie.is_some(), "first request should set a cookie");

    let cookie_str = set_cookie.unwrap().to_str().unwrap();
    assert!(
        cookie_str.contains("axess.sid="),
        "cookie should have axess.sid name"
    );
    assert!(cookie_str.contains("HttpOnly"), "cookie should be HttpOnly");
    assert!(
        cookie_str.contains("SameSite=Lax"),
        "cookie should be SameSite=Lax"
    );
    assert!(
        cookie_str.contains("Max-Age="),
        "cookie should have Max-Age"
    );
    assert!(cookie_str.contains("Path=/"), "cookie should have Path=/");
}

#[tokio::test]
async fn session_cookie_contains_hmac_signature() {
    let app = test_router();

    let response = app
        .oneshot(Request::get("/set").body(Body::empty()).unwrap())
        .await
        .unwrap();

    let cookie_str = response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();

    // Extract the cookie value (before the first ';').
    let cookie_value = cookie_str
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("axess.sid=")
        .unwrap();

    // Cookie format: base64url(session_id).base64url(hmac)
    assert!(
        cookie_value.contains('.'),
        "cookie should contain a dot separator"
    );
    let parts: Vec<&str> = cookie_value.split('.').collect();
    assert_eq!(parts.len(), 2, "cookie should have exactly two parts");
    assert!(!parts[0].is_empty(), "session ID part should not be empty");
    assert!(!parts[1].is_empty(), "HMAC part should not be empty");
}

#[tokio::test]
async fn unmodified_session_does_not_set_cookie() {
    let clock = common::test_clock();
    let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
    let signing_key = axess_core::testing::test_key(42);
    let session_layer = Sessions::without_registry_insecure(
        store,
        axess_core::session::SigningKey::try_from(signing_key).unwrap(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_secure(false);

    let app = axess_core::testing::fixtures::serve_session_only(
        Router::new()
            // Reading the id keeps the session, so a cookieless first request
            // stores it and sets a cookie.
            .route(
                "/noop",
                get(|session: AuthSession| async move {
                    session.session_key().await;
                    "noop"
                }),
            ),
        session_layer,
    );

    // First request; creates session, sets cookie.
    let resp1 = app
        .clone()
        .oneshot(Request::get("/noop").body(Body::empty()).unwrap())
        .await
        .unwrap();

    let cookie = resp1.headers().get(header::SET_COOKIE);
    // A first request that needs its session sets a cookie.
    assert!(cookie.is_some());

    // Extract the cookie to send on the second request.
    let cookie_header = cookie.unwrap().to_str().unwrap();
    let cookie_value = cookie_header.split(';').next().unwrap();

    // Second request with the cookie; session exists, not modified → no Set-Cookie.
    let resp2 = app
        .oneshot(
            Request::get("/noop")
                .header(header::COOKIE, cookie_value)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let set_cookie2 = resp2.headers().get(header::SET_COOKIE);
    assert!(
        set_cookie2.is_none(),
        "unmodified session should not produce Set-Cookie"
    );
}

// ── The save / cycle decision of SessionService::call. In
//
//      let session_changed =
//          guard.modified || guard.regenerate || existing_id.is_none();
//
//    either `||` written `&&` would save a changed session only when all
//    three held; the same holds for the `max_custom_bytes` clamp. The
//    tests below
//    drive the public Axum stack so the assertions land on the
//    on-the-wire behaviour, not the private fields. ───────────────────

/// Modified-only session must persist its data across requests.
///
/// Kills `replace || with && in let session_changed = guard.modified || …`.
/// Under that mutation `session_changed` would only become
/// true when *all three* conditions held (modified + regenerate + new),
/// which is almost never. A second request with the same cookie would
/// then see an empty session; exactly what this test forbids.
#[tokio::test]
async fn modified_only_session_round_trips_value() {
    let app = test_router();

    // First request: GET /set mutates `data.custom["test_key"]`. Cookie
    // is issued because the session is brand new (existing_id is None,
    // modified is true).
    let resp1 = app
        .clone()
        .oneshot(Request::get("/set").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie_value = resp1
        .headers()
        .get(header::SET_COOKIE)
        .expect("first request must set a cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Second request: replay the cookie on a no-op route, then come
    // back through GET /get. If the modified-path save was elided on
    // request 1 (the mutation), GET /get returns "empty" because the
    // store has no row for this id.
    let resp2 = app
        .oneshot(
            Request::get("/get")
                .header(header::COOKIE, cookie_value)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp2.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp2.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body_str = std::str::from_utf8(&body).unwrap();
    assert!(
        body_str.contains("hello"),
        "modified-only save was elided; second request saw {body_str:?} \
         instead of the mutation written by the first request"
    );
}

/// The `max_custom_bytes` clamp must actually clamp.
///
/// Kills `> with ==` / `> with <` / `> with >=` mutations on
/// `if custom_size > config.max_custom_bytes` and the
/// upstream `if config.max_custom_bytes > 0 && guard.modified`.
/// The handler writes a payload above the configured
/// limit and the test asserts that, by request 2, the custom field
/// has been cleared by the layer.
#[tokio::test]
async fn oversized_custom_data_is_cleared_on_save() {
    let clock = common::test_clock();
    let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
    let signing_key = axess_core::testing::test_key(13);
    let session_layer = Sessions::without_registry_insecure(
        store,
        axess_core::session::SigningKey::try_from(signing_key).unwrap(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false)
    .with_max_custom_bytes(32);

    async fn fat_set(session: AuthSession) -> impl IntoResponse {
        // A small write marks the session modified; the ~256 byte payload is
        // comfortably above the 32-byte clamp.
        assert!(session.set_custom("k", serde_json::json!(1)).await);
        assert!(
            !session
                .set_custom("payload", serde_json::Value::String("x".repeat(256)))
                .await
        );
        "fat-set"
    }
    async fn read_payload(session: AuthSession) -> impl IntoResponse {
        let v = session.get_custom("payload").await;
        match v {
            Some(serde_json::Value::String(s)) => format!("len={}", s.len()),
            Some(_) => "non-string".to_string(),
            None => "cleared".to_string(),
        }
    }

    let app = axess_core::testing::fixtures::serve_session_only(
        Router::new()
            .route("/fat-set", get(fat_set))
            .route("/read", get(read_payload)),
        session_layer,
    );

    let resp1 = app
        .clone()
        .oneshot(Request::get("/fat-set").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie = resp1
        .headers()
        .get(header::SET_COOKIE)
        .expect("first request sets a cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let resp2 = app
        .oneshot(
            Request::get("/read")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp2.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body_str = std::str::from_utf8(&body).unwrap();
    assert_eq!(
        body_str, "cleared",
        "oversized custom data was not clamped; \
         layer returned {body_str:?} instead of `cleared`"
    );
}

/// `max_custom_bytes = 0` MUST disable the clamp entirely.
///
/// Kills the `> with <` and `> with >=` mutations on `max_custom_bytes
/// > 0`. Under those mutations the clamp would either fire
/// universally (clearing every payload regardless of size) or never
/// fire (no protection). With limit set to 0, the documented contract
/// is "no clamp"; the test asserts a multi-KB payload survives.
#[tokio::test]
async fn max_custom_bytes_zero_disables_clamp() {
    let clock = common::test_clock();
    let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
    let signing_key = axess_core::testing::test_key(13);
    let session_layer = Sessions::without_registry_insecure(
        store,
        axess_core::session::SigningKey::try_from(signing_key).unwrap(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false)
    .with_max_custom_bytes(0); // disabled

    async fn fat_set(session: AuthSession) -> impl IntoResponse {
        assert!(
            session
                .set_custom("payload", serde_json::Value::String("y".repeat(2048)))
                .await
        );
        "fat-set"
    }
    async fn read_payload(session: AuthSession) -> impl IntoResponse {
        let v = session.get_custom("payload").await;
        match v {
            Some(serde_json::Value::String(s)) => format!("len={}", s.len()),
            Some(_) => "non-string".to_string(),
            None => "cleared".to_string(),
        }
    }

    let app = axess_core::testing::fixtures::serve_session_only(
        Router::new()
            .route("/fat-set", get(fat_set))
            .route("/read", get(read_payload)),
        session_layer,
    );

    let resp1 = app
        .clone()
        .oneshot(Request::get("/fat-set").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie = resp1
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let resp2 = app
        .oneshot(
            Request::get("/read")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp2.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body_str = std::str::from_utf8(&body).unwrap();
    assert_eq!(
        body_str, "len=2048",
        "max_custom_bytes=0 must disable the clamp; \
         layer returned {body_str:?}"
    );
}

// ── Session binding tests ───────────────────────────────────────────────────

fn binding_sessions() -> Sessions<MemorySessionStore> {
    let clock = common::test_clock();
    let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
    let signing_key = axess_core::testing::test_key(42);
    Sessions::without_registry_insecure(
        store,
        axess_core::session::SigningKey::try_from(signing_key).unwrap(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock)
    .with_ttl(Duration::from_secs(3600))
    .with_secure(false)
    .with_binding(UserAgentBinding)
}

fn binding_router() -> Router {
    axess_core::testing::fixtures::serve_session_only(
        Router::new()
            .route("/login", post(login_handler))
            .route("/check", get(check_handler)),
        binding_sessions(),
    )
}

async fn login_handler(session: AuthSession) -> impl IntoResponse {
    let uid = axess_core::authn::ids::testing::user("user1");
    let tid = axess_core::authn::ids::testing::tenant("tenant1");
    session.set_authenticated(uid, tid, common::start()).await;
    "logged in"
}

async fn check_handler(session: AuthSession) -> impl IntoResponse {
    if session.is_authenticated().await {
        (StatusCode::OK, "authenticated")
    } else {
        (StatusCode::UNAUTHORIZED, "not authenticated")
    }
}

/// Extract the cookie value from a Set-Cookie header for replay in subsequent requests.
fn extract_cookie(response: &axum::http::Response<Body>) -> String {
    response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn binding_allows_same_user_agent() {
    let app = binding_router();

    // 1. Login with User-Agent "TestBrowser/1.0".
    let resp = app
        .clone()
        .oneshot(
            Request::post("/login")
                .header(header::USER_AGENT, "TestBrowser/1.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = extract_cookie(&resp);

    // 2. Check with the SAME User-Agent; should still be authenticated.
    let resp = app
        .oneshot(
            Request::get("/check")
                .header(header::COOKIE, &cookie)
                .header(header::USER_AGENT, "TestBrowser/1.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn binding_invalidates_on_different_user_agent() {
    let app = binding_router();

    // 1. Login with User-Agent "BrowserA".
    let resp = app
        .clone()
        .oneshot(
            Request::post("/login")
                .header(header::USER_AGENT, "BrowserA")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = extract_cookie(&resp);

    // 2. Replay cookie with a DIFFERENT User-Agent; session should be invalidated.
    let resp = app
        .oneshot(
            Request::get("/check")
                .header(header::COOKIE, &cookie)
                .header(header::USER_AGENT, "BrowserB")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn binding_not_set_for_unauthenticated_sessions() {
    let clock = common::test_clock();
    let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
    let signing_key = axess_core::testing::test_key(42);
    let session_layer = Sessions::without_registry_insecure(
        store.clone(),
        axess_core::session::SigningKey::try_from(signing_key).unwrap(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_secure(false)
    .with_binding(UserAgentBinding);

    let app = axess_core::testing::fixtures::serve_session_only(
        Router::new().route(
            "/noop",
            get(|session: AuthSession| async move {
                // Just read the data to verify fingerprint is None for guests.
                let data = session.data().await;
                if data.fingerprint.is_some() {
                    "has_binding"
                } else {
                    "no_binding"
                }
            }),
        ),
        session_layer,
    );

    let resp = app
        .oneshot(
            Request::get("/noop")
                .header(header::USER_AGENT, "TestBrowser")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    assert_eq!(&body[..], b"no_binding");
}

/// A session that logged in on a request without a User-Agent is bound to
/// "no User-Agent": a replay that does send one fails the binding.
#[tokio::test]
async fn binding_holds_for_a_session_that_logged_in_without_a_user_agent() {
    let app = binding_router();

    let resp = app
        .clone()
        .oneshot(Request::post("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = extract_cookie(&resp);

    let replay = app
        .clone()
        .oneshot(
            Request::get("/check")
                .header(header::COOKIE, &cookie)
                .header(header::USER_AGENT, "Thief/1.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        replay.status(),
        StatusCode::UNAUTHORIZED,
        "a replay with a User-Agent passed a session bound to none"
    );

    let same = app
        .oneshot(
            Request::get("/check")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(same.status(), StatusCode::OK);
}

/// A handler that clears a bound session and signs somebody in within the
/// same request leaves a session bound to that request's client: a replay
/// from another client fails.
#[tokio::test]
async fn binding_survives_a_clear_and_a_login_in_one_request() {
    let app = axess_core::testing::fixtures::serve_session_only(
        Router::new()
            .route("/login", post(login_handler))
            .route(
                "/switch",
                post(|session: AuthSession| async move {
                    session.clear().await;
                    login_handler(session).await
                }),
            )
            .route("/check", get(check_handler)),
        binding_sessions(),
    );
    let send = |request: Request<Body>| app.clone().oneshot(request);
    let with = |builder: axum::http::request::Builder, ua: &str, cookie: &str| {
        builder
            .header(header::USER_AGENT, ua)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap()
    };

    let first = send(with(Request::post("/login"), "Owner/1.0", ""))
        .await
        .unwrap();
    let cookie = extract_cookie(&first);
    let switched = send(with(Request::post("/switch"), "Owner/1.0", &cookie))
        .await
        .unwrap();
    assert_eq!(switched.status(), StatusCode::OK);
    let cookie = extract_cookie(&switched);

    let thief = send(with(Request::get("/check"), "Thief/1.0", &cookie))
        .await
        .unwrap();
    assert_eq!(
        thief.status(),
        StatusCode::UNAUTHORIZED,
        "a session signed in after a clear was stored bound to no client"
    );
}

/// An authenticated session stored before binding was turned on has no
/// fingerprint. The first request after binding is on binds it to that
/// client; a replay from another client then fails.
#[tokio::test]
async fn binding_turned_on_later_binds_an_existing_authenticated_session() {
    let clock = common::test_clock();
    let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
    let signing_key = axess_core::testing::test_key(42);
    let unbound = axess_core::testing::fixtures::serve_session_only(
        Router::new().route("/login", post(login_handler)),
        Sessions::without_registry_insecure(
            store.clone(),
            axess_core::session::SigningKey::try_from(signing_key).unwrap(),
            axess_core::session::UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false),
    );
    let bound = axess_core::testing::fixtures::serve_session_only(
        Router::new().route("/check", get(check_handler)),
        Sessions::without_registry_insecure(
            store,
            axess_core::session::SigningKey::try_from(signing_key).unwrap(),
            axess_core::session::UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false)
        .with_binding(UserAgentBinding),
    );

    let resp = unbound
        .oneshot(Request::post("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie = extract_cookie(&resp);

    let check = |ua: &'static str| {
        let app = bound.clone();
        let cookie = cookie.clone();
        async move {
            app.oneshot(
                Request::get("/check")
                    .header(header::COOKIE, cookie)
                    .header(header::USER_AGENT, ua)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    assert_eq!(check("Owner/1.0").await, StatusCode::OK);
    assert_eq!(
        check("Thief/1.0").await,
        StatusCode::UNAUTHORIZED,
        "an authenticated session with no fingerprint was never bound"
    );
}

// The authentication gates, `AuthGate::authenticated` and
// `AuthGate::partial`, are tested through the `axess` facade's paths, the
// ones adopters use, in axess/tests/macro_tests.rs.

// ── Sessions + DeviceResolver wiring ─────────────────────────────

#[cfg(feature = "device")]
mod device_resolver_wiring {
    use super::*;
    use axess_core::device::{BoundDevice, DeviceId, DeviceResolver, ResolveContext};

    /// Test resolver that hands out a fixed [`DeviceId`] regardless of input.
    /// Mirrors a production resolver's contract closely enough to exercise
    /// the layer's stamp + persist path, without dragging in a real
    /// `DeviceStore`.
    struct StaticResolver(DeviceId);

    impl DeviceResolver for StaticResolver {
        type Error = std::convert::Infallible;
        async fn resolve(
            &self,
            cx: &ResolveContext<'_>,
        ) -> Result<Option<BoundDevice>, Self::Error> {
            tracing::trace!(method = %cx.method(), "StaticResolver: returning fixed device id");
            Ok(Some(self.0.into()))
        }
    }

    /// Resolver that always returns `Ok(None)` so the layer's "no resolver
    /// outcome → leave None" branch is exercised even when a resolver is
    /// configured.
    struct NoneResolver;

    impl DeviceResolver for NoneResolver {
        type Error = std::convert::Infallible;
        async fn resolve(
            &self,
            cx: &ResolveContext<'_>,
        ) -> Result<Option<BoundDevice>, Self::Error> {
            tracing::trace!(method = %cx.method(), "NoneResolver: returning None");
            Ok(None)
        }
    }

    /// Reflects the session's current `device_id` back as the response
    /// body, so tests can assert on what the handler observed.
    async fn reflect_device_handler(session: AuthSession) -> impl IntoResponse {
        match session.data().await.device_id {
            Some(id) => format!("device={id}"),
            None => "device=none".to_string(),
        }
    }

    fn router_with_resolver<R: DeviceResolver>(resolver: R) -> Router {
        let clock = common::test_clock();
        let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
        let signing_key = axess_core::testing::test_key(42);
        let session_layer = Sessions::without_registry_insecure(
            store,
            axess_core::session::SigningKey::try_from(signing_key).unwrap(),
            axess_core::session::UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false)
        .with_device_resolver(resolver);

        axess_core::testing::fixtures::serve_session_only(
            Router::new().route("/reflect", get(reflect_device_handler)),
            session_layer,
        )
    }

    #[tokio::test]
    async fn resolver_some_stamps_device_id_visible_to_handler() {
        let id = axess_core::authn::ids::testing::device("dev-abc-123");
        let app = router_with_resolver(StaticResolver(id));

        let resp = app
            .oneshot(Request::get("/reflect").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            format!("device={id}"),
            "handler must observe the device_id stamped by the resolver"
        );
    }

    #[tokio::test]
    async fn resolver_none_leaves_device_id_unset() {
        let app = router_with_resolver(NoneResolver);

        let resp = app
            .oneshot(Request::get("/reflect").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "device=none",
            "Ok(None) from the resolver must not stamp a device_id"
        );
    }

    #[tokio::test]
    async fn no_resolver_configured_leaves_device_id_unset() {
        let clock = common::test_clock();
        // Sessions without `with_device_resolver`; the device-id
        // column stays None even when the `device` feature is on.
        let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
        let signing_key = axess_core::testing::test_key(42);
        let session_layer = Sessions::without_registry_insecure(
            store,
            axess_core::session::SigningKey::try_from(signing_key).unwrap(),
            axess_core::session::UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false);
        let app = axess_core::testing::fixtures::serve_session_only(
            Router::new().route("/reflect", get(reflect_device_handler)),
            session_layer,
        );

        let resp = app
            .oneshot(Request::get("/reflect").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64).await.unwrap();
        assert_eq!(std::str::from_utf8(&body).unwrap(), "device=none");
    }

    /// A resolver that binds a device on its first call and fails on every
    /// later one, as a device store does during an outage.
    struct FailingLaterResolver {
        id: DeviceId,
        calls: std::sync::atomic::AtomicUsize,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("device store unavailable")]
    struct StoreDown;

    impl DeviceResolver for FailingLaterResolver {
        type Error = StoreDown;
        async fn resolve(
            &self,
            _: &ResolveContext<'_>,
        ) -> Result<Option<BoundDevice>, Self::Error> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                Ok(Some(self.id.into()))
            } else {
                Err(StoreDown)
            }
        }
    }

    /// Stamps the session with the stored device and, by asking for its id,
    /// has the session persisted so the device binding is saved.
    async fn persist_and_reflect_handler(session: AuthSession) -> impl IntoResponse {
        session.session_key().await;
        reflect_device_handler(session).await
    }

    /// Signs a user in on the session, which persists it with the device
    /// stamped on it, and reflects the device.
    async fn sign_in_and_reflect_handler(session: AuthSession) -> impl IntoResponse {
        let user = axess_core::authn::ids::testing::user("user1");
        let tenant = axess_core::authn::ids::testing::tenant("tenant1");
        session
            .set_authenticated(user, tenant, common::start())
            .await;
        reflect_device_handler(session).await
    }

    /// A resolver failure leaves a signed-in session's device binding as it
    /// was: a transient fault in the device store must not strip the device
    /// from a session that had one, and the untouched session is not
    /// rewritten.
    #[tokio::test]
    async fn a_resolver_failure_keeps_the_stored_device_binding() {
        let clock = common::test_clock();
        let id = axess_core::authn::ids::testing::device("dev-kept-on-fault");
        let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
        let session_layer = Sessions::without_registry_insecure(
            store,
            axess_core::testing::test_signing_key(42),
            axess_core::session::UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false)
        .with_device_resolver(FailingLaterResolver {
            id,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let app = axess_core::testing::fixtures::serve_session_only(
            Router::new()
                .route("/sign-in", get(sign_in_and_reflect_handler))
                .route("/reflect", get(persist_and_reflect_handler)),
            session_layer,
        );

        let first = app
            .clone()
            .oneshot(Request::get("/sign-in").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let cookie = first
            .headers()
            .get(header::SET_COOKIE)
            .expect("the persisted session sets a cookie")
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let body = axum::body::to_bytes(first.into_body(), 64).await.unwrap();
        assert_eq!(std::str::from_utf8(&body).unwrap(), format!("device={id}"));

        let second = app
            .oneshot(
                Request::get("/reflect")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::OK);
        let body = axum::body::to_bytes(second.into_body(), 64).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            format!("device={id}"),
            "a resolver error must keep the session's stored device"
        );
    }

    /// A resolver that answers with the next of its devices on each call,
    /// and with the last one from then on.
    struct SequenceResolver {
        ids: Vec<DeviceId>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl DeviceResolver for SequenceResolver {
        type Error = std::convert::Infallible;
        async fn resolve(
            &self,
            _: &ResolveContext<'_>,
        ) -> Result<Option<BoundDevice>, Self::Error> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let id = self.ids[call.min(self.ids.len() - 1)];
            Ok(Some(id.into()))
        }
    }

    /// The session carries the device its latest request resolved to: when
    /// the resolver answers with another device, the stored one is replaced,
    /// though neither is proven.
    #[tokio::test]
    async fn a_session_whose_request_resolves_to_another_device_carries_the_new_one() {
        let clock = common::test_clock();
        let first_id = axess_core::authn::ids::testing::device("dev-first");
        let second_id = axess_core::authn::ids::testing::device("dev-second");
        let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
        let session_layer = Sessions::without_registry_insecure(
            store,
            axess_core::testing::test_signing_key(42),
            axess_core::session::UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false)
        .with_device_resolver(SequenceResolver {
            ids: vec![first_id, second_id],
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let app = axess_core::testing::fixtures::serve_session_only(
            Router::new().route("/reflect", get(persist_and_reflect_handler)),
            session_layer,
        );

        let first = app
            .clone()
            .oneshot(Request::get("/reflect").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let cookie = first
            .headers()
            .get(header::SET_COOKIE)
            .expect("the persisted session sets a cookie")
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let body = axum::body::to_bytes(first.into_body(), 64).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            format!("device={first_id}")
        );

        for _ in 0..2 {
            let later = app
                .clone()
                .oneshot(
                    Request::get("/reflect")
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = axum::body::to_bytes(later.into_body(), 64).await.unwrap();
            assert_eq!(
                std::str::from_utf8(&body).unwrap(),
                format!("device={second_id}")
            );
        }
    }

    #[tokio::test]
    async fn a_device_stamp_alone_does_not_persist_a_fresh_session() {
        // First request: the resolver stamps Some(id) on a session that has
        // no stored row yet. The stamp is carried in memory and saved only
        // when something else changes the session, so a cookieless request
        // stores nothing and issues no cookie.
        let id = axess_core::authn::ids::testing::device("dev-persist-test");
        let app = router_with_resolver(StaticResolver(id));

        let resp = app
            .oneshot(Request::get("/reflect").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers().get(header::SET_COOKIE).is_none(),
            "a device stamp must not by itself create a stored session"
        );
    }
}

/// The session cookie is read whatever cookies stand beside it. The CSRF and
/// device cookies are read by the same function.
#[tokio::test]
async fn a_session_is_found_beside_any_cookie_a_browser_may_send() {
    let app = test_router();
    let set = Request::get("/set").body(Body::empty()).unwrap();
    let answer = app.clone().oneshot(set).await.unwrap();
    let sid = answer.headers()[header::SET_COOKIE].to_str().unwrap();
    let sid = sid.split(';').next().unwrap();

    let mut lost = Vec::new();
    for sent in axess_testing::cookie_fields::beside(sid) {
        let mut request = Request::get("/get");
        for field in &sent.fields {
            request = request.header(header::COOKIE, field.as_slice());
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = app.clone().oneshot(request).await.unwrap();
        let body = axum::body::to_bytes(answer.into_body(), 4096).await;
        if body.unwrap() != "got: \"hello\"" {
            lost.push(sent.name);
        }
    }
    assert!(lost.is_empty(), "the session is lost beside: {lost:#?}");
}
