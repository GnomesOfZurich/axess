//! The device-key routes as a session assembly mounts them: answered inside
//! the session layer, let through CSRF without a token, behind the limiter
//! they were mounted with or with no limit by name, inside every gate of the
//! assembly's slot, beside the application's fallback, which stays the
//! application's, and not answered when the key policy is `Off`.

#![cfg(all(feature = "memory", feature = "testing", feature = "device-keys"))]

use std::sync::Arc;
use std::time::Duration;

use axess_core::device_key::{DeviceKeyConfig, DeviceKeyService, KeyBindingPolicy};
use axess_core::middleware::csrf::CsrfConfig;
use axess_core::principal::SessionPrincipals;
use axess_core::session::store::MemorySessionStore;
use axess_core::session::{Devices, Sessions};
use axess_core::stack::{
    AuthStack, Guarded, RouterGates, SessionOnly, Sessionless, Stacked, gate_fn,
};
use axess_core::testing::MockClock;
use axess_core::testing::fixtures::{TEST_PEER, test_clock};
use axess_core::testing::{test_edge, test_sessions};
use axess_core::{MemoryDeviceStore, NoopDeviceResolver};
use axess_core::{RateLimitConfig, RateLimiter, limit_key};
use axess_factors::key_proof::browser_draft as draft;
use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use tower::ServiceExt;

const ORIGIN: &str = "https://app.example";
const HOST: &str = "app.example";
/// A device of a tenant that no store holds: the refresh path answers that
/// its session has ended, which only the key route's handler says.
const NAMED_DEVICE: &str =
    "0b0b0b0b-0000-4000-8000-000000000002.0d0d0d0d-0000-4000-8000-000000000004";

fn keys(policy: KeyBindingPolicy) -> DeviceKeyService<MemoryDeviceStore> {
    DeviceKeyService::new(
        MemoryDeviceStore::new(),
        DeviceKeyConfig::new(ORIGIN).with_policy(policy),
    )
    .expect("the configuration stands")
}

/// Sessions over a fresh store on `clock`, with a device resolver.
fn sessions(clock: &MockClock) -> Sessions<MemorySessionStore, Devices> {
    test_sessions(MemorySessionStore::new().with_clock(Arc::new(clock.clone())))
        .with_clock(clock.clone())
        .with_device_resolver(NoopDeviceResolver)
}

/// A limiter of `max_requests` a minute per client address, on `clock`.
fn limiter(clock: &MockClock, max_requests: u32) -> RateLimiter<limit_key::ClientAddress> {
    RateLimiter::by_client_address(
        RateLimitConfig::builder()
            .max_requests(max_requests)
            .window(Duration::from_secs(60))
            .clock(clock.clone())
            .build(),
    )
}

fn guarded_routes() -> Router<Stacked<Guarded>> {
    Router::new()
        .route("/act", post(|| async { "done" }))
        .route("/read", get(|| async { "read" }))
}

fn session_only_routes() -> Router<Stacked<SessionOnly>> {
    Router::new().route("/act", post(|| async { "done" }))
}

fn serve(routes: Router<Stacked<Sessionless>>) -> Router {
    AuthStack::new((), test_edge())
        .edge(routes)
        .serve()
        .into_test_router(TEST_PEER)
}

/// The guarded routes with the key routes mounted behind a limiter of
/// `max_requests` a minute, inside CSRF and the sessions, all on `clock`.
fn guarded_with_keys(clock: &MockClock, policy: KeyBindingPolicy, max_requests: u32) -> Router {
    let stack = AuthStack::new((), test_edge());
    serve(
        stack
            .guarded(guarded_routes())
            .device_keys(keys(policy), |routes| {
                routes.gate(limiter(clock, max_requests))
            })
            .csrf(CsrfConfig::new([7; 32]))
            .sessions(sessions(clock), SessionPrincipals::session())
            .expect("the settings stand"),
    )
}

/// A `POST` to `path` as a browser's key refresh sends it: the device named,
/// no session, no CSRF token.
async fn post_to(app: &Router, path: &str) -> (StatusCode, String) {
    let request = Request::post(path)
        .header(header::HOST, HOST)
        .header(draft::SESSION_ID_HEADER, NAMED_DEVICE)
        .body(Body::empty())
        .expect("a request");
    let response = app.clone().oneshot(request).await.expect("an answer");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .expect("a body");
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// What `app` answers a `GET` to `path` with no session.
async fn get_from(app: &Router, path: &str) -> StatusCode {
    let request = Request::get(path)
        .header(header::HOST, HOST)
        .body(Body::empty())
        .expect("a request");
    app.clone()
        .oneshot(request)
        .await
        .expect("an answer")
        .status()
}

/// What the refresh path answers for a device no store holds.
fn ended() -> (StatusCode, String) {
    (
        StatusCode::from_u16(draft::ENDED_STATUS).expect("a status"),
        draft::ENDED_BODY.to_owned(),
    )
}

fn refresh_path() -> String {
    keys(KeyBindingPolicy::Prefer)
        .config()
        .refresh_path()
        .to_owned()
}

/// A request to a key path reaches its handler through the session layer
/// and CSRF with no token, since the session layer marks it; a `POST` to any
/// other guarded route is still refused by CSRF.
#[tokio::test]
async fn the_key_routes_answer_inside_the_sessions_and_csrf_lets_them_through() {
    let clock = test_clock();
    let app = guarded_with_keys(&clock, KeyBindingPolicy::Prefer, 100);
    assert_eq!(post_to(&app, &refresh_path()).await, ended());
    assert_eq!(post_to(&app, "/act").await.0, StatusCode::FORBIDDEN);
}

/// The limiter the key routes were mounted with counts every request to
/// them, and nothing else: a request to another route or to no route is
/// neither counted nor limited, before the bucket is spent or after.
#[tokio::test]
async fn the_key_routes_are_limited_by_the_limiter_they_were_mounted_with() {
    let clock = test_clock();
    let app = guarded_with_keys(&clock, KeyBindingPolicy::Prefer, 2);
    let mut answers = Vec::new();
    for _ in 0..3 {
        answers.push(get_from(&app, "/nowhere").await);
        answers.push(get_from(&app, "/read").await);
    }
    assert_eq!(
        answers,
        [StatusCode::NOT_FOUND, StatusCode::OK].repeat(3),
        "the requests before the key routes' are not counted"
    );
    let refresh = refresh_path();
    assert_eq!(post_to(&app, &refresh).await, ended());
    assert_eq!(post_to(&app, &refresh).await, ended());
    assert_eq!(
        post_to(&app, &refresh).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        [
            get_from(&app, "/nowhere").await,
            get_from(&app, "/read").await
        ],
        [StatusCode::NOT_FOUND, StatusCode::OK],
        "a spent bucket limits no request to another route or to none"
    );
}

/// The session-only assembly mounts the key routes too, and the mount with
/// no limit of its own serves every request to them.
#[tokio::test]
async fn the_session_only_assembly_mounts_the_key_routes_limited_or_not() {
    let clock = test_clock();
    let stack = AuthStack::new((), test_edge());
    let limited = serve(
        stack
            .session_without_csrf(session_only_routes())
            .device_keys(keys(KeyBindingPolicy::Prefer), |routes| {
                routes.gate(limiter(&clock, 1))
            })
            .sessions(sessions(&clock), SessionPrincipals::session())
            .expect("the settings stand"),
    );
    let refresh = refresh_path();
    assert_eq!(post_to(&limited, &refresh).await, ended());
    assert_eq!(
        post_to(&limited, &refresh).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    let unlimited = serve(
        stack
            .session_without_csrf(session_only_routes())
            .device_keys_without_rate_limit(keys(KeyBindingPolicy::Prefer))
            .sessions(sessions(&clock), SessionPrincipals::session())
            .expect("the settings stand"),
    );
    for _ in 0..5 {
        assert_eq!(post_to(&unlimited, &refresh).await, ended());
    }
}

async fn refuse(_: Request, _: Next) -> Response {
    StatusCode::IM_A_TEAPOT.into_response()
}

/// A gate in the session-only slot stands in front of the key routes,
/// whether it was added before or after they were mounted.
#[tokio::test]
async fn a_slot_gate_covers_the_key_routes_whichever_came_first() {
    let clock = test_clock();
    let stack = AuthStack::new((), test_edge());
    let gate_first = serve(
        stack
            .session_without_csrf(session_only_routes())
            .gate(gate_fn(refuse))
            .device_keys_without_rate_limit(keys(KeyBindingPolicy::Prefer))
            .sessions(sessions(&clock), SessionPrincipals::session())
            .expect("the settings stand"),
    );
    let keys_first = serve(
        stack
            .session_without_csrf(session_only_routes())
            .device_keys_without_rate_limit(keys(KeyBindingPolicy::Prefer))
            .gate(gate_fn(refuse))
            .sessions(sessions(&clock), SessionPrincipals::session())
            .expect("the settings stand"),
    );
    let refresh = refresh_path();
    for app in [gate_first, keys_first] {
        assert_eq!(post_to(&app, &refresh).await.0, StatusCode::IM_A_TEAPOT);
    }
}

/// A gate the application put around its routes and their fallback, before
/// handing them to the assembly, still stands around the fallback once the
/// key routes are mounted, on either assembly: the fallback stays the
/// application's, and the key routes' limiter is not in front of it.
#[tokio::test]
async fn the_fallback_stays_the_applications_once_the_key_routes_are_mounted() {
    let clock = test_clock();
    let stack = AuthStack::new((), test_edge());
    let guarded = serve(
        stack
            .guarded(guarded_routes().gate(gate_fn(refuse)))
            .device_keys(keys(KeyBindingPolicy::Prefer), |routes| {
                routes.gate(limiter(&clock, 1))
            })
            .csrf(CsrfConfig::new([7; 32]))
            .sessions(sessions(&clock), SessionPrincipals::session())
            .expect("the settings stand"),
    );
    let session_only = serve(
        stack
            .session_without_csrf(session_only_routes().gate(gate_fn(refuse)))
            .device_keys_without_rate_limit(keys(KeyBindingPolicy::Prefer))
            .sessions(sessions(&clock), SessionPrincipals::session())
            .expect("the settings stand"),
    );
    let answers = [
        get_from(&guarded, "/nowhere").await,
        get_from(&guarded, "/nowhere").await,
        get_from(&session_only, "/nowhere").await,
        get_from(&session_only, "/nowhere").await,
    ];
    assert_eq!(answers, [StatusCode::IM_A_TEAPOT; 4]);
}

/// Under `Off` the layer holds no session to a key and marks no request, so
/// neither key path is answered: CSRF refuses a `POST` to either on the
/// guarded assembly, and the session-only assembly answers 404.
#[tokio::test]
async fn under_off_neither_assembly_answers_a_key_path() {
    let clock = test_clock();
    let guarded = guarded_with_keys(&clock, KeyBindingPolicy::Off, 100);
    let stack = AuthStack::new((), test_edge());
    let session_only = serve(
        stack
            .session_without_csrf(session_only_routes())
            .device_keys(keys(KeyBindingPolicy::Off), |routes| {
                routes.gate(limiter(&clock, 100))
            })
            .sessions(sessions(&clock), SessionPrincipals::session())
            .expect("the settings stand"),
    );
    let config = keys(KeyBindingPolicy::Off);
    for path in [
        config.config().refresh_path(),
        config.config().registration_path(),
    ] {
        assert_eq!(
            post_to(&guarded, path).await.0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
        assert_eq!(
            post_to(&session_only, path).await.0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}
