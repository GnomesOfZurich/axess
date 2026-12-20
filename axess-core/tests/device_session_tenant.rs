//! The tenant a device lives in is the tenant the session signed in to: the
//! session's tenant gets a device cookie on the first authenticated request,
//! and a tenant source that answers another tenant resolves no device.

#![cfg(all(feature = "memory", feature = "device", feature = "testing"))]

use axess_core::testing::fixtures as common;

use axess_core::testing::AuthSessionTestExt;
use std::sync::Arc;

use axess_clock::testing::MockClock;
use axess_core::authn::ids::{TenantId, testing};
use axess_core::session::{
    Devices, extractor::AuthSession, layer::Sessions, store::MemorySessionStore,
};
use axess_core::stack::AuthStack;
use axess_core::{
    DefaultFingerprintExtractor, DeviceLifecycleService, DeviceStore, LifecycleDeviceResolver,
    MemoryDeviceStore,
};
use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{Request, header},
    routing::get,
};
use tower::ServiceExt;

const UA: &str = "Mozilla/5.0 (session tenant browser)";

fn session_tenant() -> TenantId {
    testing::tenant("from-the-session")
}

fn another_tenant() -> TenantId {
    testing::tenant("from-the-request")
}

fn resolver(
    clock: &MockClock,
    store: &MemoryDeviceStore,
    tenant: axess_core::TenantSource,
) -> LifecycleDeviceResolver<DefaultFingerprintExtractor, MemoryDeviceStore, MockClock> {
    LifecycleDeviceResolver::new(
        DefaultFingerprintExtractor::new(Arc::new(|_: &TenantId| [9u8; 32])),
        DeviceLifecycleService::new(store.clone()),
        clock.clone(),
        tenant,
    )
}

async fn login(session: AuthSession, Path(user): Path<String>) -> &'static str {
    session
        .set_authenticated(testing::user(&user), session_tenant(), common::start())
        .await;
    "ok"
}

async fn whoami(session: AuthSession) -> &'static str {
    let _ = session.data().await;
    "ok"
}

fn session_layer(
    store: &MemoryDeviceStore,
    tenant: axess_core::TenantSource,
) -> Sessions<MemorySessionStore, Devices> {
    let clock = common::test_clock();
    Sessions::without_registry_insecure(
        MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
        axess_core::testing::test_signing_key(42),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_secure(false)
    .with_device_resolver(resolver(&clock, store, tenant))
}

/// The resolver takes the tenant the session signed in to.
fn session_only_app(store: &MemoryDeviceStore) -> Router {
    common::serve_session_only(
        Router::new()
            .route("/login/{user}", get(login))
            .route("/me", get(whoami)),
        session_layer(store, axess_core::TenantSource::Session),
    )
}

/// The resolver's tenant source answers a tenant of its own for every
/// request, as one that reads the tenant from the request's host does for
/// a host of another tenant.
fn lookup_app(store: &MemoryDeviceStore) -> Router {
    let stack = AuthStack::new((), axess_core::testing::test_edge());
    let routes = stack
        .session_without_csrf(
            Router::new()
                .route("/login/{user}", get(login))
                .route("/me", get(whoami)),
        )
        .sessions(
            session_layer(
                store,
                axess_core::TenantSource::from_fn(|_| Box::pin(async { Some(another_tenant()) })),
            ),
            axess_core::principal::SessionPrincipals::session(),
        )
        .expect("the test's session settings stand");
    stack
        .edge(routes)
        .serve()
        .into_test_router(common::TEST_PEER)
}

fn get_req(uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::get(uri).header(header::USER_AGENT, UA);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::empty()).unwrap()
}

fn session_cookie(resp: &axum::response::Response) -> String {
    let set = resp.headers().get(header::SET_COOKIE).expect("cookie");
    set.to_str().unwrap().split(';').next().unwrap().to_string()
}

fn device_set_cookie(resp: &axum::response::Response) -> Option<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("__Host-axess_device="))
        .map(str::to_string)
}

#[tokio::test]
async fn a_session_tenant_gets_a_device_cookie_on_the_first_authenticated_request() {
    let store = MemoryDeviceStore::new();
    let app = session_only_app(&store);

    let resp = app
        .clone()
        .oneshot(get_req("/login/alice", None))
        .await
        .unwrap();
    assert!(
        device_set_cookie(&resp).is_none(),
        "login is a guest request"
    );
    let session = session_cookie(&resp);

    let resp = app
        .clone()
        .oneshot(get_req("/me", Some(&session)))
        .await
        .unwrap();
    assert!(
        device_set_cookie(&resp).is_some(),
        "the first authenticated request must set the device cookie"
    );
    assert_eq!(store.len(), 1);
    let owned = store
        .find_for_user(&session_tenant(), &testing::user("alice"), 10)
        .await
        .unwrap();
    assert_eq!(
        owned.len(),
        1,
        "the device is scoped to the session's tenant"
    );
}

#[tokio::test]
async fn a_guest_still_gets_no_device() {
    let store = MemoryDeviceStore::new();
    let app = session_only_app(&store);

    let resp = app.oneshot(get_req("/me", None)).await.unwrap();

    assert!(device_set_cookie(&resp).is_none());
    assert!(store.is_empty());
}

/// A tenant for the device that is not the tenant the session runs in
/// resolves no device: the tenant source reads the request, which the
/// client writes, and its answer is not taken over the session's. The first
/// such request is reported, once for the resolver across every request.
#[tokio::test]
async fn another_tenant_than_the_sessions_resolves_no_device() {
    let store = MemoryDeviceStore::new();
    let app = lookup_app(&store);
    let capture = axess_testing::mock_tracing::TracingCapture::install();

    let resp = app
        .clone()
        .oneshot(get_req("/login/alice", None))
        .await
        .unwrap();
    let session = session_cookie(&resp);
    for _ in 0..3 {
        let resp = app
            .clone()
            .oneshot(get_req("/me", Some(&session)))
            .await
            .unwrap();
        assert!(device_set_cookie(&resp).is_none(), "no device cookie");
    }

    assert!(store.is_empty(), "no device under either tenant");
    let reported = capture
        .events()
        .iter()
        .filter(|e| {
            e.level == tracing::Level::ERROR
                && e.message.contains("another tenant than the session")
        })
        .count();
    assert_eq!(reported, 1, "reported once for the resolver");
}
