//! A session layer is built with a registry, so a revocation reaches the
//! stored row on every route; the named opt-out says so in the log.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::testing::fixtures as common;

use axess_core::authn::ids::testing;
use axess_core::session::{
    extractor::AuthSession,
    layer::Sessions,
    store::{
        MemorySessionRegistry, MemorySessionStore, SessionRegistryAdapter, SessionRegistryHandle,
    },
};
use axess_core::testing::AuthSessionTestExt;
use axess_testing::mock_tracing::TracingCapture;
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use std::sync::Arc;
use tower::ServiceExt;

const KEY: [u8; 32] = [
    7, 1, 9, 4, 8, 2, 6, 3, 5, 0, 11, 14, 13, 12, 10, 15, 21, 24, 23, 22, 20, 25, 27, 26, 29, 28,
    31, 30, 17, 16, 19, 18,
];

fn app(layer: Sessions<MemorySessionStore>, reg: Arc<dyn SessionRegistryHandle>) -> Router {
    axess_core::testing::fixtures::serve_session_only(
        Router::new()
            .route(
                "/login",
                get(move |s: AuthSession| {
                    let reg = reg.clone();
                    async move {
                        let u = testing::user("u1");
                        s.set_authenticated(u, testing::tenant("t1"), common::start())
                            .await;
                        reg.register(
                            &u,
                            &s.session_key().await,
                            axess_core::Admission::immediate(),
                        )
                        .await;
                        "in"
                    }
                }),
            )
            .route(
                "/note",
                get(|s: AuthSession| async move {
                    assert!(s.set_custom("note", 1.into()).await);
                    "noted"
                }),
            )
            .route(
                "/whoami",
                get(|s: AuthSession| async move {
                    if s.is_authenticated().await {
                        "user"
                    } else {
                        "guest"
                    }
                }),
            ),
        layer,
    )
}

async fn call(app: &Router, jar: &mut Option<String>, path: &str) -> String {
    let mut req = Request::get(path);
    if let Some(c) = jar.as_deref() {
        req = req.header(header::COOKIE, c);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    if let Some(v) = resp.headers().get(header::SET_COOKIE) {
        *jar = Some(v.to_str().unwrap().split(';').next().unwrap().to_owned());
    }
    let bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn a_layer_built_with_a_registry_ends_a_revoked_session_on_any_route() {
    let clock = common::test_clock();
    let reg: Arc<dyn SessionRegistryHandle> = Arc::new(SessionRegistryAdapter(
        MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone())),
    ));
    let layer = Sessions::new(
        MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
        axess_core::session::SigningKey::try_from(KEY).unwrap(),
        reg.clone(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_secure(false);
    let app = app(layer, reg.clone());
    let mut jar = None;
    assert_eq!(call(&app, &mut jar, "/login").await, "in");
    assert_eq!(call(&app, &mut jar, "/whoami").await, "user");
    reg.invalidate_user(&testing::user("u1")).await.unwrap();
    assert_eq!(call(&app, &mut jar, "/whoami").await, "guest");
}

/// Every write moves the row's expiry to a full lifetime from now, so a
/// session written less than a lifetime ago is the person's still. The
/// registry's entry is stamped less often than the row is written, and must
/// not lapse before the row does; the row lapses when it should.
#[tokio::test]
async fn a_session_written_within_its_lifetime_is_still_held_by_the_registry() {
    const LIFETIME: i64 = 1_000;
    let lifetime = std::time::Duration::from_secs(LIFETIME as u64);
    for (wait, seen) in [(LIFETIME - 1, "user"), (LIFETIME, "guest")] {
        // The write falls before the entry is stamped again, and as it is.
        for written_at in [1, LIFETIME / 2 - 1, LIFETIME / 2, LIFETIME - 1] {
            let clock = common::test_clock();
            let reg: Arc<dyn SessionRegistryHandle> = Arc::new(SessionRegistryAdapter(
                MemorySessionRegistry::new()
                    .with_ttl(lifetime)
                    .with_clock(Arc::new(clock.clone())),
            ));
            let layer = Sessions::new(
                MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
                axess_core::session::SigningKey::try_from(KEY).unwrap(),
                reg.clone(),
                axess_core::session::UnrecordedSessionEnds::insecure(),
            )
            .with_ttl(lifetime)
            .with_clock(clock.clone())
            .with_secure(false);
            let app = app(layer, reg);
            let mut jar = None;
            assert_eq!(call(&app, &mut jar, "/login").await, "in");
            clock.advance_secs(written_at);
            assert_eq!(call(&app, &mut jar, "/note").await, "noted");

            clock.advance_secs(wait);

            assert_eq!(
                call(&app, &mut jar, "/whoami").await,
                seen,
                "written {written_at} s after the login, then left alone for {wait} s"
            );
        }
    }
}

#[tokio::test]
async fn the_insecure_opt_out_keeps_the_stored_row_valid_and_logs_an_error_once() {
    let clock = common::test_clock();
    let capture = TracingCapture::install();
    let reg: Arc<dyn SessionRegistryHandle> = Arc::new(SessionRegistryAdapter(
        MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone())),
    ));
    let layer = Sessions::without_registry_insecure(
        MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
        axess_core::session::SigningKey::try_from(KEY).unwrap(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_secure(false);
    let app = app(layer, reg.clone());
    let mut jar = None;
    assert_eq!(call(&app, &mut jar, "/login").await, "in");
    reg.invalidate_user(&testing::user("u1")).await.unwrap();
    assert_eq!(
        call(&app, &mut jar, "/whoami").await,
        "user",
        "without a registry the stored row outlives revocation"
    );
    let errors = capture
        .events()
        .iter()
        .filter(|e| e.level == tracing::Level::ERROR && e.message.contains("without a registry"))
        .count();
    assert_eq!(errors, 1, "events: {:?}", capture.events());
}

/// The sink that records nothing is asked for by name, and each time it is
/// it says in the log what a layer built with it leaves out.
#[test]
fn the_sink_that_records_nothing_says_so_when_it_is_asked_for() {
    let capture = TracingCapture::install();
    let said = || {
        capture
            .events()
            .iter()
            .filter(|e| {
                e.level == tracing::Level::ERROR && e.message.contains("UnrecordedSessionEnds")
            })
            .count()
    };
    assert_eq!(said(), 0, "events: {:?}", capture.events());

    drop(axess_core::session::UnrecordedSessionEnds::insecure());

    assert_eq!(said(), 1, "events: {:?}", capture.events());
}
