//! Why a CSRF route persists a guest session on a request without a session
//! cookie: the token is bound to the session id, and the next request can
//! only present it if the session is stored and its cookie set. A store that
//! forgets the session breaks the follow-up request, so the write is the
//! price of the binding, not an accident.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::testing::fixtures as common;

use axess_clock::testing::MockClock;
use axess_core::middleware::csrf::{CsrfConfig, CsrfFormToken};
use axess_core::session::{
    data::SessionData,
    id::SessionKey,
    layer::Sessions,
    store::{CycleOutcome, MemorySessionStore, SessionStore},
};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::get,
};
use std::time::Duration;
use tower::ServiceExt;

/// A store that accepts every write and keeps nothing.
#[derive(Clone, Default)]
struct ForgetfulStore;

impl SessionStore for ForgetfulStore {
    type Error = <MemorySessionStore as SessionStore>::Error;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        MemorySessionStore::is_unreadable_row(error)
    }
    async fn find_sessions_for_user(
        &self,
        _: &axess_core::authn::ids::UserId,
        _: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Self::Error> {
        Ok(Vec::new())
    }

    async fn load(&self, _: &SessionKey) -> Result<Option<SessionData>, Self::Error> {
        Ok(None)
    }
    async fn save(&self, _: &SessionKey, _: &SessionData, _: Duration) -> Result<(), Self::Error> {
        Ok(())
    }
    async fn update(
        &self,
        _: &SessionKey,
        _: &SessionData,
        _: Duration,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }
    async fn delete(&self, _: &SessionKey) -> Result<(), Self::Error> {
        Ok(())
    }
    async fn cycle(
        &self,
        _: &SessionKey,
        _: &SessionKey,
        _: &SessionData,
        _: Duration,
        _: bool,
    ) -> Result<CycleOutcome, Self::Error> {
        Ok(CycleOutcome::Rotated)
    }
    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<axess_core::session::store::ConditionalUpdate, Self::Error> {
        let _ = (key, expected_revision, data, ttl);
        Ok(axess_core::session::store::ConditionalUpdate::Gone)
    }
    async fn prune_expired(&self) -> Result<u64, Self::Error> {
        Ok(0)
    }
}

fn router<S: SessionStore>(clock: &MockClock, store: S) -> Router {
    axess_core::testing::fixtures::serve_guarded(
        Router::new().route(
            "/form",
            // The form embeds the token, which is what asks for the session
            // to be stored.
            get(|t: CsrfFormToken| async move { t.into_string() }).post(|| async { "posted" }),
        ),
        CsrfConfig::new([42u8; 32]),
        Sessions::new(
            store,
            axess_core::testing::test_signing_key(42),
            axess_core::MemorySessionRegistry::new()
                .with_clock(std::sync::Arc::new(clock.clone()))
                .handle(),
            axess_core::session::UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_ttl(Duration::from_secs(3600))
        .with_secure(false),
    )
}

/// GET the form, then POST it back with the cookies and the token, the way a
/// browser would; returns the POST's status.
async fn get_then_post<S: SessionStore>(clock: &MockClock, store: S) -> StatusCode {
    let app = router(clock, store);
    let first = app
        .clone()
        .oneshot(Request::get("/form").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookies: Vec<String> = first
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string())
        .collect();
    let token = cookies
        .iter()
        .find_map(|c| c.strip_prefix("__Host-axess.csrf="))
        .expect("the GET sets the CSRF cookie")
        .to_string();
    let second = app
        .oneshot(
            Request::post("/form")
                .header(header::COOKIE, cookies.join("; "))
                .header("x-csrf-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    second.status()
}

#[tokio::test]
async fn the_follow_up_post_passes_when_the_guest_session_was_persisted() {
    let clock = common::test_clock();
    assert_eq!(
        get_then_post(
            &clock,
            MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()))
        )
        .await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_follow_up_post_is_refused_when_the_guest_session_was_not_kept() {
    let clock = common::test_clock();
    assert_eq!(
        get_then_post(&clock, ForgetfulStore).await,
        StatusCode::FORBIDDEN
    );
}
