//! A write of the session the handler required: made, or answered with a
//! 500 in place of the handler's response.

use super::super::Reporting;
use super::super::concurrency_tests::{TTL, request_holding};
use super::finalize_session;
use crate::session::config::SessionConfig;
use crate::session::data::SessionData;
use crate::session::id::{SessionId, SessionKey};
use crate::session::layer::handle::{SessionHandle, SessionInner};
use crate::session::store::{MemorySessionStore, SessionStore};
use crate::testing::mock_random::MockRng;
use axum::http::StatusCode;
use std::sync::Arc;

/// Run the finish of a request that ends with `inner`, under a stored
/// session when `stored`, after its handler required the write when
/// `required`; answer the handle it ran on.
async fn finish(
    store: &MemorySessionStore,
    inner: SessionInner,
    stored: bool,
    required: bool,
) -> SessionHandle {
    let handle = SessionHandle::new(inner);
    if required {
        handle.require_persisted().await;
    }
    let config = SessionConfig::builder().ttl(TTL).build();
    finalize_session(
        store,
        &config,
        Reporting::unrecorded(),
        &axess_clock::testing::MockClock::at_reference(),
        &handle,
        stored,
        &MockRng::new(9),
    )
    .await;
    handle
}

/// The status of the response that takes the handler's place, if one does.
fn refusal(handle: &SessionHandle) -> Option<StatusCode> {
    handle
        .lost_required_write::<axum::body::Body>()
        .map(|response| response.status())
}

/// A fresh guest that holds a ceremony.
fn fresh_with_ceremony() -> SessionInner {
    let mut inner = SessionInner::detached(Arc::new(MockRng::new(3)));
    inner.data.custom = serde_json::json!({"ceremony": "state"});
    inner.modified = true;
    inner
}

/// A stored session whose row was deleted while the request ran, changed by
/// the request.
async fn ended_while_running(store: &MemorySessionStore, seed: u64) -> SessionInner {
    let id = SessionId::new(&MockRng::new(seed));
    let loaded = SessionData::default();
    store
        .save(&SessionKey::of(&id), &loaded, TTL)
        .await
        .unwrap();
    let mut inner = request_holding(store, id, &loaded);
    store.delete(&SessionKey::of(&id)).await.unwrap();
    inner.data.custom = serde_json::json!({"ceremony": "state"});
    inner.modified = true;
    inner
}

#[tokio::test]
async fn a_required_write_that_is_made_leaves_the_handlers_response() {
    let store = MemorySessionStore::new();
    let handle = finish(&store, fresh_with_ceremony(), false, true).await;

    assert_eq!(refusal(&handle), None);
}

/// A fresh guest the handler did not change is stored when its write is
/// required, so the response it leaves names a stored session.
#[tokio::test]
async fn a_required_write_of_an_unchanged_guest_stores_it() {
    let store = MemorySessionStore::new();
    let inner = SessionInner::detached(Arc::new(MockRng::new(4)));
    let key = *inner.session.key();
    let handle = finish(&store, inner, false, true).await;

    assert_eq!(refusal(&handle), None);
    assert!(store.load(&key).await.unwrap().is_some());
}

#[tokio::test]
async fn a_required_write_to_a_session_ended_meanwhile_answers_500() {
    let store = MemorySessionStore::new();
    let inner = ended_while_running(&store, 5).await;
    let handle = finish(&store, inner, true, true).await;

    assert_eq!(refusal(&handle), Some(StatusCode::INTERNAL_SERVER_ERROR));
}

/// Custom data past the cap is cleared when the session is written: the
/// row is written, and what the request left is not in it.
#[tokio::test]
async fn a_required_write_whose_custom_data_passes_the_cap_answers_500() {
    let store = MemorySessionStore::new();
    let mut inner = fresh_with_ceremony();
    inner.data.custom = serde_json::json!({"ceremony": "x".repeat(70 * 1024)});
    let handle = finish(&store, inner, false, true).await;

    assert_eq!(refusal(&handle), Some(StatusCode::INTERNAL_SERVER_ERROR));
}

#[tokio::test]
async fn a_write_nobody_required_never_answers_500() {
    let store = MemorySessionStore::new();
    let inner = ended_while_running(&store, 6).await;
    let handle = finish(&store, inner, true, false).await;

    assert_eq!(refusal(&handle), None);
}

/// A finish that never ran made no write: one the handler required is
/// answered with 500.
#[tokio::test]
async fn a_required_write_whose_finish_never_ran_answers_500() {
    let handle = SessionHandle::new(fresh_with_ceremony());
    handle.require_persisted().await;

    assert_eq!(refusal(&handle), Some(StatusCode::INTERNAL_SERVER_ERROR));
}
