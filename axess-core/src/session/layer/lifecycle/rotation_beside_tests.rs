//! A rotation beside another request of the same session, under a layer
//! without a registry, where the store or the sink fails one of the two.

use super::audit_support::{Faulty, Sink, authenticated, memory_store};
use super::concurrency_tests::{TTL, finalize_telling, request_holding};
use super::ending::entries_left;
use super::finalize::CYCLE_ATTEMPTS;
use crate::session::data::SessionData;
use crate::session::id::{SessionId, SessionKey};
use crate::session::layer::audit::UnrecordedSessionEnds;
use crate::session::layer::entries::EntryLedger;
use crate::session::layer::handle::SessionInner;
use crate::session::store::{MemorySessionStore, SessionStore};
use crate::testing::mock_random::MockRng;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// A stored session, and the id it is stored under.
async fn stored_session(store: &MemorySessionStore) -> (SessionId, SessionData) {
    let (old, row) = (SessionId::new(&MockRng::new(71)), authenticated());
    store.save(&SessionKey::of(&old), &row, TTL).await.unwrap();
    (old, row)
}

/// A request that rotates the session `row` from `old` to `new`.
fn rotating(
    store: &MemorySessionStore,
    (old, new): (SessionId, SessionId),
    row: &SessionData,
) -> SessionInner {
    let mut inner = request_holding(store, new, row);
    inner.regenerate = true;
    inner.pre_cycle = Some(SessionKey::of(&old));
    inner.entries = EntryLedger::of(entries_left(row, SessionKey::of(&old)), None);
    inner
}

async fn signed_in_under(store: &MemorySessionStore, id: SessionId) -> bool {
    let Ok(row) = store.load(&SessionKey::of(&id)).await;
    row.is_some_and(|row| row.auth_state.is_authenticated())
}

/// The store fails a rotation, which claims the session to end it, and the sink
/// refuses the row of that ending, which takes the claim back. A sign-out in
/// between ends the session all the same, whether or not its own rotation is
/// made: it does not leave the session to a claim that comes to nothing.
#[tokio::test]
async fn a_sign_out_does_not_wait_for_an_ending_that_is_taken_back() {
    for store_fails_the_sign_out in [false, true] {
        let memory = memory_store();
        let (old, row) = stored_session(&memory).await;
        let sink = Arc::new(Sink::on(&memory).failing().gated());
        let failing = Faulty::over(&memory);
        failing.faults.cycles.store(true, Ordering::SeqCst);
        let rotation = {
            let inner = rotating(&memory, (old, SessionId::new(&MockRng::new(72))), &row);
            let (store, sink) = (failing.clone(), sink.clone());
            tokio::spawn(
                async move { finalize_telling(&store, inner, Some(old), &*sink).await.row },
            )
        };
        sink.entered.notified().await;

        let mut leaving = rotating(&memory, (old, SessionId::new(&MockRng::new(73))), &row);
        leaving.data = SessionData::default().into();
        leaving.entries.sign_out();
        let quiet = UnrecordedSessionEnds::quiet();
        if store_fails_the_sign_out {
            finalize_telling(&failing, leaving, Some(old), &quiet).await;
        } else {
            finalize_telling(&memory, leaving, Some(old), &quiet).await;
        }
        sink.open();
        rotation.await.expect("the rotation finishes");

        assert!(
            !signed_in_under(&memory, old).await,
            "signed out and signed in (the store fails the sign-out's rotation: \
             {store_fails_the_sign_out})"
        );
    }
}

/// The client of the store loses the answer to the call that leaves the trace
/// and sends it again; the second finds the row changed, by the first. The
/// session is under its new key.
#[tokio::test]
async fn a_rotation_whose_last_call_is_sent_twice_is_made() {
    let memory = memory_store();
    let (old, row) = stored_session(&memory).await;
    let new = SessionId::new(&MockRng::new(74));
    let store = Faulty::over(&memory);
    store.faults.traces_sent_twice.store(true, Ordering::SeqCst);
    let sink = Sink::on(&memory);

    let inner = rotating(&memory, (old, new), &row);
    let outcome = finalize_telling(&store, inner, Some(old), &sink).await;

    assert!(outcome.session_changed, "the cookie names the session");
    assert_eq!(outcome.session.key(), &SessionKey::of(&new));
    assert!(signed_in_under(&memory, new).await);
    assert!(!signed_in_under(&memory, old).await);
    assert!(sink.told().is_empty(), "nothing ended");
}

/// The store fails a rotation after another request rotated the session: the
/// session goes on there, so no ending is recorded and no cookie is set. So it
/// is when the row this request wrote under its new key cannot be removed.
#[tokio::test]
async fn a_rotation_that_fails_after_anothers_ends_nothing() {
    for failed_deletes in [0, 9] {
        let memory = memory_store();
        let (old, row) = stored_session(&memory).await;
        let theirs = SessionId::new(&MockRng::new(75));
        memory
            .save(&SessionKey::of(&theirs), &row, TTL)
            .await
            .unwrap();
        let store = Faulty::over(&memory);
        *store.faults.moved_meanwhile.lock().unwrap() = Some(SessionKey::of(&theirs));
        store.faults.deletes.store(failed_deletes, Ordering::SeqCst);
        let sink = Sink::on(&memory);

        let inner = rotating(&memory, (old, SessionId::new(&MockRng::new(76))), &row);
        let outcome = finalize_telling(&store, inner, Some(old), &sink).await;

        assert!(sink.told().is_empty(), "nothing ended: {:?}", sink.told());
        assert!(
            !outcome.session_changed,
            "the cookie is the other request's"
        );
        assert!(signed_in_under(&memory, theirs).await);
    }
}

/// Another request writes the row just before the call that leaves the trace,
/// and the store does not say what stands there now. It has said that the call
/// was not made, so the rotation is tried again.
#[tokio::test]
async fn a_rotation_overtaken_beside_a_failed_load_is_tried_again() {
    let memory = memory_store();
    let (old, row) = stored_session(&memory).await;
    let new = SessionId::new(&MockRng::new(77));
    let store = Faulty::over(&memory);
    store.faults.overtaken_swaps.store(1, Ordering::SeqCst);
    let failing = &store.faults.loads_after_a_conflict;
    failing.store(1, Ordering::SeqCst);
    let sink = Sink::on(&memory);

    let inner = rotating(&memory, (old, new), &row);
    let outcome = finalize_telling(&store, inner, Some(old), &sink).await;

    assert_eq!(
        store.faults.loads_after_a_conflict.load(Ordering::SeqCst),
        0
    );
    assert!(sink.told().is_empty(), "nothing ended: {:?}", sink.told());
    assert_eq!(outcome.session.key(), &SessionKey::of(&new));
    assert!(signed_in_under(&memory, new).await);
    assert!(!signed_in_under(&memory, old).await);
}

/// The client of the store loses the answer to the call that leaves the trace
/// and sends it again, the second finds the row changed, and the store does not
/// say by whom. It was changed by the first, so the session goes on under its
/// new key.
#[tokio::test]
async fn a_rotation_sent_twice_beside_a_failed_load_is_made() {
    let memory = memory_store();
    let (old, row) = stored_session(&memory).await;
    let new = SessionId::new(&MockRng::new(78));
    let store = Faulty::over(&memory);
    store.faults.traces_sent_twice.store(true, Ordering::SeqCst);
    let failing = &store.faults.loads_after_a_conflict;
    failing.store(1, Ordering::SeqCst);
    let sink = Sink::on(&memory);

    let inner = rotating(&memory, (old, new), &row);
    let outcome = finalize_telling(&store, inner, Some(old), &sink).await;

    assert_eq!(
        store.faults.loads_after_a_conflict.load(Ordering::SeqCst),
        0
    );
    assert!(sink.told().is_empty(), "nothing ended: {:?}", sink.told());
    assert!(signed_in_under(&memory, new).await, "the session goes on");
    assert!(outcome.session_changed, "the cookie names the session");
    assert_eq!(outcome.session.key(), &SessionKey::of(&new));
}

/// The store does not answer any load after it said that the row changed. It
/// may have been this rotation that changed it, so the rotation counts as
/// failed: the session ends, and the audit trail says so.
#[tokio::test]
async fn a_rotation_nobody_can_say_was_made_is_an_ending_on_record() {
    let memory = memory_store();
    let (old, row) = stored_session(&memory).await;
    let new = SessionId::new(&MockRng::new(79));
    let store = Faulty::over(&memory);
    store.faults.traces_sent_twice.store(true, Ordering::SeqCst);
    let failing = &store.faults.loads_after_a_conflict;
    failing.store(CYCLE_ATTEMPTS, Ordering::SeqCst);
    let sink = Sink::on(&memory);

    let inner = rotating(&memory, (old, new), &row);
    finalize_telling(&store, inner, Some(old), &sink).await;

    assert_eq!(sink.told().len(), 1, "one ending: {:?}", sink.told());
    assert!(!signed_in_under(&memory, new).await);
    assert!(!signed_in_under(&memory, old).await);
}
