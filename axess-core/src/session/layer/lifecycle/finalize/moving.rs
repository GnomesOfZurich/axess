//! The row of a session that is rotated, and the sign-out that comes after
//! the rotation: where the session went, and its ending there.
//!
//! The registry says where a session went, to a layer that has one. A layer
//! without one leaves a trace on the row the session left ([`MovedTo`]), which
//! the store's own rotation, a removal, could not.

use crate::authn::ids::UserId;
use crate::session::data::{EndingClaim, MovedTo, SessionData};
use crate::session::id::SessionKey;
use crate::session::layer::audit::SessionEndReason;
use crate::session::layer::entries::{EntryLedger, RowFate};
use crate::session::layer::handle::{SessionInner, SettledBy};
use crate::session::layer::swap::StoreError;
use crate::session::store::{ConditionalUpdate, CycleOutcome, SessionStore};

use super::CYCLE_ATTEMPTS;

/// A session on its way from one key to another.
pub(super) struct Move<'a> {
    pub(super) old: &'a SessionKey,
    pub(super) new: &'a SessionKey,
    /// What is stored under `new`.
    pub(super) data: &'a SessionData,
    /// The revision `data` stands on, which the row under `old` must still
    /// carry.
    pub(super) revision: u64,
    pub(super) now: axess_clock::Timestamp,
    pub(super) ttl: std::time::Duration,
}

/// Whether `row`, which another request has claimed to end the session, is that
/// request's to finish. A sign-out does not wait for it: the ending is taken
/// back when its audit row cannot be written, and the session would stand
/// signed in. The row a sign-out left itself is a guest's.
pub(super) fn held_by_an_ending(row: &SessionData, signs_out: bool) -> bool {
    row.ending.is_some() && !(signs_out && row.auth_state.signed_in().is_some())
}

/// Whether the rotation of `guard` is to leave a trace: under a layer without a
/// registry, when the session the request loaded goes on under the new key, for
/// the same person at the browser since the same login. So a step-up leaves
/// one, and so do the start and the end of an impersonation. Another login on
/// the session is a session of its own, which a sign-out of the one before
/// leaves alone.
pub(super) fn leaves_a_trace(guard: &SessionInner) -> bool {
    if guard.settled_by == SettledBy::LayerRegistry {
        return false;
    }
    let loaded = guard.consume.as_ref().and_then(|c| c.loaded.as_ref());
    let Some(before) = loaded.map(|row| &row.auth_state) else {
        return false;
    };
    let after = &guard.data.auth_state;
    let (Some(from), Some(to)) = (before.signed_in(), after.signed_in()) else {
        return false;
    };
    from.signed_in_at == to.signed_in_at && before.person_at_browser() == after.person_at_browser()
}

/// Move a stored session to its new key, leaving a trace of the move or not
/// ([`leaves_a_trace`]).
pub(super) async fn move_session<S>(
    store: &S,
    moving: Move<'_>,
    trace: bool,
) -> Result<CycleOutcome, StoreError>
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    if trace {
        move_leaving_a_trace(store, moving).await
    } else {
        move_row(store, moving).await
    }
}

/// Move a stored session to its new key in one call of the store.
async fn move_row<S>(store: &S, moving: Move<'_>) -> Result<CycleOutcome, StoreError>
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let Move {
        old,
        new,
        data,
        revision,
        ttl,
        ..
    } = moving;
    let moved = store.cycle_if_revision(old, new, data, ttl, true, revision);
    match moved.await {
        // The row was there a moment ago. A client that lost the
        // answer sends the call again, and the second finds the
        // row where the first put it, under a key nobody else has.
        Ok(CycleOutcome::SessionGone) => {
            let row = super::super::load_current(store, new).await?;
            Ok(match row {
                Some(_) => CycleOutcome::Rotated,
                None => CycleOutcome::SessionGone,
            })
        }
        moved => moved.map_err(StoreError::from),
    }
}

/// Move a session to its new key and leave the trace under the old one. The
/// swap of the old row decides: of two rotations, or of a rotation and a
/// sign-out, one gets it, and only the trace of the one that did stands. The
/// row under the new key is written first, where nobody knows it yet, and is
/// removed again unless the answer is [`CycleOutcome::Rotated`].
async fn move_leaving_a_trace<S>(store: &S, moving: Move<'_>) -> Result<CycleOutcome, StoreError>
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let Move { old, new, .. } = moving;
    let moved = match store.save(new, moving.data, moving.ttl).await {
        Ok(()) => swap_for_the_trace(store, &moving).await,
        Err(e) => Err(StoreError::from(e)),
    };
    if matches!(moved, Ok(CycleOutcome::Rotated)) {
        tracing::debug!(from = %old.prefix(), to = %new.prefix(), "a session was rotated");
    } else {
        remove_unused(store, new).await;
    }
    moved
}

/// Remove the row of a rotation that was not made, and ask a second time when
/// the store refuses: no request comes with a cookie that would end it.
async fn remove_unused<S>(store: &S, new: &SessionKey)
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    if store.delete(new).await.is_ok() {
        return;
    }
    if let Err(e) = store.delete(new).await {
        tracing::error!(
            error = %e,
            "the row of a rotation that was not made could not be removed; no cookie names it"
        );
    }
}

/// Put the trace in the place of the session under `moving.old`. A swap that
/// is not answered may have been made, and so may one that found the row
/// changed, when the client lost the first answer and sent the call again: the
/// row says so.
async fn swap_for_the_trace<S>(store: &S, moving: &Move<'_>) -> Result<CycleOutcome, StoreError>
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let trace = MovedTo(*moving.new);
    let row = trace.row_after(moving.revision, moving.now);
    let swapped = store
        .update_if_revision(moving.old, moving.revision, &row, moving.ttl)
        .await;
    match swapped {
        Ok(ConditionalUpdate::Written) => Ok(CycleOutcome::Rotated),
        Ok(ConditionalUpdate::Conflict) => match trace_after_a_conflict(store, moving.old).await? {
            Some(found) if found == trace => Ok(CycleOutcome::Rotated),
            _ => Ok(CycleOutcome::Conflict),
        },
        Ok(ConditionalUpdate::Gone) => Ok(CycleOutcome::SessionGone),
        Err(e) => match trace_on(store, moving.old).await {
            Ok(Some(found)) if found == trace => Ok(CycleOutcome::Rotated),
            _ => Err(StoreError::from(e)),
        },
    }
}

/// The trace under `key`, whose row the store said has changed. A load that
/// fails is made again: only the row says whether this rotation changed it, and
/// the one answer keeps the row under the new key that the other removes. A
/// store that goes on failing leaves that open, and the rotation has failed.
async fn trace_after_a_conflict<S>(store: &S, key: &SessionKey) -> Result<Option<MovedTo>, S::Error>
where
    S: SessionStore + Send + Sync + 'static,
{
    for _ in 1..CYCLE_ATTEMPTS {
        if let Ok(trace) = trace_on(store, key).await {
            return Ok(trace);
        }
    }
    trace_on(store, key).await
}

/// The trace under `key`, when a session left one there.
pub(super) async fn trace_on<S>(store: &S, key: &SessionKey) -> Result<Option<MovedTo>, S::Error>
where
    S: SessionStore + Send + Sync + 'static,
{
    let row = store.load(key).await?;
    Ok(row.as_ref().and_then(MovedTo::on))
}

/// What became of a session that was signed out under the key it moved to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Found {
    /// It is ended here, or another request is ending it.
    Ended,
    /// It moved on, or was ended.
    Gone,
    /// The store did not answer.
    Unanswered,
}

/// The key the session `user` had under `old` went on to from `from`, as far as
/// anybody says: the registry of the layer, or the trace under `from`. `None`
/// for one that did not move, was ended, or whose registry entry has not yet
/// followed its row.
///
/// Every key a session moves to is minted for the move, so none comes twice and
/// the way from key to key ends.
pub(super) async fn went_on_to<S>(
    store: &S,
    guard: &SessionInner,
    user: &UserId,
    (old, from): (&SessionKey, &SessionKey),
) -> Option<SessionKey>
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let registry = guard.entries.registry();
    let (SettledBy::LayerRegistry, Some(registry)) = (guard.settled_by, registry) else {
        return trace_to(store, from).await;
    };
    match registry.current_key(user, old).await {
        Ok(next) => next.filter(|next| next != from),
        Err(e) => {
            tracing::error!(
                error = %e,
                "the registry did not say where a session to end was rotated to"
            );
            None
        }
    }
}

/// The key the trace under `from` names, when there is one and it can be read.
async fn trace_to<S>(store: &S, from: &SessionKey) -> Option<SessionKey>
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    match trace_on(store, from).await {
        Ok(trace) => trace.map(|MovedTo(key)| key),
        Err(e) => {
            tracing::error!(
                error = %e,
                "where a session to end was rotated to could not be read"
            );
            None
        }
    }
}

/// End the session a sign-out no longer found under `old`, where another
/// request of it moved it meanwhile, under a layer without a registry: the
/// traces lead to it. A session that did not move is gone, and there is nothing
/// to end. Where the layer has a registry, the entry's ending says which row is
/// the session's ([`end_signed_out_rows`]).
pub(super) async fn sign_out_where_it_went<S>(
    store: &S,
    guard: &SessionInner,
    old: SessionKey,
    at: (axess_clock::Timestamp, std::time::Duration),
) where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    if guard.settled_by == SettledBy::LayerRegistry {
        return;
    }
    let mut from = old;
    while let Some(next) = trace_to(store, &from).await {
        if end_at(store, &next, at).await != Found::Gone {
            return;
        }
        from = next;
    }
}

/// Remove the row of a session a request signed out while another had moved it
/// ([`RowFate::Elsewhere`]): the row goes with the entry. `released` and what
/// the ledger holds are the keys the registry said the entries were under when
/// they ended. A row that is gone is one a rotation has moved again and will
/// end, now that the entry is gone, or one that was ended.
pub(crate) async fn end_signed_out_rows<S>(
    store: &S,
    (entries, row, released): (&EntryLedger, RowFate, Vec<SessionKey>),
    at: (axess_clock::Timestamp, std::time::Duration),
) where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    if row != RowFate::Elsewhere || !entries.signed_out() {
        return;
    }
    // Boxed, as every ending on this path is: its state is kilobytes, and
    // the finish of a request that signed nothing out would carry the room
    // for it otherwise.
    Box::pin(async move {
        for key in released.iter().chain(entries.ended()) {
            end_at(store, key, at).await;
        }
    })
    .await;
}

/// End the session under `key`, which was signed out: its row becomes a
/// guest's by a compare-and-swap, claimed so that no request goes on with it,
/// and is removed. A rotation that gets the row first is told by
/// [`Found::Gone`].
async fn end_at<S>(
    store: &S,
    key: &SessionKey,
    at: (axess_clock::Timestamp, std::time::Duration),
) -> Found
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    try_end_at(store, key, at).await.unwrap_or_else(|e| {
        tracing::error!(
            error = %e,
            "a session was signed out after it was rotated, and its row could not be removed"
        );
        Found::Unanswered
    })
}

async fn try_end_at<S>(
    store: &S,
    key: &SessionKey,
    (now, ttl): (axess_clock::Timestamp, std::time::Duration),
) -> Result<Found, StoreError>
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    for _ in 0..CYCLE_ATTEMPTS {
        let row = match super::super::load_current(store, key).await? {
            Some(row) if held_by_an_ending(&row, true) => return Ok(Found::Ended),
            Some(row) => row,
            None => return Ok(Found::Gone),
        };
        match store
            .update_if_revision(key, row.revision, &retired(&row, now), ttl)
            .await?
        {
            ConditionalUpdate::Written => {
                store.delete(key).await?;
                return Ok(Found::Ended);
            }
            ConditionalUpdate::Gone => return Ok(Found::Gone),
            ConditionalUpdate::Conflict => {}
        }
    }
    // Requests keep writing the row; a removal ends the session all the same.
    store.delete(key).await?;
    Ok(Found::Ended)
}

/// The row that takes the place of `row` until it is removed: a guest's, with
/// the claim of an ending, so that no request finishes a login on it.
pub(super) fn retired(row: &SessionData, now: axess_clock::Timestamp) -> SessionData {
    SessionData {
        revision: row.revision.wrapping_add(1),
        ending: Some(EndingClaim::new(now, SessionEndReason::RotationFailed)),
        ..SessionData::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::layer::lifecycle::audit_support::Faulty;
    use crate::session::store::MemorySessionStore;
    use crate::testing::MockClock;
    use std::sync::atomic::Ordering;

    /// Another request takes the old row before the swap, and the store refuses
    /// the first removal of the new one: no row stays under an id that no
    /// cookie names.
    #[tokio::test]
    async fn a_rotation_that_is_not_made_leaves_no_row_behind_a_refused_removal() {
        let store = Faulty::over(&MemorySessionStore::new());
        store.faults.deletes.store(1, Ordering::SeqCst);
        let [old, new] = [1, 2].map(|byte| SessionKey::from_bytes([byte; 32]));
        let moving = Move {
            old: &old,
            new: &new,
            data: &SessionData::default(),
            revision: 0,
            now: MockClock::reference_time(),
            ttl: std::time::Duration::from_secs(60),
        };

        let moved = move_session(&store, moving, true).await;

        assert!(matches!(moved, Ok(CycleOutcome::SessionGone)));
        let left = store.inner.load(&new).await;
        assert!(matches!(left, Ok(None)), "the new row is removed");
    }
}
