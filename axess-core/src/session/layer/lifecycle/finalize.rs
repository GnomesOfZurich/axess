//! The finalize stage of a request: save, cycle or fail closed for the
//! response, merging this request's changes onto a row a concurrent request
//! wrote, and capping the custom data on whatever is written.

use crate::session::age::is_ahead;
use crate::session::config::SessionConfig;
use crate::session::data::{LoginClaim, merge_rotating_within};
use crate::session::id::SessionKey;
use crate::session::layer::audit::{LayerSessionEnded, SessionEndAudit, SessionEndReason};
use crate::session::layer::entries::RowFate;
use crate::session::layer::handle::{Arrived, SessionHandle, SignIn};
use crate::session::layer::held::HeldData;
use crate::session::layer::lost_write::{note_lost_write, note_row_too_large};
use crate::session::layer::signing::CookieSession;
use crate::session::layer::swap::{StoreError, Swap, Swapped, swap_merging};
use crate::session::store::{ConditionalUpdate, CycleOutcome, SessionStore};
use axess_clock::Clock;
use axess_rng::SecureRng;

use super::ending::{Ended, Ending, end_stored};
use super::unverified::leave_unverified;
use super::{Anchor, FinalizeOutcome, Reporting, Rotation};

mod failed_rotation;
pub(crate) use failed_rotation::record_ending;
use failed_rotation::{Failed, fail_rotation, login_not_kept};
mod moving;
pub(crate) use moving::end_signed_out_rows;
use moving::{Move, leaves_a_trace, move_session, sign_out_where_it_went, went_on_to};

/// Decide save vs cycle vs fail-closed for the response, enforcing the
/// custom-data size cap on whatever is written.
///
/// `stored` is the trust [`load_session`](super::load_session)'s outcome
/// carries: `false` means "no trusted prior session", a fresh guest whose id was
/// already minted safely by `load_session` (never the client's cookie
/// id). Its data is *saved* under that same id; the response cookie
/// carries it unchanged. This is deliberate: a CSRF token minted during
/// the request is HMAC-bound to the key derived from this id, so minting a
/// *second*, different id for the response cookie here would invalidate
/// that token and 403 the next state-changing request (the login POST).
/// Only `guard.regenerate` (handler-side `rotate_id`, or binding
/// invalidation) forces an id change.
///
/// Cycle order matters: the handler-side state-transition methods
/// already minted the new id and stashed the old session in
/// `pre_cycle` (see
/// [`SessionInner::rotate_id`](crate::session::layer::handle::SessionInner::rotate_id)).
/// The store's `cycle` then takes `(old, new, data)` so handler code
/// that registered with the new id keys the registry against the
/// post-rotation value. Fallback path for `regenerate` without a
/// stashed `pre_cycle` (binding-mismatch reset) mints fresh here.
///
/// Cycle failure: fail closed by clearing the session to Guest, deleting
/// the rows under both ids (best effort) and, unless the old row is another
/// request's, sending the cookie of the new id, which no row backs, so the next
/// request is a guest's. The old
/// id is never re-issued: keeping it with the new data would bypass
/// session fixation prevention. A session that ends this way is told to
/// the audit sink first (see `fail_rotation`).
pub(crate) async fn finalize_session<S>(
    store: &S,
    config: &SessionConfig,
    reporting: Reporting<'_>,
    clock: &dyn Clock,
    handle: &SessionHandle,
    stored: bool,
    rng: &dyn SecureRng,
) -> FinalizeOutcome
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let mut guard = handle.0.write().await;
    if guard.unverified.is_some() {
        return leave_unverified(handle, &mut guard);
    }
    if let Some(owed) = guard.owed_ending.take() {
        let at = (clock.now(), config.ttl);
        // Boxed, as every ending on this path is: its state is several
        // kilobytes, and a request that ends nothing would carry the room for
        // it wherever the finish is moved.
        return Box::pin(end_owed(store, reporting.audit, &mut guard, owed, at)).await;
    }
    let given_up = guard.sign_in == SignIn::GivenUp;
    if guard.has_none() {
        return FinalizeOutcome {
            session: guard.session,
            session_changed: false,
            rotation: None,
            row: RowFate::Elsewhere,
        };
    }
    let stored = stored && guard.arrived == Arrived::Carried;
    // No row is written with a key binding made for, or a device resolved
    // for, another person than the one at the session's browser now.
    guard.drop_not_in_force();

    // A request without a trusted session persists the fresh guest and sets a
    // cookie only when something needs it (a modification, a CSRF token bound
    // to the id, a handler that read the id); an untouched cookieless request
    // leaves the store empty and the response without `Set-Cookie`.
    let fresh_needed = !stored && (guard.modified || guard.needs_persist);
    // A stored session that only read, and whose row has not been re-armed
    // for half its lifetime, is refreshed so that activity keeps it alive.
    let now = clock.now();
    let touch_due = stored
        && !guard.modified
        && !guard.regenerate
        && touch_is_due(guard.data.touched_at, now, config.ttl);
    let mut session_changed = guard.modified || guard.regenerate || fresh_needed || touch_due;
    let loaded_revision = guard.data.revision;
    if session_changed {
        // The custom-data cap applies to every write, the idle refresh of
        // loaded data included: data loaded from the store can be
        // oversized too. A write that may merge a concurrent request's
        // applies it to what it writes, after the merge: cleared here, every
        // key of the bag would read as one this request removed, and what
        // the other request stored under it be lost.
        if !stored || touch_due {
            guard.custom_lost |= config
                .custom_limits()
                .clear_past_cap(&mut guard.data.custom);
        }
        // Every write moves the revision and the refresh stamp. A write of a
        // stored session that keeps its id is a compare-and-swap on the
        // revision the request loaded (or last wrote), so it sees any
        // intervening write; a rotation replaces the row and the registry
        // entry decides.
        guard.data.revision = guard.data.revision.wrapping_add(1);
        guard.data.touched_at = Some(now);
    }
    if session_changed
        && (guard.regenerate || !stored)
        && let Some(m) = reporting.metrics
    {
        m.session.session_created();
    }

    // Whether the session stands stored as the request left it; a request
    // that writes nothing leaves the stored state as it is.
    let (mut rotation, mut landed) = (None, true);
    let mut row = RowFate::Stands(*guard.session.key());
    let session = if session_changed {
        if guard.regenerate {
            let turn = Turn {
                stored,
                now,
                reporting,
            };
            // Boxed, as the endings are: a rotation's state is kilobytes, and
            // the finish of every request would carry the room for it.
            let cycled = Box::pin(cycle_session(store, config, &mut guard, turn, rng)).await;
            rotation = cycled.rotation;
            row = cycled.row;
            session_changed = cycled.cookie;
            landed = cycled.written;
            cycled.session
        } else if stored {
            let write = StoredWrite {
                touch_due,
                loaded_revision,
            };
            row = write_stored(store, config, reporting.metrics, &mut guard, write).await;
            session_changed = matches!(row, RowFate::Stands(_));
            landed = session_changed;
            guard.session
        } else {
            // No row names an id that was not stored, so no cookie does either.
            landed = store_fresh(store, config, reporting.metrics, &guard).await;
            if !landed {
                session_changed = false;
                row = RowFate::Retired;
            }
            guard.session
        }
    } else {
        guard.session
    };
    // Custom data lost to the limits (cleared here, or in a merge with a
    // concurrent write) is not stored as the request left it. Nor is what a
    // request put in the session of a login that was given up.
    if landed && !guard.custom_lost && !given_up {
        handle.note_persisted();
    }

    FinalizeOutcome {
        session,
        session_changed,
        rotation,
        row,
    }
}

/// Store the row of a fresh guest and say whether it is stored.
///
/// It keeps the id `load_session` minted, which a CSRF token minted during the
/// request, and work a handler keyed to the session, are bound to
/// ([`finalize_session`]).
async fn store_fresh<S>(
    store: &S,
    config: &SessionConfig,
    metrics: Option<&crate::metrics::MetricSinks>,
    fresh: &crate::session::layer::handle::SessionInner,
) -> bool
where
    S: SessionStore,
    S::Error: std::fmt::Display,
{
    let saved = store
        .save(fresh.session.key(), &fresh.data, config.ttl)
        .await;
    if let Err(e) = &saved {
        note_lost_write(
            metrics,
            e,
            "session store save failed; session changes may be lost",
        );
    }
    saved.is_ok()
}

/// End the stored session a handler asked the layer to end (the handle's
/// `owed_ending`): that ending is all the request writes. Ended, the response replaces the
/// client's cookie with one no row backs, and the session's registry
/// entries are the finish's to remove; kept (another request holds
/// its claim, or the sink failed), or moved or ended by another request
/// meanwhile, no cookie is set and nothing is recorded here. A session that
/// is kept keeps its registry entry, so that the next request finds the same
/// reason to end it.
///
/// A session asked to end because the registry does not hold it, and whose
/// row is gone too, was moved or ended by that other request, and nobody
/// asked here for more than that. Its entry is left alone, since the registry
/// follows a move and a release would end the session under its new key. An
/// ending for another reason follows the session and ends it there.
async fn end_owed<S>(
    store: &S,
    audit: &dyn SessionEndAudit,
    guard: &mut tokio::sync::RwLockWriteGuard<'_, crate::session::layer::handle::SessionInner>,
    mut owed: LayerSessionEnded,
    (now, ttl): (axess_clock::Timestamp, std::time::Duration),
) -> FinalizeOutcome
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let unheld = owed.reason == SessionEndReason::NotRegistered;
    let old = owed.session_key;
    let mut ending = end_stored_session(store, audit, owed.clone(), now, ttl).await;
    while ending == RowEnding::Missing
        && !unheld
        && let Some(next) = went_on_to(store, guard, &owed.user_id, (&old, &owed.session_key)).await
    {
        owed.session_key = next;
        ending = end_stored_session(store, audit, owed.clone(), now, ttl).await;
    }
    let row = match ending {
        RowEnding::Ended => RowFate::Retired,
        RowEnding::Kept => RowFate::Kept,
        RowEnding::Missing => {
            if !unheld {
                guard.entries.sign_out();
            }
            RowFate::Elsewhere
        }
    };
    FinalizeOutcome {
        session: guard.session,
        session_changed: ending == RowEnding::Ended,
        rotation: None,
        row,
    }
}

/// What [`write_stored`] writes: the idle refresh of a session the request
/// only read, or the request's changes, from the revision it loaded.
struct StoredWrite {
    touch_due: bool,
    loaded_revision: u64,
}

/// Write the stored session a request ran under, and answer what became of its
/// row; the response sets the cookie of one that stands as the request left it.
///
/// The row is replaced only while it is still stored, and only from the
/// revision the request loaded. A delete that landed while the request ran
/// (logout, administrator revocation) is final, and the response does not
/// re-issue a cookie for the ended session. A write that landed meanwhile is
/// merged with this request's changes (see `write_changes`); the idle
/// refresh writes nothing in that case, since the concurrent write re-armed
/// the row.
async fn write_stored<S>(
    store: &S,
    config: &SessionConfig,
    metrics: Option<&crate::metrics::MetricSinks>,
    guard: &mut tokio::sync::RwLockWriteGuard<'_, crate::session::layer::handle::SessionInner>,
    write: StoredWrite,
) -> RowFate
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let StoredWrite {
        touch_due,
        loaded_revision,
    } = write;
    let written = if touch_due {
        store
            .update_if_revision(
                guard.session.key(),
                loaded_revision,
                &guard.data,
                config.ttl,
            )
            .await
            .map_err(StoreError::from)
    } else {
        write_changes(store, config, guard, loaded_revision).await
    };
    let stands = RowFate::Stands(*guard.session.key());
    match written {
        Ok(ConditionalUpdate::Written) => stands,
        // A concurrent write re-armed the row, or a rotation left its trace.
        Ok(ConditionalUpdate::Conflict) if touch_due => {
            match super::load_current(store, guard.session.key()).await {
                Ok(None) => {
                    guard.data = HeldData::default();
                    RowFate::Elsewhere
                }
                Ok(Some(_)) | Err(_) => stands,
            }
        }
        Ok(ConditionalUpdate::Conflict) => {
            tracing::warn!(
                "concurrent requests kept writing the session; this request's changes are discarded"
            );
            RowFate::Kept
        }
        Ok(ConditionalUpdate::Gone) => {
            tracing::info!("session was ended or rotated while its request ran; changes discarded");
            guard.data = HeldData::default();
            RowFate::Elsewhere
        }
        Err(e) => {
            note_lost_write(
                metrics,
                &*e,
                "session store update failed; session changes may be lost",
            );
            RowFate::Kept
        }
    }
}

/// Write a stored session a request changed, as a compare-and-swap on the
/// revision the request loaded (or last wrote), merging onto a row a
/// concurrent request wrote meanwhile ([`swap_merging`]). Without the loaded
/// row to merge from, a conflict discards this request's changes rather than
/// overwrite the other's. The guard's data, and the base of any later write,
/// end up as what was written.
async fn write_changes<S>(
    store: &S,
    config: &SessionConfig,
    guard: &mut tokio::sync::RwLockWriteGuard<'_, crate::session::layer::handle::SessionInner>,
    loaded_revision: u64,
) -> Result<ConditionalUpdate, StoreError>
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let guard = &mut **guard;
    let session = guard.session;
    let swap = Swap {
        row: session.key(),
        base: guard.consume.as_ref().and_then(|c| c.loaded.as_deref()),
        local: &guard.data,
        expected: loaded_revision,
        ttl: config.ttl,
        limits: config.custom_limits(),
    };
    Ok(match swap_merging(store, swap, |_| true).await? {
        Swapped::Written {
            merged: written,
            cleared,
        } => {
            guard.custom_lost |= written.custom_lost || cleared;
            let data = HeldData::from(written.data);
            if let Some(target) = guard.consume.as_mut() {
                target.loaded = Some(data.clone());
            }
            guard.data = data;
            ConditionalUpdate::Written
        }
        Swapped::Gone => ConditionalUpdate::Gone,
        Swapped::Conflict | Swapped::Declined => ConditionalUpdate::Conflict,
    })
}

/// Bring a write that landed on the old row while the request ran into the
/// data a rotation carries to the new id, as the write of an unrotated
/// session does ([`swap_merging`]): a one-shot value a concurrent request
/// took stays taken, and what it wrote is kept. A store that cannot answer
/// is an error: without the row there is no telling what was taken, and the
/// rotation fails closed rather than carry a copy that may hold it.
///
/// Returns the revision of the old row the data now stands on
/// ([`OldRow::At`]), which the rotation checks (`cycle_if_revision`), so a
/// write landing after this read is answered as a conflict and merged on
/// the next round instead of lost.
async fn merge_concurrent_writes<S>(
    store: &S,
    config: &SessionConfig,
    guard: &mut tokio::sync::RwLockWriteGuard<'_, crate::session::layer::handle::SessionInner>,
    old: &SessionKey,
    now: axess_clock::Timestamp,
) -> Result<OldRow, StoreError>
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let guard = &mut **guard;
    let Some(base) = guard.consume.as_ref().and_then(|c| c.loaded.as_deref()) else {
        return Ok(OldRow::Unread);
    };
    let fresh = match super::load_current(store, old).await? {
        // Whatever its revision: a take of a one-shot value by this request
        // may have written onto the claimed row and learned its revision.
        Some(fresh) if moving::held_by_an_ending(&fresh, guard.entries.signed_out()) => {
            tracing::warn!(
                "the session is being ended by another request: its id is not rotated, \
                 and this request's changes are discarded"
            );
            return Ok(OldRow::Held);
        }
        // A sign-out does not wait for a login that is being finished.
        Some(fresh)
            if !guard.entries.signed_out() && guard.claim_of_another(&fresh, now).is_some() =>
        {
            tracing::info!(
                "another request finishes a login on the session: its id is not rotated, \
                 and this request's changes are discarded"
            );
            return Ok(OldRow::Held);
        }
        Some(fresh) if fresh.revision != base.revision => fresh,
        Some(_) => return Ok(OldRow::At(base.revision)),
        None => return Ok(OldRow::Gone),
    };
    let touched_at = guard.data.touched_at.max(fresh.touched_at);
    let limits = config.custom_limits();
    let mut merged = merge_rotating_within(base, &guard.data, &fresh, limits);
    merged.data.revision = fresh.revision.wrapping_add(1);
    merged.data.touched_at = touched_at;
    merged.custom_lost |= limits.clear_past_cap(&mut merged.data.custom);
    guard.custom_lost |= merged.custom_lost;
    guard.data = merged.data.into();
    // A further round merges onto what was just read, so what it carries over
    // is this request's own change and not the other request's.
    let revision = fresh.revision;
    if let Some(target) = guard.consume.as_mut() {
        target.loaded = Some(fresh.into());
    }
    Ok(OldRow::At(revision))
}

/// The old row of a rotation, as [`merge_concurrent_writes`] found it.
enum OldRow {
    /// The request has no loaded row to merge from: there is nothing to
    /// check, and the rotation is unconditional.
    Unread,
    /// The revision the data the rotation carries now stands on.
    At(u64),
    /// A concurrent request claimed the row, to end the session (see
    /// [`SessionData::ending`]) or to finish a login on it
    /// ([`LoginClaim`](crate::session::data::LoginClaim)). The row is that
    /// request's: nothing is carried to the new id, where it would not find
    /// it.
    Held,
    /// No row is stored under the old id: another request ended or rotated
    /// the session before this one touched it. The store is not asked to
    /// rotate, since a failure of that call would pass for the loss of a row
    /// this request removed.
    Gone,
}

/// How many times a rotation re-reads the old row after a concurrent write
/// beat it to the removal, before it gives up and fails closed.
pub(super) const CYCLE_ATTEMPTS: usize = 4;

/// What [`cycle_session`] did.
struct Cycled {
    /// The session the response cookie carries, when it carries one.
    session: CookieSession,
    /// The registry entry to move, for a session that stayed authenticated.
    rotation: Option<Rotation>,
    /// What became of the row.
    row: RowFate,
    /// Whether the response sets a cookie: a row is stored under `id`, or the
    /// client's cookie must be replaced so a retired id is never presented
    /// again.
    cookie: bool,
    /// Whether the session was stored under its new id as the request left
    /// it.
    written: bool,
}

/// What a rotation is told of the request it finishes.
struct Turn<'a> {
    /// The request ran under a stored session the load trusted.
    stored: bool,
    /// The layer's clock at the finish.
    now: axess_clock::Timestamp,
    /// Told of a session the rotation ends, and of a store that refuses the
    /// row.
    reporting: Reporting<'a>,
}

/// Write a rotated session under its new id and retire the old row, failing
/// closed.
async fn cycle_session<S>(
    store: &S,
    config: &SessionConfig,
    guard: &mut tokio::sync::RwLockWriteGuard<'_, crate::session::layer::handle::SessionInner>,
    turn: Turn<'_>,
    rng: &dyn SecureRng,
) -> Cycled
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let Turn {
        stored,
        now,
        reporting: Reporting { metrics, audit },
    } = turn;
    let old = guard.pre_cycle.take().unwrap_or_else(|| {
        let prev = *guard.session.key();
        guard.session = CookieSession::mint(rng);
        prev
    });
    let session = guard.session;
    let new = *session.key();
    // A request that ran under a stored session requires that row to
    // still be live: a logout that removed it while the request ran
    // must not be undone by moving the data to the new id.
    let require_old = stored;
    let mut cycled: Result<CycleOutcome, StoreError> = Ok(CycleOutcome::Conflict);
    // What this round cleared for the cap, for a next round to merge.
    let mut cleared = None;
    let mut failed = Failed {
        old,
        new,
        asked: false,
    };
    for _ in 0..CYCLE_ATTEMPTS {
        if let Some(custom) = cleared.take() {
            guard.data.custom = custom;
        }
        let merged = if stored {
            merge_concurrent_writes(store, config, guard, &old, now).await
        } else {
            Ok(OldRow::Unread)
        };
        failed.asked = merged.is_ok();
        // A claim is the old row's, and goes with it.
        LoginClaim::take_off(&mut guard.data.custom);
        guard.data.ending = None;
        cleared = config.custom_limits().take_past_cap(&mut guard.data.custom);
        // The removal of the old row is conditional on the revision the
        // merge read, so a write that lands after the read is a conflict, not
        // a loss: it is merged and the rotation tried again.
        cycled = match merged {
            Ok(OldRow::Held | OldRow::Gone) => Ok(CycleOutcome::SessionGone),
            Ok(OldRow::At(revision)) => {
                let trace = leaves_a_trace(guard);
                let moving = Move {
                    old: &old,
                    new: &new,
                    data: &guard.data,
                    revision,
                    now,
                    ttl: config.ttl,
                };
                move_session(store, moving, trace).await
            }
            Ok(OldRow::Unread) => store
                .cycle(&old, &new, &guard.data, config.ttl, require_old)
                .await
                .map_err(StoreError::from),
            Err(e) => Err(e),
        };
        if !matches!(cycled, Ok(CycleOutcome::Conflict)) {
            break;
        }
    }
    guard.custom_lost |= cleared.is_some();
    let cycled = match cycled {
        Ok(CycleOutcome::Rotated) => Cycled {
            session,
            rotation: rotation_of(guard, old, new),
            row: RowFate::Stands(new),
            cookie: true,
            written: true,
        },
        Ok(CycleOutcome::Conflict) => {
            // Other requests kept writing the session for every round: fail
            // closed as for a store that cannot rotate.
            tracing::error!(
                "concurrent requests kept writing the session; clearing it (fail closed)"
            );
            // A conflict wrote nothing.
            failed.asked = false;
            Box::pin(fail_rotation(
                store,
                audit,
                guard,
                failed,
                (now, config.ttl),
            ))
            .await
        }
        Ok(CycleOutcome::SessionGone) => {
            // Nothing was written: the old row was already gone, or a
            // concurrent request holds it to end the session. The client's
            // cookie names nothing that this request may carry over, and no
            // new one is set.
            tracing::info!(
                "session was ended or rotated while its request ran; \
                     not carrying it over to the rotated id"
            );
            let unborn = login_not_kept(guard, SessionEndReason::RevokedDuringRotation);
            record_ending(audit, unborn.as_ref()).await;
            guard.data = HeldData::default();
            Cycled {
                session,
                rotation: None,
                row: RowFate::Elsewhere,
                cookie: false,
                written: false,
            }
        }
        Err(e) => {
            // Fail closed in the STORE as well as in this response: the
            // row under the old key may still say Authenticated, so the old
            // id is deleted (best effort) and never re-issued; the cookie
            // carries the new id, which no row backs, so the next request
            // is a guest. The cookie is set although no row was written,
            // because it replaces the retired id in the client's jar.
            note_row_too_large(metrics, &*e);
            tracing::error!(
                error = %e,
                "session store cycle failed; clearing session (fail closed)"
            );
            Box::pin(fail_rotation(
                store,
                audit,
                guard,
                failed,
                (now, config.ttl),
            ))
            .await
        }
    };
    if cycled.row == RowFate::Elsewhere && guard.entries.signed_out() {
        sign_out_where_it_went(store, guard, old, (now, config.ttl)).await;
    }
    cycled
}

/// The move of a signed-in session from `old` to `new`, for the finish to
/// settle with the registry; `None` when nobody is signed in or the key is
/// the same.
///
/// Signed in as the user the response names, a step-up of that session
/// included: a step-up is the signed-in session it began from and holds its
/// registry entry. The entry this request knows of counts only when it is
/// that user's: a handler that changed who the session is (a login of another
/// person, the start of an impersonation) registered the new key for the new
/// user itself.
fn rotation_of(
    guard: &crate::session::layer::handle::SessionInner,
    old: SessionKey,
    new: SessionKey,
) -> Option<Rotation> {
    let signed_in = guard.data.auth_state.signed_in()?;
    (old != new).then(|| Rotation {
        user_id: *signed_in.user_id,
        tenant_id: *signed_in.tenant_id,
        impersonator: signed_in.impersonator.map(|imp| imp.admin),
        arrived: old,
        new,
        held: guard.entries.held_beside(signed_in.user_id, new),
        pending: guard.entries.to_stand(&guard.data, new),
        limit: guard.entries.limit(),
        anchor: Anchor::of(&guard.entries, &guard.data),
    })
}

/// What became of the ending of a stored session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RowEnding {
    /// The session is ended: claimed, recorded and removed (or left
    /// claimed, when the store failed the removal).
    Ended,
    /// The session is kept as it was stored: another request holds its
    /// ending, its ending could not be recorded (the claim is taken back),
    /// its row could not be read, or others kept writing it.
    Kept,
    /// No row is stored under the record's key. Nothing was recorded and
    /// nothing removed: what that means is the caller's to say.
    Missing,
}

/// End the stored session named by `ended`, under the key of its row,
/// through the ending protocol: read the row, claim it, tell the sink,
/// remove it ([`end_stored`]). A claim another request's write beat is made
/// again on the row that request left. The caller runs in a task the request
/// only waits for, as the finish does.
///
/// A row that is gone is [`RowEnding::Missing`] and records nothing here.
/// Only a failed rotation knows its own store removed the row and records
/// the ending after the fact; for an ending of the settlement or one a
/// handler asked for, a row no longer stored under the record's key was
/// moved or ended by another request while this one ran, and that request
/// recorded what it did.
pub(super) async fn end_stored_session<S>(
    store: &S,
    audit: &dyn SessionEndAudit,
    ended: LayerSessionEnded,
    now: axess_clock::Timestamp,
    ttl: std::time::Duration,
) -> RowEnding
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    for _ in 0..CYCLE_ATTEMPTS {
        // The record names the session by the key of its row.
        let row = match super::load_current(store, &ended.session_key).await {
            // Another request is ending it already: the ending is its to make.
            Ok(Some(row)) if row.ending.is_some() => return RowEnding::Kept,
            Ok(Some(row)) => row,
            Ok(None) => return RowEnding::Missing,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "the stored session to end could not be read: it is left to the store, \
                     unended and unrecorded"
                );
                return RowEnding::Kept;
            }
        };
        let what = Ending {
            row,
            ended: ended.clone(),
            now,
            ttl,
            resumed: false,
        };
        match end_stored(store, audit, what).await {
            Ended::Done => return RowEnding::Ended,
            Ended::Deferred => {
                tracing::error!(
                    "the stored session could not be ended with its audit row: it is \
                     left as it was stored"
                );
                return RowEnding::Kept;
            }
            Ended::Overtaken => {}
        }
    }
    tracing::error!(
        "concurrent requests kept writing the session to end: it is left as it was stored"
    );
    RowEnding::Kept
}

/// Whether a stored session that only read has gone half its lifetime
/// without its row being re-armed. A session that carries no stamp (stored
/// before the stamp existed) is due at once, and so is one whose stamp
/// [is ahead](is_ahead) of the clock, which was set back since.
fn touch_is_due(
    touched_at: Option<axess_clock::Timestamp>,
    now: axess_clock::Timestamp,
    ttl: std::time::Duration,
) -> bool {
    let Some(touched_at) = touched_at else {
        return true;
    };
    let Ok(half) = axess_clock::SignedDuration::try_from(ttl / 2) else {
        return false;
    };
    is_ahead(touched_at, now) || now.since(touched_at) >= half
}

#[cfg(test)]
mod required_write_tests;
