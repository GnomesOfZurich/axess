//! A rotation the store could not carry out: what it ends, and how the
//! request fails closed.

use crate::session::data::MovedTo;
use crate::session::id::SessionKey;
use crate::session::layer::audit::{LayerSessionEnded, SessionEndAudit, SessionEndReason};
use crate::session::layer::entries::RowFate;
use crate::session::layer::handle::{SessionInner, SignIn};
use crate::session::layer::held::HeldData;
use crate::session::layer::lifecycle::ending::ended_record;
use crate::session::store::{ConditionalUpdate, SessionStore};

use super::{CYCLE_ATTEMPTS, Cycled, RowEnding, end_stored_session};

/// The sessions a failed rotation ends.
///
/// `stored` is the authenticated session the request arrived with, under
/// its old id: it ends because the layer removes its row. `unborn` is the
/// session the request leaves, under its new id, when it is another one (a
/// login, the start or the end of an impersonation): no row ever held it,
/// and the row says so for a login the audit trail already shows.
///
/// A request that leaves a guest ended its session itself (a logout): that
/// is the handler's act and its row, and the layer has none to add.
struct FailedRotation {
    stored: Option<LayerSessionEnded>,
    unborn: Option<LayerSessionEnded>,
}

/// The login this request recorded, when its session is never stored: the
/// audit trail names it by the key the login's row holds.
pub(super) fn login_not_kept(
    guard: &SessionInner,
    reason: SessionEndReason,
) -> Option<LayerSessionEnded> {
    let SignIn::Recorded(key) = guard.sign_in else {
        return None;
    };
    ended_record(&guard.data, key, reason)
}

impl FailedRotation {
    fn of(guard: &SessionInner, old: SessionKey, new: SessionKey) -> Self {
        let reason = SessionEndReason::RotationFailed;
        let loaded = guard.consume.as_ref().and_then(|c| c.loaded.as_deref());
        let recorded = login_not_kept(guard, reason);
        let login = recorded.is_some();
        let Some(unborn) = recorded.or_else(|| ended_record(&guard.data, new, reason)) else {
            return Self {
                stored: None,
                unborn: None,
            };
        };
        let stored = loaded.and_then(|row| ended_record(row, old, reason));
        // The same user's session under a new id is one session, the stored
        // one: it is recorded once, under the id the audit trail knows. A
        // login of this request is in the trail under the new id as well.
        let same = !login
            && stored
                .as_ref()
                .is_some_and(|stored| stored.user_id == unborn.user_id);
        Self {
            stored,
            unborn: (!same).then_some(unborn),
        }
    }
}

/// Tell `audit` of an ending a failed rotation makes, and say whether the
/// row was written. A failure is logged at `error`.
pub(crate) async fn record_ending(
    audit: &dyn SessionEndAudit,
    ended: Option<&LayerSessionEnded>,
) -> bool {
    let Some(ended) = ended else {
        return true;
    };
    match audit.session_ended(ended).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(
                error = %e,
                reason = ended.reason.as_str(),
                "session layer: the audit row of an ending could not be written"
            );
            false
        }
    }
}

/// The rotation that failed.
#[derive(Clone, Copy)]
pub(super) struct Failed {
    pub(super) old: SessionKey,
    pub(super) new: SessionKey,
    /// The failure is that of the store's call to rotate, which may have
    /// removed the row under `old` all the same. Any other call of the
    /// rotation leaves the row where it is.
    pub(super) asked: bool,
}

/// Who removed the row a failed rotation finds gone.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RemovedBy {
    /// Another request rotated or ended the session.
    Another,
    /// This request's rotation, which went through and then failed to say so.
    ThisRequest,
    /// There is no telling: a store that rotates in two steps failed between
    /// them, or another request has moved the row and not yet the registry
    /// entry.
    Unknown,
}

/// Who removed the row under `failed.old`, of `session` when it was signed in.
async fn removed_by<S>(
    store: &S,
    guard: &SessionInner,
    failed: Failed,
    session: Option<&LayerSessionEnded>,
) -> RemovedBy
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    if !failed.asked {
        return RemovedBy::Another;
    }
    // Under a layer without a registry a rotation leaves its trace
    // there. Asked first: the row this request wrote under its new key may still
    // stand, though the session went elsewhere.
    if let Ok(Some(moved)) = super::moving::trace_on(store, &failed.old).await
        && moved != MovedTo(failed.new)
    {
        return RemovedBy::Another;
    }
    // Nobody else has the key this request minted.
    if matches!(
        super::super::load_current(store, &failed.new).await,
        Ok(Some(_))
    ) {
        return RemovedBy::ThisRequest;
    }
    let (Some(session), Some(registry)) = (session, guard.entries.registry()) else {
        return RemovedBy::Unknown;
    };
    let current = registry.current_key(&session.user_id, &session.session_key);
    match current.await {
        // The entry goes after the row, so one that is where it was tells
        // nothing. One that moved or ended was another request's doing.
        Ok(Some(key)) if key == session.session_key => RemovedBy::Unknown,
        Ok(_) => RemovedBy::Another,
        Err(_) => RemovedBy::Unknown,
    }
}

/// Fail a rotation closed: the session the request leaves cannot be stored
/// under its new id, so it ends here.
///
/// The stored session, when the request ends one ([`FailedRotation`]), is
/// ended as the load ends a session: claimed, recorded, removed
/// ([`end_stored_session`]). So its audit row is written before it goes, a sink
/// that fails leaves it stored as it was (and no cookie is set, so the
/// client keeps the session it had without the request's changes; without
/// its custom data too, when the row was larger than the store takes), and a
/// store that then fails the removal leaves it claimed, which the next
/// request that presents it finishes. One thing cannot be kept that way: a
/// store that rotates in two steps has already removed the row. Its ending
/// is recorded after the fact, and an `Err` from the sink is logged. Where
/// another request rotated the session while the store's call failed, nothing
/// has ended, and nothing is recorded or removed.
///
/// The session the request leaves, when no row ever held it, is told to
/// the sink as well; it cannot be kept whatever the sink answers.
///
/// Then the row under the new id is deleted (best effort; a store that
/// failed may have written it all the same), and the cookie of the new id,
/// which no row backs, replaces the client's when this request retired the row.
/// Where another request moved, ended or holds it, no cookie is set: it would
/// take the place of the one that request has set meanwhile.
pub(super) async fn fail_rotation<S>(
    store: &S,
    audit: &dyn SessionEndAudit,
    guard: &mut tokio::sync::RwLockWriteGuard<'_, crate::session::layer::handle::SessionInner>,
    failed: Failed,
    (now, ttl): (axess_clock::Timestamp, std::time::Duration),
) -> Cycled
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let Failed { old, new, .. } = failed;
    let ending = FailedRotation::of(guard, old, new);
    guard.data = HeldData::default();
    let row = match ending.stored {
        Some(ended) => match end_stored_session(store, audit, ended.clone(), now, ttl).await {
            RowEnding::Ended => RowFate::Retired,
            RowEnding::Kept => RowFate::Kept,
            RowEnding::Missing
                if removed_by(store, guard, failed, Some(&ended)).await == RemovedBy::Another =>
            {
                tracing::info!(
                    "the rotation failed after another request had rotated or ended the \
                     session, which is left to that request"
                );
                RowFate::Elsewhere
            }
            RowEnding::Missing => {
                // A store that rotates in two steps removed the row before
                // it failed. The session is gone; all that is left is to say
                // so.
                if !record_ending(audit, Some(&ended)).await {
                    tracing::error!(
                        "the rotation failed after the store had removed the session, and \
                         its ending could not be recorded: the session is gone without an \
                         audit row"
                    );
                }
                RowFate::Retired
            }
        },
        None => retire_row(store, guard, failed, (now, ttl)).await,
    };
    record_ending(audit, ending.unborn.as_ref()).await;
    if let Err(e) = store.delete(&new).await {
        tracing::error!(
            error = %e,
            "session store delete of the new id after a failed rotation also failed"
        );
    }
    Cycled {
        // The session the request leaves with, which no row backs.
        session: guard.session,
        rotation: None,
        row,
        // A stored session that was not ended, or is another request's, keeps
        // its cookie.
        cookie: row == RowFate::Retired,
        written: false,
    }
}

/// Retire the row under `failed.old` when no authenticated session of the
/// layer's ends with it: the row of a guest, or of a session the handler ended
/// itself.
///
/// The row is made a guest's by a compare-and-swap before it is removed, and
/// claimed, so that no request finishes a login on it. So this request knows
/// that it retired the row, and with it the session's registry entry, and that no
/// other request moves the session meanwhile. A row another request finishes a
/// login on is left to that request, but for a sign-out, which does not wait for
/// one; so is a row another request is ending.
async fn retire_row<S>(
    store: &S,
    guard: &SessionInner,
    failed: Failed,
    (now, ttl): (axess_clock::Timestamp, std::time::Duration),
) -> RowFate
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let old = &failed.old;
    for _ in 0..CYCLE_ATTEMPTS {
        let row = match super::super::load_current(store, old).await {
            Ok(Some(row)) => row,
            Ok(None) => return gone(store, guard, failed).await,
            Err(_) => break,
        };
        let held = !guard.entries.signed_out() && guard.claim_of_another(&row, now).is_some();
        if held || super::moving::held_by_an_ending(&row, guard.entries.signed_out()) {
            return RowFate::Elsewhere;
        }
        match store
            .update_if_revision(old, row.revision, &super::moving::retired(&row, now), ttl)
            .await
        {
            Ok(ConditionalUpdate::Written) => {
                delete_old(store, old).await;
                return RowFate::Retired;
            }
            Ok(ConditionalUpdate::Gone) => return RowFate::Elsewhere,
            Ok(ConditionalUpdate::Conflict) => {}
            Err(_) => break,
        }
    }
    delete_old(store, old).await;
    RowFate::Retired
}

/// What became of the row under `failed.old`, which is gone. The session's
/// registry entry goes with it only where this request removed the row; one
/// that is left without a row lets nobody in, and lapses with its lifetime.
async fn gone<S>(store: &S, guard: &SessionInner, failed: Failed) -> RowFate
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let loaded = guard.consume.as_ref().and_then(|c| c.loaded.as_ref());
    let session =
        loaded.and_then(|row| ended_record(row, failed.old, SessionEndReason::RotationFailed));
    match removed_by(store, guard, failed, session.as_ref()).await {
        RemovedBy::ThisRequest => RowFate::Retired,
        RemovedBy::Another | RemovedBy::Unknown => RowFate::Elsewhere,
    }
}

async fn delete_old<S>(store: &S, old: &SessionKey)
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    if let Err(e) = store.delete(old).await {
        tracing::error!(
            error = %e,
            "session store delete after a failed rotation also failed; \
             the old session id may be presented until its TTL"
        );
    }
}
