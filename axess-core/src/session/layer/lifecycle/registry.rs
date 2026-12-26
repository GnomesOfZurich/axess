//! The session registry after a key change: move the entry of a session
//! that stayed signed in to its new key in one step, or end the session
//! when the registry no longer holds it or cannot track it.
//!
//! The store is rotated first and the registry second. That order is what
//! makes the layer the one place an entry moves: between the two, a request
//! that presents the old cookie finds no row and is a guest. Had the
//! registry moved first, that request would find its row, find the old key
//! gone from the registry, and end the session.
//!
//! A session ended here goes through the ending protocol of the load:
//! claimed on its row under the new key, recorded, then removed. A session
//! whose ending could not be recorded keeps its row. It keeps its cookie
//! too, and the next request that presents it meets the registry at the
//! load, which ends a session the registry does not hold; except a session
//! revoked while its request ran, which gets no cookie: its revoker recorded
//! the revocation, and a cookie would let it be served again wherever the
//! registry cannot answer and the layer accepts that. Its row, which no
//! cookie names, lapses with the store's lifetime.

use std::sync::Arc;
use tracing::Instrument;

use crate::session::data::SessionData;
use crate::session::id::SessionKey;
use crate::session::layer::UnknownLiveness;
use crate::session::layer::audit::{LayerSessionEnded, SessionEndAudit, SessionEndReason};
use crate::session::layer::entries::{EntryLedger, SessionLimit};
use crate::session::store::{
    MoveOutcome, RevocationError, SessionLiveness, SessionRegistryHandle, SessionStore,
    StandOutcome, note_revocation,
};

use super::ending::release_entries;
use super::finalize::{RowEnding, end_stored_session};
use super::{Anchor, Entry, FinalizeOutcome, Rotation, anchor_of};

impl Rotation {
    /// The rotated session as the audit sink is told of its ending, by the
    /// key its row now lives under.
    fn ended(&self, reason: SessionEndReason) -> LayerSessionEnded {
        LayerSessionEnded {
            user_id: self.user_id,
            tenant_id: self.tenant_id,
            session_key: self.new,
            impersonator: self.impersonator,
            reason,
            claimed_at: None,
        }
    }
}

impl Anchor {
    /// What the session a request left as `left` stands on, when that is an
    /// impersonation.
    pub(super) fn of(entries: &EntryLedger, left: &SessionData) -> Option<Box<Self>> {
        anchor_of(left).map(|entry| {
            let began_on = entries.began_on(left).map(|(_, key)| key);
            Box::new(Self { entry, began_on })
        })
    }
}

/// What a registry settlement needs beside the registry and the rotation:
/// the store that holds the rotated row, what to do when the registry
/// cannot answer for a key it should hold, the sink told of a session that
/// is ended, and the layer's clock reading and row lifetime, which stamp
/// the claim of an ending.
pub(super) struct Settling<'a, S> {
    pub(super) store: &'a S,
    pub(super) unknown: UnknownLiveness,
    pub(super) audit: &'a dyn SessionEndAudit,
    pub(super) now: axess_clock::Timestamp,
    pub(super) ttl: std::time::Duration,
}

// Written out, not derived: a derive would ask the store itself to be
// `Copy`, and only references are held.
impl<S> Clone for Settling<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S> Copy for Settling<'_, S> {}

/// How a session stands once its registry entry is settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settled {
    /// It is stored and registered as the request left it.
    Stands,
    /// The registry does not track it and its ending could not be recorded:
    /// it keeps its row and its cookie, and the next request ends it.
    Untracked,
    /// It was ended, or found ended by another request.
    Ended,
}

impl Settled {
    /// Whether the response may set the session's cookie.
    pub(crate) fn keeps_cookie(self) -> bool {
        self != Self::Ended
    }
}

/// Settle the registry entry of a rotated, still signed-in session, and say
/// how it stands.
///
/// What the request knows the registry holds (`Rotation::held`) decides:
///
/// - Another key than the new one (a rotation, a step-up, a rotation after
///   a login in the same request): the entry is moved in one step. A key
///   the registry no longer holds was revoked while the request ran. A
///   registry that cannot move it (full, or erring) ends the session as
///   not tracked under either [`UnknownLiveness`]: the registry still holds
///   the old key and not the new one, so the cookie of the new key would
///   be ended as not registered by the first later request the registry
///   answers for. Keeping it would only postpone its end by a request and
///   record a reason that hides the cause. A login of this request stands
///   once it was moved.
/// - The new key (this request registered it: a login, a sign-up, the start
///   of an impersonation): the login stands now, if the registry still holds
///   it ([`take_place`]).
/// - Nothing known for this user: the new key is asked for first (a handler
///   of the adopter's own registered it), and when it is not held, the key
///   the request arrived with is moved (a handler of the adopter's own
///   registered that one, and the session rotated since).
///
/// [`Settled::Ended`] when the session was ended, or found ended by another
/// request, instead of moved: the response sets no cookie. A session whose
/// ending could not be recorded is not ended: it keeps its row and is
/// [`Settled::Untracked`] (it keeps its cookie, and the next request ends it
/// at the load), except for a session revoked while its request ran, which
/// gets no cookie (see `end_rotated`).
///
/// A session that stands is then held to the limit of the login that ran in
/// the request, whichever way its entry was settled ([`hold_to_limit`]).
pub(super) async fn move_registry_entry<S>(
    settling: Settling<'_, S>,
    registry: &Arc<dyn SessionRegistryHandle>,
    rotation: &Rotation,
) -> Settled
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    match settle_entry(settling, registry.as_ref(), rotation).await {
        Settled::Stands => hold_to_limit(settling, registry, rotation).await,
        settled => settled,
    }
}

/// The settlement [`move_registry_entry`] describes, without the limit.
async fn settle_entry<S>(
    settling: Settling<'_, S>,
    registry: &dyn SessionRegistryHandle,
    rotation: &Rotation,
) -> Settled
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let Rotation {
        user_id,
        arrived,
        new,
        held,
        ..
    } = rotation;
    match held {
        Some(held) if held != new => {
            match move_entry(settling, registry, rotation, (*user_id, *held), *new).await {
                Settled::Stands => take_place(settling, registry, rotation).await,
                settled => settled,
            }
        }
        Some(_) => take_place(settling, registry, rotation).await,
        None => match registry.liveness(user_id, new).await {
            SessionLiveness::Valid => Settled::Stands,
            SessionLiveness::Unknown => on_unknown(settling, registry, rotation).await,
            SessionLiveness::Gone => {
                move_entry(settling, registry, rotation, (*user_id, *arrived), *new).await
            }
        },
    }
}

/// Whether the registry holds the entry it no longer has as `from` under the
/// key this request is to move it to: nobody else moved it there.
async fn moved_there(registry: &dyn SessionRegistryHandle, from: &Entry, to: &SessionKey) -> bool {
    matches!(registry.current_key(&from.0, &from.1).await, Ok(Some(key)) if key == *to)
}

/// Have the entries this request registered stand, now that the session is
/// stored. A request that registered nothing has nothing to do here. Says
/// whether the session stands; the limit comes after
/// ([`move_registry_entry`]).
///
/// An entry the registry no longer holds was ended while the request ran, and
/// the session with it. A registry that does not answer may have left the
/// entry pending, where the limit would never count it: a login held to a
/// limit is ended as not tracked, and [`UnknownLiveness`] decides on any
/// other. One that is kept is valid and can be ended, and is not listed among
/// the user's sessions.
///
/// An impersonation that begins takes the administrator's own entry over
/// first, in one step of the registry: one that was ended meanwhile is not
/// there to take, and the impersonation ends; and whoever ends the session it
/// began on later, by any key that had, ends the impersonation.
async fn take_place<S>(
    settling: Settling<'_, S>,
    registry: &dyn SessionRegistryHandle,
    rotation: &Rotation,
) -> Settled
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    if let Some(anchor) = &rotation.anchor
        && let Some(from) = anchor.began_on
    {
        let (admin, to) = anchor.entry;
        // Boxed: a login, which takes no entry over, carries no room for it.
        let taking = move_entry(settling, registry, rotation, (admin, from), to);
        let taken = Box::pin(taking).await;
        if taken != Settled::Stands {
            return taken;
        }
    }
    for (user, key) in &rotation.pending {
        let (reason, why) = match registry.stand(user, key).await {
            Ok(StandOutcome::Stands) => continue,
            Ok(StandOutcome::NotHeld) => (
                SessionEndReason::RevokedDuringRotation,
                "the registry no longer holds the key this request registered: the \
                 session was revoked while its request ran; ending it",
            ),
            Err(_) if rotation.limit.is_none() => {
                return on_unknown(settling, registry, rotation).await;
            }
            Err(_) => (
                SessionEndReason::NotTracked,
                "the registry could not say that the login stands, so the session limit \
                 would not count it; ending it",
            ),
        };
        return Box::pin(end_rotated(settling, registry, rotation, reason, why)).await;
    }
    Settled::Stands
}

/// Hold the user who signed in to the limit, now that the login stands
/// ([`make_room`]): by the session's own entry, or by the one an impersonation
/// stands on when its administrator is who signed in. A session that is neither
/// any more is held to nothing. A registry that cannot list the sessions cannot
/// hold the limit: the session is ended as not tracked, under either
/// [`UnknownLiveness`]. Says whether the session stands.
async fn hold_to_limit<S>(
    settling: Settling<'_, S>,
    registry: &Arc<dyn SessionRegistryHandle>,
    rotation: &Rotation,
) -> Settled
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let Some(limit) = &rotation.limit else {
        return Settled::Stands;
    };
    let own = (rotation.user_id, rotation.new);
    let mut entries =
        std::iter::once(&own).chain(rotation.anchor.iter().map(|anchor| &anchor.entry));
    let Some((_, key)) = entries.find(|(user, _)| *user == limit.user) else {
        return Settled::Stands;
    };
    match make_room(registry, key, limit, &[]).await {
        Ok(_) => Settled::Stands,
        Err(_) => {
            Box::pin(end_rotated(
                settling,
                registry.as_ref(),
                rotation,
                SessionEndReason::NotTracked,
                "the registry could not list the user's sessions to hold the login to the \
                 session limit; ending it",
            ))
            .await
        }
    }
}

/// End the first listed sessions of a user beyond `limit`, unused ones before
/// the oldest in use, for the login that registered `login`. `Ok(false)`: the
/// registry no longer holds that login, and nothing was ended.
///
/// Which those are is [`SessionLimit::over`]'s to say: parallel logins leave
/// the newest, and one that is under way or comes to nothing ends nobody's
/// session. Those of `leaving`, which the login ends for another reason, take
/// no place: it ends them itself.
///
/// The sessions end on a task of their own, which this waits for: a request
/// cut short while they do still ends them all, unless the runtime stops; the
/// next login then makes the room.
async fn make_room(
    registry: &Arc<dyn SessionRegistryHandle>,
    login: &SessionKey,
    limit: &SessionLimit,
    leaving: &[SessionKey],
) -> Result<bool, RevocationError> {
    let Some(room) = begin_room(registry, login, limit, leaving).await? else {
        return Ok(false);
    };
    room.made().await;
    Ok(true)
}

/// The endings [`make_room`] waits for, under way.
pub(crate) struct RoomBegun(Option<tokio::task::JoinHandle<()>>);

impl RoomBegun {
    /// For a login no session has to end for.
    pub(crate) const NONE_TO_END: Self = Self(None);

    /// Wait until the sessions over the limit have been asked to end.
    pub(crate) async fn made(self) {
        if let Some(ending) = self.0
            && let Err(e) = ending.await
        {
            tracing::error!(error = %e, "ending the sessions over the session limit failed");
        }
    }
}

/// [`make_room`] up to where the sessions end on their own task; `None` for
/// its `Ok(false)`.
pub(crate) async fn begin_room(
    registry: &Arc<dyn SessionRegistryHandle>,
    login: &SessionKey,
    limit: &SessionLimit,
    leaving: &[SessionKey],
) -> Result<Option<RoomBegun>, RevocationError> {
    let user = limit.user;
    let mut held = registry.held_sessions(&user).await?;
    held.retain(|listed| {
        listed == login || (Some(*listed) != limit.replaced && !leaving.contains(listed))
    });
    let Some(over) = limit.over(login, &held) else {
        return Ok(None);
    };
    if over.is_empty() {
        return Ok(Some(RoomBegun::NONE_TO_END));
    }
    let (registry, metrics) = (Arc::clone(registry), limit.metrics.clone());
    let ending = async move {
        for evicted in &over {
            note_revocation(
                registry.invalidate_session(&user, evicted).await,
                "making room under the session limit",
            );
            tracing::info!(
                user_id = %user,
                evicted_session = %evicted.prefix(),
                "concurrent session limit reached; evicting a session"
            );
            metrics.session.session_invalidated();
        }
    };
    Ok(Some(RoomBegun(Some(tokio::spawn(
        ending.in_current_span(),
    )))))
}

/// Move the entry `from` to the key `to` in the registry, and say what the
/// answer means for the session.
async fn move_entry<S>(
    settling: Settling<'_, S>,
    registry: &dyn SessionRegistryHandle,
    rotation: &Rotation,
    from: Entry,
    to: SessionKey,
) -> Settled
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let (user, key) = &from;
    match registry.move_session(user, key, &to).await {
        Ok(MoveOutcome::Moved) => Settled::Stands,
        // A client that lost the answer sends the move again, and the second
        // finds the entry where the first put it.
        Ok(MoveOutcome::OldGone) if moved_there(registry, &from, &to).await => Settled::Stands,
        Ok(MoveOutcome::OldGone) => {
            Box::pin(end_rotated(
                settling,
                registry,
                rotation,
                SessionEndReason::RevokedDuringRotation,
                "the registry no longer holds the key the session rotated from: it was \
                 revoked while its request ran; ending it",
            ))
            .await
        }
        Ok(MoveOutcome::Full) => {
            // The old key is still held and would stay listed and counted
            // for a session that ends here.
            note_revocation(
                registry.invalidate_session(user, key).await,
                "ending a session whose registry entry could not move",
            );
            Box::pin(end_rotated(
                settling,
                registry,
                rotation,
                SessionEndReason::NotTracked,
                "the registry holds too many former keys of the user to move the rotated \
                 session; ending it",
            ))
            .await
        }
        // Under either `UnknownLiveness`: the registry still holds the old
        // key and not the new one, so the cookie of the new key would end
        // as not registered on the first later request the registry answers.
        // The old key is let go as for a full registry, as far as the
        // registry answers.
        Err(e) => {
            tracing::error!(
                user_id = %user,
                error = %e,
                "the registry could not move the rotated session"
            );
            note_revocation(
                registry.invalidate_session(user, key).await,
                "ending a session whose registry entry could not move",
            );
            Box::pin(end_rotated(
                settling,
                registry,
                rotation,
                SessionEndReason::NotTracked,
                "the registry could not move the rotated session; ending it",
            ))
            .await
        }
    }
}

/// The registry could not say whether it holds the key the session is to
/// carry: [`UnknownLiveness`] decides. `Accept` keeps it (the cookie is
/// set); `Reject` ends it as not tracked.
async fn on_unknown<S>(
    settling: Settling<'_, S>,
    registry: &dyn SessionRegistryHandle,
    rotation: &Rotation,
) -> Settled
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    match settling.unknown {
        UnknownLiveness::Accept => Settled::Stands,
        UnknownLiveness::Reject => {
            Box::pin(end_rotated(
                settling,
                registry,
                rotation,
                SessionEndReason::NotTracked,
                "the registry could not confirm the rotated session; ending it",
            ))
            .await
        }
    }
}

/// End a rotated session: remove any entry under its new key (one a handler
/// registered; harmless otherwise), then end its row under the new key
/// through the ending protocol. `why` is logged at error level.
///
/// Answers [`Settled::Ended`] for a session that was ended, or whose row
/// another request had moved or ended meanwhile (that request recorded what
/// it did), and [`Settled::Untracked`] for one that is kept because its
/// ending could not be recorded or its row could not be read, unless it was
/// revoked while its request ran
/// ([`SessionEndReason::RevokedDuringRotation`]). Such a session gets no
/// cookie even then: its revoker recorded the revocation, and the cookie of
/// its new key would let it be served wherever the registry cannot answer
/// under [`UnknownLiveness::Accept`]. Its row stays under a key no cookie
/// names until the store's lifetime ends it. A session the registry did not
/// track ([`SessionEndReason::NotTracked`]) keeps its cookie, and the next
/// request ends it at the load.
async fn end_rotated<S>(
    settling: Settling<'_, S>,
    registry: &dyn SessionRegistryHandle,
    rotation: &Rotation,
    reason: SessionEndReason,
    why: &'static str,
) -> Settled
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    tracing::error!(why);
    note_revocation(
        registry
            .invalidate_session(&rotation.user_id, &rotation.new)
            .await,
        "ending a session whose key rotated",
    );
    let ended = rotation.ended(reason);
    match end_stored_session(
        settling.store,
        settling.audit,
        ended,
        settling.now,
        settling.ttl,
    )
    .await
    {
        RowEnding::Ended => {
            // The impersonation the session carried ended with it.
            if let Some(anchor) = &rotation.anchor {
                release_entries(Some(registry), &[anchor.entry]).await;
            }
            Settled::Ended
        }
        RowEnding::Missing => Settled::Ended,
        RowEnding::Kept if reason == SessionEndReason::RevokedDuringRotation => Settled::Ended,
        RowEnding::Kept => Settled::Untracked,
    }
}

/// Settle the registry for the response of a request: move the entry of a
/// session that stayed signed in across a key change, and say how the
/// session stands.
pub(crate) async fn settle_registry<S>(
    store: &S,
    registry: Option<&Arc<dyn SessionRegistryHandle>>,
    (unknown, audit): (UnknownLiveness, &dyn SessionEndAudit),
    (now, ttl): (axess_clock::Timestamp, std::time::Duration),
    outcome: &FinalizeOutcome,
) -> Settled
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    match (registry, &outcome.rotation) {
        (Some(registry), Some(rotation)) => {
            let settling = Settling {
                store,
                unknown,
                audit,
                now,
                ttl,
            };
            move_registry_entry(settling, registry, rotation).await
        }
        _ => Settled::Stands,
    }
}
