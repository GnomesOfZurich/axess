//! The limit on a user's concurrent sessions, as every way of signing in
//! applies it: a login of a factor, a login at a provider, and the start of
//! an impersonation, which counts for its administrator.
//!
//! A sign-in asks for the limit before it registers
//! ([`session_limit`](AuthnService::session_limit)) and hands it on once it
//! has ([`hold_to_limit`](AuthnService::hold_to_limit)). Nobody's session
//! ends before the sign-in stands: behind a session layer the finish holds
//! it to the limit once the new session is stored, and with no layer the
//! sign-in does so itself once its audit row is written
//! ([`stands_under_limit`](AuthnService::stands_under_limit)), after the
//! last of its refusals. So a login refused, given up or not stored later on
//! ends none.

use std::sync::Arc;

use super::AuthnService;
use super::pending_entries::PendingEntries;
use crate::authn::ids::UserId;
use crate::authn::store::{FactorStore, IdentityStore};
use crate::session::extractor::AuthSession;
use crate::session::id::SessionKey;
use crate::session::layer::entries::SessionLimit;
use crate::session::layer::handle::SettledBy;
use crate::session::layer::lifecycle::{RoomBegun, begin_room};
use crate::session::store::{RevocationError, SessionRegistryHandle};

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The limit `user` is held to who signs in on `session`; `None` without
    /// one. The entry the registry holds the session under for this user goes
    /// when the new one stands, and is not counted beside it.
    ///
    /// # Errors
    ///
    /// The registry cannot list the user's sessions. The caller refuses the
    /// sign-in: counting none would let every one in over the limit.
    pub(super) async fn session_limit(
        &self,
        reg: &dyn SessionRegistryHandle,
        user: &UserId,
        session: &AuthSession,
    ) -> Result<Option<SessionLimit>, RevocationError> {
        let limit = self.limit_and_standing(reg, user, session).await?;
        Ok(limit.map(|(limit, _)| limit))
    }

    /// [`session_limit`](Self::session_limit), with the sessions the user has
    /// now, as the registry lists them.
    pub(super) async fn limit_and_standing(
        &self,
        reg: &dyn SessionRegistryHandle,
        user: &UserId,
        session: &AuthSession,
    ) -> Result<Option<(SessionLimit, Vec<SessionKey>)>, RevocationError> {
        let Some(max) = self.inner.max_sessions_per_user else {
            return Ok(None);
        };
        let standing = reg.held_sessions(user).await.inspect_err(|e| {
            tracing::error!(
                user_id = %user,
                error = %e,
                "session registry could not list the user's sessions; refusing the sign-in \
                 under the concurrent session limit"
            );
        })?;
        let limit = SessionLimit {
            user: *user,
            max,
            replaced: session.held_for(user).await,
            stood_before: None,
            metrics: self.inner.metrics.clone(),
        };
        Ok(Some((limit, standing)))
    }

    /// Hold the sign-in this request registered to `limit`, once it stands:
    /// the finish ends the sessions over the limit once the session is stored
    /// and its audit row written, and a sign-in with no layer behind its
    /// session does so itself at [`stands_under_limit`](Self::stands_under_limit).
    ///
    /// The user's sessions end from the front of the registry's list, unused
    /// ones before the oldest; the newest of them never does.
    pub(super) async fn hold_to_limit(&self, limit: Option<SessionLimit>, session: &AuthSession) {
        if let Some(limit) = limit {
            session.entries(|known| known.hold_to(limit)).await;
        }
    }

    /// Hold the sign-in that stands under `entry` to the limit it was given,
    /// now that its audit row is written, and say whether it stands: for a
    /// session no layer stands behind, which has no finish to do it. Behind a
    /// layer, and without a limit, the sign-in stands.
    ///
    /// The sign-in stands or falls here, and so does one that registered
    /// since: when those fill the limit, this one has lost. The sessions of
    /// `leaving`, by the keys they were registered under, end with a sign-in
    /// that stands, whatever the limit, and take no place under it. A registry
    /// that cannot say which key such a session has now would have it counted
    /// against another device, so the sign-in does not stand.
    ///
    /// `owed` is settled as soon as the sign-in stands, before the wait for
    /// the sessions that end for it: a caller that goes away during that wait
    /// leaves the sign-in standing.
    pub(super) async fn stands_under_limit(
        &self,
        entry: &SessionKey,
        session: &AuthSession,
        leaving: &[SessionKey],
        owed: Option<&mut PendingEntries>,
    ) -> bool {
        let Some(room) = self.room_under_limit(entry, session, leaving).await else {
            return false;
        };
        if let Some(owed) = owed {
            owed.settle();
        }
        room.made().await;
        true
    }

    /// The judgement of [`stands_under_limit`](Self::stands_under_limit):
    /// `None` for a sign-in that does not stand.
    async fn room_under_limit(
        &self,
        entry: &SessionKey,
        session: &AuthSession,
        leaving: &[SessionKey],
    ) -> Option<RoomBegun> {
        let Some(reg) = &self.inner.registry else {
            return Some(RoomBegun::NONE_TO_END);
        };
        if session.settled_by().await != SettledBy::Service {
            return Some(RoomBegun::NONE_TO_END);
        }
        let Some(limit) = session.entries(|known| known.take_limit()).await else {
            return Some(RoomBegun::NONE_TO_END);
        };
        let kept = make_room_beside(reg, entry, &limit, leaving).await;
        if !matches!(kept, Ok(Some(_))) {
            tracing::error!(
                user_id = %limit.user,
                listed = kept.is_ok(),
                "the registry could not read the user's sessions as the sign-in stood, no \
                 longer holds this one, or holds as many newer ones as the concurrent \
                 session limit allows; refusing authentication"
            );
        }
        kept.ok().flatten()
    }
}

/// [`begin_room`] for a sign-in no finish holds to the limit, unless newer ones
/// fill that alone; `leaving` as
/// [`stands_under_limit`](AuthnService::stands_under_limit) takes it.
async fn make_room_beside(
    reg: &Arc<dyn SessionRegistryHandle>,
    entry: &SessionKey,
    limit: &SessionLimit,
    leaving: &[SessionKey],
) -> Result<Option<RoomBegun>, RevocationError> {
    let mut now_under = Vec::with_capacity(leaving.len());
    for key in leaving {
        now_under.extend(reg.current_key(&limit.user, key).await?);
    }
    if limit.filled_after(entry, &reg.held_sessions(&limit.user).await?) {
        return Ok(None);
    }
    begin_room(reg, entry, limit, &now_under).await
}
