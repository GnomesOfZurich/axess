//! The sessions one login owes an end to, held so that no way out of the
//! login can lose them.
//!
//! `maintain_oidc_sid_map` takes mappings out of the `sid` map at once: the
//! entries aged past the TTL, and the mapping the login displaces. The
//! sessions behind them have to be ended too, but only later (after the
//! `Authenticated` audit row is written), so between the two there is a gap in
//! which the caller can drop the future (a client that hangs up, a timeout).
//! A session whose mapping is gone and which was never ended is out of reach
//! of any `sid` logout, for good.
//!
//! [`PendingEnds`] closes the gap. It owns what is owed; whichever way the
//! login leaves, it settles:
//!
//! - [`commit`](PendingEnds::commit): the login stands, so every owed session
//!   ends;
//! - [`refuse`](PendingEnds::refuse): the login was refused, so the displaced
//!   mapping goes back (a refused login ends nobody's session) and only the
//!   aged-out sessions end; when the mapping cannot go back (another login
//!   has taken its key since, or the store does not answer), the displaced
//!   session ends too, since no `sid` logout could reach it;
//! - dropped without either: the future was cancelled, so every owed session
//!   ends on a spawned task, which outlives the cancelled caller.
//!
//! The ending itself also runs on a spawned task, so cancelling the caller
//! while it is in flight does not abort the invalidations it started. Each
//! such task is counted by the service's [`OwedEnds`], which
//! `AuthnService::drain_owed_ends` waits on in a graceful shutdown.
//!
//! A runtime that stops drops those tasks unrun, and a process that dies
//! takes them with it. So the store itself records a displaced session as
//! owed an end, in the step that displaces it, until an end is done
//! (`end_sessions` settles the record) or its mapping is put back. A login
//! that finds a record older than a live login takes to settle owes that end
//! itself
//! ([`take_over_left_behind`](PendingEnds::take_over_left_behind)): with a
//! store that outlives the process, the end survives a crash and is done
//! after the restart.
//!
//! What a cancelled login leaves in the map is its own mapping, the one
//! `insert_displacing` put in before the login settled. That is deliberate.
//! Whether the newcomer's session lives is unknowable from here: cancelled
//! above the session layer, its row was never written and the entry points
//! at nothing; cancelled inside a handler that still returns, the layer
//! saves the row and the entry is the only way a `sid` logout reaches that
//! session. Keeping the entry costs a stale map slot that the TTL prune or
//! the capacity eviction reclaims, and that `remove_session` drops when the
//! session ends; dropping it could leave a live session unreachable. The
//! displaced session ends for the same reason read the other way: its
//! mapping is already gone, so ending it is the only way to be sure it does
//! not stay reachable by nothing.

use super::SubjectSession;
use super::concurrent;
use crate::authn::service::builder::OwedEnds;
use crate::federation::sid_map::{DisplacedSid, RestoreOutcome, SidKey};
use crate::federation::sid_store::SidStore;
use crate::session::store::{SessionRegistryHandle, note_revocation};
use std::sync::Arc;
use std::time::Duration;

/// How long a live login may take between displacing a mapping and settling
/// the end it owes the displaced session. A session the `sid` store has held
/// owed for longer was owed by a login whose process died first, and the
/// next login ends it.
const OWED_END_GRACE: axess_clock::SignedDuration = axess_clock::SignedDuration::seconds(300);

/// How many sessions left owed one login takes over.
const LEFT_BEHIND_BATCH: usize = 16;

/// How long a refused login waits for the `sid` store to put the displaced
/// mapping back before it ends that session instead: a store that hangs must
/// not leave a live session that no `sid` logout can reach.
const RESTORE_TIMEOUT: Duration = Duration::from_secs(5);

/// A login the sid store could not record: its subject record or its `sid`
/// mapping was not written, so no logout from the provider could reach its
/// session, and the login is refused. It carries what the steps before the
/// failure took out of the map, still owed (boxed: the answer of a login
/// that went through stays small).
pub(super) struct Unrecorded(pub(super) Box<PendingEnds>);

/// Sessions owed an end by one login. See the [module docs](self).
pub(super) struct PendingEnds {
    registry: Option<Arc<dyn SessionRegistryHandle>>,
    sid_map: Arc<dyn SidStore>,
    /// Where the tasks that end what is owed are counted.
    tracker: OwedEnds,
    /// Aged out of the `sid` map by the TTL prune, or left owed by a login
    /// that never settled: ended whether or not the login stands.
    aged: Vec<SubjectSession>,
    /// The mapping this login displaced, and the issuer it was under: ended
    /// only if the login stands, put back if it is refused.
    displaced: Option<(SidKey, DisplacedSid)>,
    /// How long a refused login waits for the store to put the displaced
    /// mapping back before it ends that session instead.
    restore_timeout: Duration,
    settled: bool,
}

impl PendingEnds {
    /// A holder with nothing owed yet, whose tasks `tracker` counts. Without
    /// a registry nothing can be ended and nothing is ever owed.
    pub(super) fn new(
        registry: Option<Arc<dyn SessionRegistryHandle>>,
        sid_map: Arc<dyn SidStore>,
        tracker: OwedEnds,
    ) -> Self {
        Self {
            registry,
            sid_map,
            tracker,
            aged: Vec::new(),
            displaced: None,
            restore_timeout: RESTORE_TIMEOUT,
            settled: false,
        }
    }

    /// Wait `timeout` instead of [`RESTORE_TIMEOUT`] for the store to take
    /// the displaced mapping back of a refused login.
    #[cfg(test)]
    pub(super) fn restore_timeout(mut self, timeout: Duration) -> Self {
        self.restore_timeout = timeout;
        self
    }

    /// Owe the end of a session the TTL prune took out of the map.
    pub(super) fn age_out(&mut self, session: SubjectSession) {
        self.aged.push(session);
    }

    /// Owe the ends the store has held owed for longer than
    /// [`OWED_END_GRACE`], at most [`LEFT_BEHIND_BATCH`] of them: ends of
    /// logins whose process died before they were done. They are ended
    /// whether or not this login stands. A store that cannot answer leaves
    /// them for the next login.
    pub(super) async fn take_over_left_behind(&mut self, now: axess_clock::Timestamp) {
        let cutoff = now
            .checked_sub(OWED_END_GRACE)
            .unwrap_or(axess_clock::Timestamp::MIN);
        let left = match self
            .sid_map
            .owed_ends_before(cutoff, LEFT_BEHIND_BATCH)
            .await
        {
            Ok(left) => left,
            Err(e) => {
                tracing::warn!(error = %e, "sid store: the session ends left owed were not read");
                return;
            }
        };
        for (issuer, user, session) in left {
            tracing::warn!(
                iss = %crate::authn::service::log_text::logged_request_text(&issuer),
                user_id = %user,
                session = %session.prefix(),
                "sid store: ending a session another login owed an end and never settled"
            );
            self.aged.push((issuer, user, session));
        }
    }

    /// Owe the displaced mapping, to be ended or restored.
    pub(super) fn displace(&mut self, key: SidKey, displaced: DisplacedSid) {
        self.displaced = Some((key, displaced));
    }

    /// Everything owed, taken out of the holder: the aged-out sessions and
    /// the displaced one.
    fn take_owed(&mut self) -> Vec<SubjectSession> {
        let mut owed = std::mem::take(&mut self.aged);
        if let Some((key, displaced)) = self.displaced.take() {
            owed.push((key.0, displaced.user, displaced.session));
        }
        owed
    }

    /// The login stands: end every owed session.
    ///
    /// The ends run on a spawned task, which this waits for. The task is not
    /// tied to this future: if the caller drops it while waiting, the task
    /// still finishes.
    pub(super) async fn commit(mut self) {
        self.settled = true;
        let owed = self.take_owed();
        if owed.is_empty() || self.registry.is_none() {
            return;
        }
        let task = self
            .tracker
            .spawn(end_owed(self.registry.clone(), self.sid_map.clone(), owed));
        if let Err(e) = task.await {
            tracing::error!(error = %e, "ending the sessions a login owed failed");
        }
    }

    /// The login was refused: put the displaced mapping back and end only the
    /// sessions that aged out.
    ///
    /// The restore and the ends run on a spawned task, handed everything
    /// that is owed before the first await: a caller cancelled while the
    /// restore is on the wire (a networked store's round trip) leaves the
    /// task running, so neither the aged-out sessions nor the displaced
    /// mapping is lost.
    pub(super) async fn refuse(mut self) {
        self.settled = true;
        let task = self.tracker.spawn(settle_refused(
            self.registry.clone(),
            self.sid_map.clone(),
            std::mem::take(&mut self.aged),
            self.displaced.take(),
            self.restore_timeout,
        ));
        if let Err(e) = task.await {
            tracing::error!(error = %e, "settling a refused login's owed sessions failed");
        }
    }
}

impl Drop for PendingEnds {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        // Dropped unsettled: the login future was cancelled. Whether it would
        // have stood is unknowable, and the mappings are already out of the
        // map, so the sessions end rather than stay unreachable.
        let owed = self.take_owed();
        if owed.is_empty() || self.registry.is_none() {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                self.tracker.spawn_on(
                    &runtime,
                    end_owed(self.registry.take(), self.sid_map.clone(), owed),
                );
            }
            Err(_) => tracing::error!(
                owed = owed.len(),
                "a cancelled OAuth login owed session ends and no runtime is left to run them"
            ),
        }
    }
}

/// What a refused login owes: put the displaced mapping back, and end the
/// aged-out sessions.
///
/// The two run side by side, so a store that hangs on the restore does not
/// hold up the ends. A restore that found the key taken by another login
/// since, or that the store failed or did not finish within `timeout`, leaves
/// the displaced session live with no mapping, out of reach of every `sid`
/// logout, so that session ends with the aged-out ones. So does one whose
/// session has already left the subject registry: ending an ended session
/// is harmless, and nothing then rests on the registry's word alone.
async fn settle_refused(
    registry: Option<Arc<dyn SessionRegistryHandle>>,
    sid_map: Arc<dyn SidStore>,
    aged: Vec<SubjectSession>,
    displaced: Option<(SidKey, DisplacedSid)>,
    timeout: Duration,
) {
    let restore = async {
        let Some((key, displaced)) = displaced else {
            return;
        };
        let (user, session) = (displaced.user, displaced.session);
        let attempt =
            tokio::time::timeout(timeout, sid_map.restore_if_vacant(key.clone(), displaced)).await;
        let ends = match attempt {
            Ok(Ok(RestoreOutcome::Restored)) => {
                tracing::debug!(
                    iss = %crate::authn::service::log_text::logged_request_text(&key.0),
                    "sid_map: put back the mapping a refused login had displaced"
                );
                false
            }
            Ok(Ok(RestoreOutcome::Taken)) => {
                tracing::warn!(
                    iss = %crate::authn::service::log_text::logged_request_text(&key.0),
                    session = %session.prefix(),
                    "sid_map: the displaced mapping was not put back: another login has \
                     taken its key; ending its session"
                );
                true
            }
            Ok(Ok(RestoreOutcome::Gone)) => {
                tracing::debug!(
                    iss = %crate::authn::service::log_text::logged_request_text(&key.0),
                    session = %session.prefix(),
                    "sid_map: the displaced session has left the subject registry; ending it"
                );
                true
            }
            Ok(Err(_)) | Err(_) => {
                tracing::warn!(
                    iss = %crate::authn::service::log_text::logged_request_text(&key.0),
                    session = %session.prefix(),
                    "sid_map: the displaced mapping could not be put back; ending its session"
                );
                true
            }
        };
        if ends {
            end_owed(
                registry.clone(),
                sid_map.clone(),
                vec![(key.0, user, session)],
            )
            .await;
        }
    };
    tokio::join!(end_owed(registry.clone(), sid_map.clone(), aged), restore);
}

/// End `sessions` through `registry`: nothing without a registry, which
/// owes nothing, and nothing when no session is owed.
async fn end_owed(
    registry: Option<Arc<dyn SessionRegistryHandle>>,
    sid_map: Arc<dyn SidStore>,
    sessions: Vec<SubjectSession>,
) {
    if let Some(registry) = registry
        && !sessions.is_empty()
    {
        end_sessions(registry, sid_map, sessions).await;
    }
}

/// End each session in the registry, concurrently within the bound, and for
/// each the registry confirmed it ended, forget it in the subject registry
/// and settle the end the store held it owed.
///
/// A session the registry could not end is still live, and its `sid`
/// mapping is already gone, so the subject entry is the one way a later
/// `sub` logout still reaches it: it is kept. Forgetting it on the failed
/// end would put the session out of reach of every logout for good. A call
/// that panicked is a failed end: the registry's answer is unknown.
async fn end_sessions(
    registry: Arc<dyn SessionRegistryHandle>,
    sid_map: Arc<dyn SidStore>,
    sessions: Vec<SubjectSession>,
) {
    let outcomes = concurrent::bounded(sessions, |(_, user, session)| {
        let registry = Arc::clone(&registry);
        async move {
            let outcome = registry.invalidate_session(&user, &session).await;
            let ended = outcome.is_ok();
            note_revocation(outcome, "ending a displaced OAuth session");
            ended
        }
    })
    .await;
    for ((issuer, user, session), ended) in outcomes {
        if ended == Some(true) {
            if let Err(e) = sid_map
                .forget_subject_session(&issuer, &user, &session)
                .await
            {
                tracing::warn!(error = %e, "sid store: an ended session was not forgotten");
            }
            if let Err(e) = sid_map.settle_owed_end(&session).await {
                tracing::warn!(
                    error = %e,
                    "sid store: the end owed an ended session was not settled; \
                     a later login ends it again"
                );
            }
        } else {
            tracing::warn!(
                iss = %crate::authn::service::log_text::logged_request_text(&issuer),
                user_id = %user,
                session = %session.prefix(),
                "the registry could not end a displaced OAuth session; \
                 it stays in the subject registry for a later logout"
            );
        }
    }
}
