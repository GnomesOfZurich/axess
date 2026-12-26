//! Ending a stored session the load decided to end: claim it, record the
//! ending, remove the row, in that order and in a task of its own.
//!
//! The order is what keeps the audit trail whole. The row is written before
//! the session is removed, so a session is never gone without its row; a
//! sink that fails leaves the session stored (and refused), so the next
//! request that presents it tries again. The claim comes before both, so of
//! several requests that carry the same cookie one records the ending and
//! the others record nothing. And the three steps run in a task the request
//! only waits for, so a client that disconnects between two of them does
//! not stop the third. The registry entries go in that task too, after the row.
//!
//! The claim is the decision to end the session, and it keeps the reason.
//! A request that finds a claim older than its lease finishes that ending,
//! for that reason, whatever the session looks like by then: the audit row
//! may already be written, and a session with a row that says it ended is
//! not served again. Such an ending is never taken back. Only the request
//! that made a claim takes it back, when its own audit write failed.
//!
//! Once the sink has answered, the claim is marked recorded, in one
//! compare-and-swap before the removal. A request that finishes a recorded
//! ending removes the row and tells the sink nothing, so a removal that
//! failed after the record leaves no second audit row. Every call the sink
//! gets for one ending carries the stamp of its first claim, which covers
//! the one window left: a request that stopped between the sink's answer
//! and the mark.
//!
//! The ending runs in a spawned task, and a panic in it (in the sink or the
//! store an application supplies) stays in that task: it is logged at
//! `error` with its text, and the ending is deferred, so the request runs
//! as a guest and the claim lapses by itself.

use std::sync::Arc;
use std::time::Duration;

use axess_clock::Timestamp;
use tracing::Instrument;

use crate::session::data::{EndingClaim, SessionData, keeping_records};
use crate::session::id::SessionKey;
use crate::session::layer::audit::{LayerSessionEnded, SessionEndAudit, SessionEndReason};
use crate::session::storage::row_too_large;
use crate::session::store::{
    ConditionalUpdate, SessionRegistryHandle, SessionStore, note_revocation,
};

/// The session `data` is, as the audit sink is told of its ending under
/// `key`: `None` for a record that is not signed in (a guest, a login in
/// progress, a pending workflow), whose ending is nobody's audit row. A
/// step-up is the signed-in session it began from, and is recorded as it.
pub(crate) fn ended_record(
    data: &SessionData,
    key: SessionKey,
    reason: SessionEndReason,
) -> Option<LayerSessionEnded> {
    // One view names the whole session: its user, the tenant it signed in
    // to and its impersonation, whether it is authenticated or in a step-up.
    let signed_in = data.auth_state.signed_in()?;
    Some(LayerSessionEnded {
        user_id: *signed_in.user_id,
        tenant_id: *signed_in.tenant_id,
        session_key: key,
        impersonator: signed_in.impersonator.map(|imp| imp.admin),
        reason,
        // The claim stamps it, when the ending goes through one.
        claimed_at: None,
    })
}

/// A registry entry: whose it is, and under which key.
pub(crate) type Entry = (crate::authn::ids::UserId, SessionKey);

/// The registry entries of one row. There are never more than two, so they are
/// held in place: every signed-in request notes them, and allocates nothing
/// for it.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RowEntries([Option<Entry>; 2]);

impl RowEntries {
    pub(crate) fn iter(&self) -> impl Iterator<Item = Entry> + '_ {
        self.0.iter().copied().flatten()
    }

    pub(crate) fn contains(&self, entry: &Entry) -> bool {
        self.0.contains(&Some(*entry))
    }

    /// Forget `entry`, when it is one of them.
    pub(crate) fn remove(&mut self, entry: &Entry) {
        for held in &mut self.0 {
            held.take_if(|held| held == entry);
        }
    }
}

impl From<Entry> for RowEntries {
    fn from(entry: Entry) -> Self {
        Self([Some(entry), None])
    }
}

/// The registry entries a session that ended leaves behind: its own, under
/// `key`, and for an impersonation the entry its administrator holds it by.
/// None for a session that was not signed in.
pub(crate) fn entries_left(data: &SessionData, key: SessionKey) -> RowEntries {
    let own = data.auth_state.signed_in().map(|who| (*who.user_id, key));
    RowEntries([own, anchor_of(data)])
}

/// The entry the administrator holds an impersonation by; `None` for any
/// other session.
pub(crate) fn anchor_of(data: &SessionData) -> Option<Entry> {
    let signed_in = data.auth_state.signed_in()?;
    let imp = signed_in.impersonator?;
    Some((imp.admin, imp.registry_anchor(signed_in.user_id)))
}

/// Remove `entries` from the registry, once each: the last step of an
/// ending, which cannot undo it. Without it an ended session stays listed by
/// `active_sessions`, counted by the session limit, and a socket that
/// watches it is never told. A registry that fails is logged, as every
/// revocation is; the entry then lapses with its lifetime. Answers the keys the
/// ended sessions were under.
pub(crate) async fn release_entries(
    registry: Option<&dyn SessionRegistryHandle>,
    entries: &[Entry],
) -> Vec<SessionKey> {
    let mut ended = Vec::new();
    let Some(registry) = registry else {
        return ended;
    };
    let mut released: Vec<&Entry> = Vec::new();
    for entry in entries {
        if released.contains(&entry) {
            continue;
        }
        released.push(entry);
        let under = note_revocation(
            registry.invalidate_session(&entry.0, &entry.1).await,
            "removing the registry entry of a session the layer ended",
        );
        ended.extend(under.flatten());
    }
    ended
}

/// What became of an ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// This call ended the session: its ending is recorded and its row
    /// removed (or left claimed, when the store failed the removal).
    Done,
    /// This call ended nothing: the row could not be claimed or the ending
    /// recorded, or the task that ran the ending panicked. The row stands and
    /// the session is refused for this request.
    Deferred,
    /// This call ended nothing: another request wrote, moved or ended the row
    /// first. The session is refused for this request, and a caller that must
    /// end it reads the row again.
    Overtaken,
}

/// Everything the ending of a stored session needs, owned, so that it runs
/// to its end whatever becomes of the request that found the session.
pub(crate) struct StoredEnding<S> {
    pub(crate) store: S,
    pub(crate) audit: Arc<dyn SessionEndAudit>,
    /// The layer's registry, which loses the entries of the ended session.
    pub(crate) registry: Option<Arc<dyn SessionRegistryHandle>>,
    /// What is ended, and how.
    pub(crate) what: Ending,
}

/// A stored session to end: the row, what the sink is told, and the terms
/// of the claim.
pub(crate) struct Ending {
    /// The row as the store holds it: its revision is what the claim
    /// compares.
    pub(crate) row: SessionData,
    pub(crate) ended: LayerSessionEnded,
    /// The layer's clock, which stamps the claim.
    pub(crate) now: Timestamp,
    pub(crate) ttl: Duration,
    /// The row already carried a claim (`row.ending`), older than its
    /// lease: an earlier request decided this ending and did not finish it.
    /// Its audit row may already be written, so the ending is not taken back
    /// when the sink fails here; the claim this request stamps is left to
    /// lapse, and the next request that presents the session finishes it.
    /// When that claim is marked recorded, the sink is not told again.
    pub(crate) resumed: bool,
}

/// How many times the removal of a recorded ending is asked of the store.
const REMOVAL_ATTEMPTS: usize = 2;

/// How many times a claim is taken back, or marked recorded, when
/// concurrent writes keep moving the row it is on.
const CLAIM_WRITE_ATTEMPTS: usize = 3;

/// How many bytes of a panic's text the log line keeps.
const PANIC_TEXT_BYTES: usize = 512;

/// Wait for a task the layer spawned for one of its steps: its answer, or
/// `None` when the task panicked or the runtime is shutting down. A panic
/// is not raised again in the request that waits: it is logged at `error`
/// with its text, under `step`, and the caller settles as it does when the
/// runtime shuts down, with nothing known to be done.
pub(crate) async fn join_step<T>(
    task: tokio::task::JoinHandle<T>,
    step: &'static str,
) -> Option<T> {
    match task.await {
        Ok(answer) => Some(answer),
        Err(join) if join.is_panic() => {
            let payload = join.into_panic();
            let text = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("a panic without text");
            tracing::error!(
                step,
                panic = %axess_identity::log_text::log_safe(text, PANIC_TEXT_BYTES),
                "session layer: a spawned step panicked; nothing it did is relied on, and the \
                 request goes on as though the step had not run"
            );
            None
        }
        // The runtime is shutting down: nothing is known to be done.
        Err(_) => None,
    }
}

impl<S> StoredEnding<S>
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    /// Run the ending in a task of its own and wait for it. Dropping the
    /// caller does not stop the task. A task that panicked, or that the
    /// shutdown of the runtime cancelled, ended nothing this request can
    /// rely on: [`Ended::Deferred`].
    pub(crate) async fn run_detached(self) -> Ended {
        join_step(
            tokio::spawn(Box::pin(self.run()).in_current_span()),
            "ending a stored session",
        )
        .await
        .unwrap_or(Ended::Deferred)
    }

    async fn run(self) -> Ended {
        let left = entries_left(&self.what.row, self.what.ended.session_key);
        let ended = end_stored(&self.store, &*self.audit, self.what).await;
        if ended == Ended::Done {
            let left: Vec<_> = left.iter().collect();
            release_entries(self.registry.as_deref(), &left).await;
        }
        ended
    }
}

/// End a stored session: claim it, record the ending, remove the row. For a
/// caller that already runs in a task the request only waits for (the
/// finish of a request); the load goes through [`StoredEnding`].
pub(crate) async fn end_stored<S>(store: &S, audit: &dyn SessionEndAudit, what: Ending) -> Ended
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let Ending {
        row,
        mut ended,
        now,
        ttl,
        resumed,
    } = what;
    // The record names the session by the key of its row.
    let key = ended.session_key;

    // 1. The claim: of the requests that loaded this revision, one. A
    // request that takes an ending over keeps its first stamp, and whether
    // it was recorded.
    let claim = match row.ending.filter(|_| resumed) {
        Some(found) => found.taken_over_at(now),
        None => EndingClaim::new(now, ended.reason),
    };
    let mut claimed = row.clone();
    claimed.revision = row.revision.wrapping_add(1);
    claimed.ending = Some(claim);
    let mut write = store
        .update_if_revision(&key, row.revision, &claimed, ttl)
        .await;
    if let Err(e) = &write
        && row_too_large(e).is_some()
    {
        // Stored under a higher limit than the store has now. The session is
        // over, and its claim needs none of the custom data: with it the row
        // could never be ended, and a rotation that fails would leave the
        // session standing under its old id. The library's own records stay,
        // since a session whose ending is taken back goes on with them.
        tracing::warn!(
            error = %e,
            "the row of a session that ends is larger than the store takes; \
             ending it without its custom data"
        );
        keeping_records(&mut claimed.custom, |custom| {
            *custom = serde_json::Value::default();
        });
        write = store
            .update_if_revision(&key, row.revision, &claimed, ttl)
            .await;
    }
    match write {
        Ok(ConditionalUpdate::Written) => {}
        Ok(ConditionalUpdate::Conflict | ConditionalUpdate::Gone) => {
            tracing::debug!("another request wrote or ended the session first");
            return Ended::Overtaken;
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                "claiming a session to end it failed; it is refused and left for the next request"
            );
            return Ended::Deferred;
        }
    }

    // 2. The row, while the session is still stored, unless an earlier
    // request wrote it.
    ended.claimed_at = Some(claim.stamp());
    if claim.recorded {
        tracing::info!(
            "the ending was recorded by the request that began it; only its row is removed"
        );
    } else if !record(store, audit, &ended, claimed, ttl, resumed).await {
        return Ended::Deferred;
    }

    // 3. The removal. The ending is recorded, so a store that fails here is
    // asked once more before the row is left to its claim.
    for attempt in 1..=REMOVAL_ATTEMPTS {
        match store.delete(&key).await {
            Ok(()) => break,
            Err(e) if attempt < REMOVAL_ATTEMPTS => {
                tracing::warn!(error = %e, "deleting an ended session failed; trying again");
            }
            Err(e) => tracing::error!(
                error = %e,
                "deleting an ended session failed; the row stays claimed and refused, and a \
                 request that presents it after the claim's lease removes it"
            ),
        }
    }
    Ended::Done
}

/// Tell `audit` of `ended`, and mark the claim on `claimed` (the row as
/// this request wrote it) recorded once the sink has answered. Says whether
/// the ending is recorded. A sink that fails takes the claim back, unless
/// the ending was `resumed` from an earlier request, whose call may already
/// have been recorded.
async fn record<S>(
    store: &S,
    audit: &dyn SessionEndAudit,
    ended: &LayerSessionEnded,
    claimed: SessionData,
    ttl: Duration,
    resumed: bool,
) -> bool
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let key = ended.session_key;
    if let Err(e) = audit.session_ended(ended).await {
        tracing::error!(
            error = %e,
            reason = ended.reason.as_str(),
            "session layer: the audit row of an ending could not be written; \
             the session is not ended"
        );
        if resumed {
            tracing::error!(
                "the ending was begun by an earlier request and may already be recorded: \
                 it is not taken back, and the next request that presents the session \
                 after the claim's lease tries again"
            );
        } else {
            let released = rewrite_claim(store, &key, claimed, None, ttl).await;
            note_claim_write(released, "releasing the claim on a session");
        }
        return false;
    }
    // The record is written: the claim says so, so that a request that
    // finishes this ending does not write a second.
    let recorded = claimed.ending.map(|claim| EndingClaim {
        recorded: true,
        ..claim
    });
    let marked = rewrite_claim(store, &key, claimed, recorded, ttl).await;
    note_claim_write(marked, "marking the ending of a session recorded");
    true
}

/// What became of a rewrite of the claim on a session's row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimWrite {
    /// Written, or there was nothing left to write: the row is gone, or
    /// holds another request's claim.
    Settled,
    /// The store failed.
    Failed,
    /// Concurrent writes kept moving the row.
    Outrun,
}

/// Put `to` in the place of the claim `written` carries (the row as this
/// request wrote it): `None` takes the claim back, a claim marked recorded
/// says the audit row is written. Requests that were already running may
/// have written the row meanwhile (a write keeps the claim it finds), so on
/// a conflict the claim is rewritten on the row as it is stored now, and
/// only while it is still this claim.
async fn rewrite_claim<S>(
    store: &S,
    key: &SessionKey,
    written: SessionData,
    to: Option<EndingClaim>,
    ttl: Duration,
) -> ClaimWrite
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
{
    let claim = written.ending;
    let mut current = written;
    for attempt in 1..=CLAIM_WRITE_ATTEMPTS {
        if attempt > 1 {
            current = match super::load_current(store, key).await {
                Ok(Some(current)) if current.ending == claim => current,
                // Gone, or under another request's claim: not this one's to
                // rewrite.
                Ok(_) => return ClaimWrite::Settled,
                Err(e) => {
                    tracing::error!(error = %e, "reading a claimed session failed");
                    return ClaimWrite::Failed;
                }
            };
        }
        // The row is rewritten in place: on a conflict the next attempt
        // reads it again, so nothing reads this copy after the write.
        let old = current.revision;
        current.revision = old.wrapping_add(1);
        current.ending = to;
        match store.update_if_revision(key, old, &current, ttl).await {
            Ok(ConditionalUpdate::Written | ConditionalUpdate::Gone) => {
                return ClaimWrite::Settled;
            }
            Ok(ConditionalUpdate::Conflict) => {}
            Err(e) => {
                tracing::error!(error = %e, "writing the claim on a session failed");
                return ClaimWrite::Failed;
            }
        }
    }
    ClaimWrite::Outrun
}

/// Log a rewrite of a claim, `what`, that did not settle. Either way the
/// claim lapses by itself: a claim not taken back is finished by the next
/// request that presents the session after its lease, and a record not
/// marked is made again by it, with the same claim stamp.
fn note_claim_write(outcome: ClaimWrite, what: &'static str) {
    match outcome {
        ClaimWrite::Settled => {}
        ClaimWrite::Failed => tracing::error!(
            step = what,
            "the claim on a session could not be rewritten; it lapses by itself"
        ),
        ClaimWrite::Outrun => tracing::error!(
            step = what,
            "the claim on a session kept losing to concurrent writes; it lapses by itself"
        ),
    }
}
