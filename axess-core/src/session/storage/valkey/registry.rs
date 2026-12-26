//! Valkey-backed [`SessionRegistry`] implementation.
//!
//! See the [module-level docs](super) for the registry data-type
//! rationale (Redis sorted sets keyed on `register`-time millis for FIFO
//! eviction ordering) and the pub/sub revocation channel layout.

use super::internal::{
    DROP_ORPHANS_SCRIPT, END_ONE_SCRIPT, ENDED_AT_MEMBER, KEEP_ONE_ABSENT, KEEP_ONE_HELD,
    KEEP_ONE_MOVED, KEEP_ONE_SCRIPT, MOVE_FULL, MOVE_GONE, MOVE_MOVED, MOVE_SCRIPT, Member,
    UserKeys, ValkeyStoreError, oldest_first, registry_cutoff_ms, registry_key_ttl_secs,
    registry_member_due, registry_member_ttl_ms, revocation_session_channel,
    revocation_user_channel, script_refused, script_unavailable, user_keys,
};
use super::subscriber::SharedSubscriber;
use crate::authn::ids::UserId;
use crate::session::{
    id::SessionKey,
    store::{
        Admission, CutOff, MAX_MOVE_RECORDS_PER_USER, MissedNotice, MoveOutcome, RegisterOutcome,
        SessionRegistry, StandOutcome,
    },
};
use crate::valkey_once::{ANSWER_KEPT_SECS, call_mark};
use axess_clock::Clock;
use axess_rng::{SecureRng, SystemRng};
use fred::prelude::*;
use fred::types::sorted_sets::{Ordering, ZRange, ZRangeBound, ZRangeKind};
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;

mod admit;
mod build;
mod former_key;
mod plain;
mod watch;

use former_key::moved_to;

/// Lower bound of the expired range: every score from the beginning.
fn expired_min() -> ZRange {
    ZRange {
        kind: ZRangeKind::Inclusive,
        range: ZRangeBound::NegInfiniteScore,
    }
}

/// Upper bound of the expired range: scores at or below `cutoff`.
fn expired_max(cutoff: f64) -> ZRange {
    ZRange {
        kind: ZRangeKind::Inclusive,
        range: ZRangeBound::Score(cutoff),
    }
}

/// Lower bound of the live range: scores strictly above `cutoff`.
fn live_min(cutoff: f64) -> ZRange {
    ZRange {
        kind: ZRangeKind::Exclusive,
        range: ZRangeBound::Score(cutoff),
    }
}

/// Upper bound of the live range: no upper limit.
fn live_max() -> ZRange {
    ZRange {
        kind: ZRangeKind::Inclusive,
        range: ZRangeBound::InfiniteScore,
    }
}

/// The error of a listing that met a member which is not a session key. It
/// names no member: whatever was written there is not echoed.
fn member_not_a_key() -> ValkeyStoreError {
    ValkeyStoreError::Connection(fred::error::Error::new(
        fred::error::ErrorKind::Protocol,
        "a registry member is not a session key",
    ))
}

/// The members a listing read, as session keys, in their order.
///
/// A member that is not a key fails the whole listing. Leaving it out would
/// answer a shorter list than the registry holds, and the session limit
/// counts this list: one member it cannot read would let a user hold one
/// session more than the limit, with nothing said. An error is what the
/// trait asks for whenever the registry cannot answer.
fn listed_keys(members: Vec<String>) -> Result<Vec<SessionKey>, ValkeyStoreError> {
    members
        .iter()
        .map(|member| member.parse().map_err(|_| member_not_a_key()))
        .collect()
}

/// The keys of the sessions a cut-off ended, from the members its script
/// removed.
///
/// A member that is not a key is logged at `warn` and left out: the script
/// has already removed it, so the cut-off holds, and it names no stored row
/// for the caller to delete. Its text is not logged.
fn ended_keys(members: &[String]) -> Vec<SessionKey> {
    members
        .iter()
        .filter_map(|member| {
            let key = member.parse().ok();
            if key.is_none() {
                tracing::warn!(
                    target: "axess::session::valkey",
                    "a cut-off removed a registry member that is not a session key"
                );
            }
            key
        })
        .collect()
}

/// Milliseconds from a `TIME` reply: seconds, then microseconds within the
/// second.
pub(super) fn parse_server_time_ms(reply: &[String]) -> Option<i64> {
    let [secs, micros] = reply else { return None };
    let secs: i64 = secs.parse().ok()?;
    let micros: i64 = micros.parse().ok()?;
    secs.checked_mul(1000)?.checked_add(micros / 1000)
}

// ── ValkeySessionRegistry ────────────────────────────────────────────────────

/// Valkey-backed session registry using sorted sets.
///
/// Each user has a sorted set containing their valid session IDs, scored by
/// the time the session was registered or last found in use, in epoch
/// milliseconds. `is_valid` moves the score of a session that is used
/// forward once an eighth of the registry's `ttl` has gone, and a member lives
/// for nine eighths of it after its score, so for at least a whole `ttl` after
/// the check that last found it (an active session never lapses): reads treat
/// an older member as absent and prune it, so a session whose own key has long expired neither counts
/// toward `max_sessions_per_user` nor validates. Forced logout removes the
/// set (or a single member). An ending of every session also records its
/// time beside the set, for as long as a member lives: a registration of a
/// session admitted at or before it is refused, in the same script that
/// would write it, and `is_valid` holds no member admitted at or before it.
/// Clone is cheap: the inner client is `Arc`-based.
///
/// Scores and expiry cutoffs are read from the Valkey server's clock (one
/// `TIME` per operation), not from each app node's own, so nodes whose clocks
/// disagree still prune and order the same set the same way. DST tests inject
/// a [`Clock`] via [`with_clock`](Self::with_clock), which replaces the server
/// clock, so the `max_sessions_per_user` eviction order is deterministic
/// instead of depending on wall-clock millis between rapid `register()`
/// calls; with one injected, every node sharing the set must use the same one.
#[derive(Clone)]
pub struct ValkeySessionRegistry {
    pub(super) client: Client,
    prefix: Arc<str>,
    /// How long a member lives after the session's last use, at the least.
    /// Should be >= session TTL to avoid premature eviction. Default: 24
    /// hours.
    ttl: Duration,
    /// Injected clock for the score and the expiry cutoff. `None` reads the
    /// clock (`TIME`) of the Valkey server that holds the user's keys, so app
    /// nodes with skewed clocks agree; tests override via [`with_clock`](Self::with_clock).
    clock: Option<Arc<dyn Clock>>,
    /// Random source for the delays of the revocation watchers: before a
    /// recheck after dropped messages, and between two polls. Nothing else is
    /// drawn from it. Defaults to [`SystemRng`]; tests override via
    /// [`with_rng`](Self::with_rng).
    rng: Arc<dyn SecureRng>,
    /// The subscriber connection shared by this registry's revocation
    /// watchers and those of its clones.
    pub(super) subscriber: Arc<SharedSubscriber>,
}

impl ValkeySessionRegistry {
    /// Inject a [`Clock`] for deterministic-simulation testing, in place of
    /// the Valkey server's clock (the default): pass a `MockClock`-backed
    /// handle so the FIFO ordering score is deterministic across `register`
    /// calls. Not for production: it makes every node's own clock the
    /// authority for the shared set.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Inject the [`SecureRng`] that draws the delays of the revocation
    /// watchers: before one rechecks the registry after dropped pub/sub
    /// messages, and between its polls while it has no subscriber connection.
    /// Defaults to [`SystemRng`]. The mark that tells one ending from another
    /// is always drawn from [`SystemRng`]: two registries given the same seed
    /// still end what each was asked to.
    pub fn with_rng(mut self, rng: Arc<dyn SecureRng>) -> Self {
        self.rng = rng;
        self
    }

    /// The current time in epoch milliseconds: the injected clock's, or that
    /// of the Valkey server which holds `keys`. Every instance asks that one,
    /// so the times written under one user's keys are of one clock while the
    /// keys stay on one server. A failover, a slot that moves, and an
    /// instance whose map of the cluster is out of date bring another
    /// server's clock in, so the servers of a cluster keep their clocks in
    /// step (NTP).
    async fn now_ms(&self, keys: &UserKeys) -> Result<i64, ValkeyStoreError> {
        if let Some(clock) = &self.clock {
            return Ok(clock.now().unix_millis());
        }
        let reply: Vec<String> = self
            .client
            .custom(time_of(keys), Vec::<String>::new())
            .await?;
        parse_server_time_ms(&reply).ok_or_else(|| {
            ValkeyStoreError::Connection(fred::error::Error::new(
                fred::error::ErrorKind::Protocol,
                "malformed TIME reply",
            ))
        })
    }

    /// Write the time at which every session of the user ends, for the
    /// registry's lifetime. `GT` keeps a later time already there: an ending
    /// that read the clock first and lands last does not move the time back.
    async fn stamp_ending(&self, keys: &UserKeys) -> Result<(), ValkeyStoreError> {
        let now_ms = self.now_ms(keys).await?;
        let stamp = self.client.pipeline();
        stamp
            .zadd::<(), _, _>(
                &keys.ended_at,
                None,
                Some(Ordering::GreaterThan),
                false,
                false,
                (now_ms as f64, ENDED_AT_MEMBER),
            )
            .await?;
        stamp
            .expire::<(), _>(&keys.ended_at, registry_key_ttl_secs(self.ttl), None)
            .await?;
        Ok(stamp.all::<()>().await?)
    }

    /// Tell the watchers of `channel` that their session is revoked. The
    /// entry is already gone from the registry, so a failed publish costs
    /// only the push: it is tried once more, and when it still fails it is
    /// logged at `warn` and returned as the [`MissedNotice`], never as the
    /// failure of the revocation, which is made. The watchers on other nodes
    /// were not told: they find out on their next recheck or request.
    async fn publish_revocation(&self, channel: &str) -> Result<(), MissedNotice> {
        let mut result = self.client.publish::<(), _, _>(channel, "1").await;
        if result.is_err() {
            result = self.client.publish::<(), _, _>(channel, "1").await;
        }
        result.map_err(|e| {
            tracing::warn!(
                target: "axess::session::valkey",
                error = %e,
                "revocation was not published; watchers on other nodes were not told"
            );
            MissedNotice(e.to_string())
        })
    }

    /// Remove the registration times of sessions that are no longer in the
    /// registry set, so the registration set does not outgrow it. The two
    /// sets are compared on the server, in one script over the user's keys,
    /// which share a slot, so a session registered meanwhile is in both sets
    /// when the script reads them and keeps its time.
    ///
    /// The sweep is housekeeping: a registration time with no registry entry
    /// costs memory until its key expires, and decides nothing. So on a
    /// server that refuses the script, which ran scripts when the registry
    /// was built, the sweep is skipped with a `warn` line, a fault to see,
    /// and the call it serves goes on. There is no form of it in separate
    /// commands.
    pub(super) async fn drop_orphan_registrations(
        &self,
        keys: &UserKeys,
    ) -> Result<(), ValkeyStoreError> {
        let swept: Result<i64, _> = self
            .client
            .eval(
                DROP_ORPHANS_SCRIPT,
                vec![keys.registry.clone(), keys.registered_at.clone()],
                Vec::<Value>::new(),
            )
            .await;
        match swept {
            Ok(_) => Ok(()),
            Err(e) if script_unavailable(&e) => {
                tracing::warn!(
                    target: "axess::session::valkey",
                    error = %e,
                    "the server refuses scripts, so the registry's orphan sweep was skipped"
                );
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }
}

/// The question for the time of the server that holds `keys`: `TIME` names no
/// key, so it is sent to the slot of theirs.
fn time_of(keys: &UserKeys) -> fred::types::CustomCommand {
    let slot = fred::util::redis_keyslot(keys.registry.as_bytes());
    fred::types::CustomCommand::new_static("TIME", fred::types::ClusterHash::Custom(slot), false)
}

impl SessionRegistry for ValkeySessionRegistry {
    type Error = ValkeyStoreError;

    async fn register(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> Result<RegisterOutcome, Self::Error> {
        self.enter(user_id, session, admission, false).await
    }

    async fn register_pending(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> Result<RegisterOutcome, Self::Error> {
        self.enter(user_id, session, admission, true).await
    }

    async fn stand(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<StandOutcome, Self::Error> {
        self.settle_pending(user_id, session).await
    }

    async fn is_valid(&self, user_id: &UserId, session: &SessionKey) -> Result<bool, Self::Error> {
        let keys = user_keys(&self.prefix, user_id)?;
        // The registry set decides: a key the session was moved away from
        // has a record and no member, so it is not valid. A member registered
        // at or before the user's last ending is not valid either.
        let member = session.to_string();
        let (held, ended) = self.read_member(&keys, &member).await?;
        let now_ms = self.now_ms(&keys).await?;
        let UserKeys {
            registry: key,
            registered_at: registered_key,
            forward,
            forward_order,
            ..
        } = keys;
        let score = held.seen;
        let member_ttl_ms = registry_member_ttl_ms(self.ttl);
        let live = held.stands(ended, now_ms, member_ttl_ms);
        if score.is_some() && !live {
            // Expired member: drop it so it stops occupying a slot. The
            // removal is by score range, the same one `register` and
            // `active_sessions` use, not by member: a `ZREM` of the member
            // would also remove a session that was registered again with a
            // fresh score between the read above and this write.
            let cutoff = registry_cutoff_ms(now_ms, member_ttl_ms);
            self.client
                .zremrangebyscore::<(), _, _, _>(&key, expired_min(), expired_max(cutoff))
                .await?;
        }
        if live && let Some(score) = score {
            // A session that is used keeps its member: a session lives as
            // long as it is active, so a member that lapsed a fixed time
            // after `register` would log an active user out. The score moves
            // forward once an eighth of the TTL has gone, so the check
            // writes at most eight times per TTL. `XX` never creates a member (a
            // concurrent revocation is not undone) and `GT` never moves a
            // score back.
            if registry_member_due(score, now_ms, self.ttl) {
                let pipeline = self.client.pipeline();
                pipeline
                    .zadd::<(), _, _>(
                        &key,
                        Some(SetOptions::XX),
                        Some(Ordering::GreaterThan),
                        false,
                        false,
                        (now_ms as f64, member),
                    )
                    .await?;
                pipeline
                    .expire::<(), _>(&key, registry_key_ttl_secs(self.ttl), None)
                    .await?;
                // The registration set lives as long as the registry set, so
                // an active session keeps its place in the order.
                pipeline
                    .expire::<(), _>(&registered_key, registry_key_ttl_secs(self.ttl), None)
                    .await?;
                // So do the records of the user's moves: a record lives as
                // long as the entry it leads to.
                for records in [&forward, &forward_order] {
                    pipeline
                        .expire::<(), _>(records, registry_key_ttl_secs(self.ttl), None)
                        .await?;
                }
                pipeline.all::<()>().await?;
            }
        }
        Ok(live)
    }

    async fn invalidate_user(&self, user_id: &UserId) -> Result<(), Self::Error> {
        // The time of the ending is written first, for the registry's
        // lifetime: a registration admitted before it is refused from then
        // on, and a member left by a `DEL` that failed is not valid. The
        // user's keys share a slot, so one `DEL` then removes the sessions,
        // their registration times and the records of their moves. It is sent
        // whatever the write of the time answered: a server at its memory
        // limit refuses that write and takes a `DEL`.
        let keys = user_keys(&self.prefix, user_id)?;
        let stamped = self.stamp_ending(&keys).await;
        let removed = self.client.del::<(), _>(keys.all()).await;

        // Publish on the user-level revocation channel so any watcher
        // subscribed to *any* of this user's sessions wakes up: after a
        // failure too, since either command may have ended the sessions, and
        // after two refusals as well: a watcher told for nothing loses one
        // connection, and one not told keeps an ended session's open. A
        // notice that fails is logged by the publish.
        let channel = revocation_user_channel(&self.prefix, user_id.to_string().as_str());
        let _ = self.publish_revocation(&channel).await;
        stamped?;
        removed?;

        debug!(
            user_id = %user_id,
            "all sessions invalidated for user in valkey registry"
        );
        Ok(())
    }

    /// One server-side script over the user's four keys, the time of their
    /// last ending and the key that keeps this call's answer: it ends the
    /// session the key names, or the one a move took it to. On a server that
    /// refuses the script or a command in it since the registry was built,
    /// the ending is a revocation that must not fail, so it takes a plain
    /// form of separate commands, which ends the session and leaves the
    /// records that led to it until the user's keys expire.
    async fn invalidate_session(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, Self::Error> {
        let keys = user_keys(&self.prefix, user_id)?;
        let member = session.to_string();
        let now_ms = self.now_ms(&keys).await?;
        let cutoff = registry_cutoff_ms(now_ms, registry_member_ttl_ms(self.ttl));
        let scripted: Result<String, _> = self
            .client
            .eval(
                END_ONE_SCRIPT,
                keys.with_answer(&call_mark(&SystemRng)),
                vec![
                    Value::from(member.as_str()),
                    Value::from(cutoff.to_string().as_str()),
                    Value::from(ENDED_AT_MEMBER),
                    Value::from(ANSWER_KEPT_SECS),
                ],
            )
            .await;
        let target = match scripted {
            Ok(reply) if reply.is_empty() => None,
            Ok(reply) => Some(
                reply
                    .parse::<SessionKey>()
                    .map_err(|_| member_not_a_key())?,
            ),
            Err(e) if script_unavailable(&e) => {
                tracing::warn!(
                    target: "axess::session::valkey",
                    user_id = %user_id,
                    error = %e,
                    "the server refuses scripts, so a session was ended by separate commands; \
                     the records that led to it stay until the user's keys expire"
                );
                self.end_by_commands(&keys, user_id, session).await?
            }
            Err(e) => return Err(e.into()),
        };

        // Publish on the channel of the key named, as for any ending, and on
        // the channel of the key the session was moved to, whose watchers
        // know it by that one. A notice that fails is logged by the publish:
        // the session is ended, which is what the answer says.
        let _ = self
            .publish_revocation(&revocation_session_channel(&self.prefix, &member))
            .await;
        if let Some(target) = target.filter(|target| target != session) {
            let _ = self
                .publish_revocation(&revocation_session_channel(
                    &self.prefix,
                    &target.to_string(),
                ))
                .await;
        }

        debug!(
            user_id = %user_id,
            session_id = %session.prefix(),
            "session removed from valkey registry"
        );
        Ok(target)
    }

    /// One server-side script over the user's four keys, the time of their
    /// last ending and the key that keeps this call's answer, which share a
    /// slot, so it runs on a cluster as on a single node. A server that
    /// refuses the script cannot take the step at all: the call fails with
    /// [`ValkeyStoreError::Unsupported`] and ends nothing, where a sequence
    /// of commands would let a session registered or moved between two of
    /// them outlive the cut-off. One that refuses a command in the script
    /// ends nothing either, and its text, which names the command, is the
    /// error.
    async fn invalidate_other_sessions(
        &self,
        user_id: &UserId,
        keep: &SessionKey,
    ) -> Result<CutOff, Self::Error> {
        let keys = user_keys(&self.prefix, user_id)?;
        let now_ms = self.now_ms(&keys).await?;
        let cutoff = registry_cutoff_ms(now_ms, registry_member_ttl_ms(self.ttl));
        let scripted: Result<Vec<String>, _> = self
            .client
            .eval(
                KEEP_ONE_SCRIPT,
                keys.with_answer(&call_mark(&SystemRng)),
                vec![
                    Value::from(keep.to_string().as_str()),
                    Value::from(cutoff.to_string().as_str()),
                    Value::from(now_ms.to_string().as_str()),
                    Value::from(registry_key_ttl_secs(self.ttl).to_string().as_str()),
                    Value::from(ENDED_AT_MEMBER),
                    Value::from(ANSWER_KEPT_SECS),
                ],
            )
            .await;
        let mut reply = match scripted {
            Ok(reply) => reply,
            Err(e) if script_refused(&e) => {
                tracing::error!(
                    target: "axess::session::valkey",
                    error = %e,
                    "the server refuses scripts, so a user's other sessions cannot be \
                     ended in one step; nothing was ended"
                );
                return Err(ValkeyStoreError::Unsupported(
                    "ending a user's other sessions needs a server that runs scripts",
                ));
            }
            Err(e) => return Err(e.into()),
        };
        // The first element says whether the session to keep was held, had
        // been moved, or neither; the sessions that were ended follow it.
        // The script removed their registration times and records itself.
        let (ended, kept) = match reply.first().map(String::as_str) {
            Some(KEEP_ONE_HELD) => (reply.split_off(1), true),
            Some(KEEP_ONE_MOVED) => (reply.split_off(1), false),
            Some(KEEP_ONE_ABSENT) => return Ok(CutOff::NotHeld),
            _ => {
                return Err(ValkeyStoreError::Connection(fred::error::Error::new(
                    fred::error::ErrorKind::Protocol,
                    "the keep-one script answered none of held, moved and absent",
                )));
            }
        };

        // Tell the watchers of each ended session, on that session's own
        // channel: the user-level channel would wake the kept session's
        // watchers too. Every channel is tried; the first failure is carried
        // in the answer, which is `Ok`: the script has ended the sessions.
        let mut missed = None;
        for sid in &ended {
            let channel = revocation_session_channel(&self.prefix, sid);
            if let Err(e) = self.publish_revocation(&channel).await
                && missed.is_none()
            {
                missed = Some(e);
            }
        }
        debug!(
            user_id = %user_id,
            kept = %keep.prefix(),
            ended = ended.len(),
            "every other session of the user removed from valkey registry"
        );
        let ended = ended_keys(&ended);
        Ok(if kept {
            CutOff::KeptOne { ended, missed }
        } else {
            CutOff::KeptNone { ended, missed }
        })
    }

    /// One server-side script over the user's four keys and the time of their
    /// last ending, which share a slot. A server that refuses the script
    /// cannot take the step: the call fails with
    /// [`ValkeyStoreError::Unsupported`] and changes nothing, where a sequence
    /// of commands would hold both keys, or neither, while a cut-off or an
    /// ending ran between two of them. One that refuses a command in the
    /// script leaves the session under `old`, and its text, which names the
    /// command, is the error.
    async fn move_session(
        &self,
        user_id: &UserId,
        old: &SessionKey,
        new: &SessionKey,
    ) -> Result<MoveOutcome, Self::Error> {
        let keys = user_keys(&self.prefix, user_id)?;
        let now_ms = self.now_ms(&keys).await?;
        let cutoff = registry_cutoff_ms(now_ms, registry_member_ttl_ms(self.ttl));
        let scripted: Result<String, _> = self
            .client
            .eval(
                MOVE_SCRIPT,
                keys.with_ended_at(),
                vec![
                    Value::from(old.to_string().as_str()),
                    Value::from(new.to_string().as_str()),
                    Value::from(now_ms.to_string().as_str()),
                    Value::from(cutoff.to_string().as_str()),
                    Value::from(registry_key_ttl_secs(self.ttl).to_string().as_str()),
                    Value::from(MAX_MOVE_RECORDS_PER_USER.to_string().as_str()),
                    Value::from(ENDED_AT_MEMBER),
                ],
            )
            .await;
        let reply = match scripted {
            Ok(reply) => reply,
            Err(e) if script_refused(&e) => {
                return Err(ValkeyStoreError::Unsupported(
                    "moving a session needs a server that runs scripts",
                ));
            }
            Err(e) => return Err(e.into()),
        };
        let outcome = match reply.as_str() {
            MOVE_MOVED => MoveOutcome::Moved,
            MOVE_GONE => MoveOutcome::OldGone,
            MOVE_FULL => MoveOutcome::Full,
            _ => {
                return Err(ValkeyStoreError::Connection(fred::error::Error::new(
                    fred::error::ErrorKind::Protocol,
                    "the move script answered none of moved, gone and full",
                )));
            }
        };
        debug!(
            user_id = %user_id,
            old_session_id = %old.prefix(),
            new_session_id = %new.prefix(),
            outcome = ?outcome,
            "session moved in valkey registry"
        );
        Ok(outcome)
    }

    /// Plain reads, no script: the member's score, the time, the record
    /// under the key and its target's score (`moved_to`). Nothing is
    /// written.
    async fn current_key(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, Self::Error> {
        let keys = user_keys(&self.prefix, user_id)?;
        let member = session.to_string();
        let (held, ended) = self.read_member(&keys, &member).await?;
        let now_ms = self.now_ms(&keys).await?;
        let member_ttl_ms = registry_member_ttl_ms(self.ttl);
        if held.stands(ended, now_ms, member_ttl_ms) {
            return Ok(Some(*session));
        }
        let target = moved_to::<ValkeyStoreError, _, _>(
            || async { Ok(self.client.hget(&keys.forward, &member).await?) },
            |target| {
                let keys = &keys;
                async move {
                    let (held, ended) = self.read_member(keys, &target).await?;
                    Ok(held.stands(ended, now_ms, member_ttl_ms))
                }
            },
        )
        .await?;
        target
            .map(|target| target.parse().map_err(|_| member_not_a_key()))
            .transpose()
    }

    async fn active_sessions(&self, user_id: &UserId) -> Result<Vec<SessionKey>, Self::Error> {
        // A session whose login does not stand yet is held and not listed.
        // The trait promises oldest registration first, behind the sessions
        // unused for a lifetime, which
        // `max_sessions_per_user` enforcement relies on for FIFO eviction.
        // The live members come from the registry set; their order comes
        // from the registration set, because a used session's score there
        // has moved forward.
        let keys = user_keys(&self.prefix, user_id)?;
        let now_ms = self.now_ms(&keys).await?;
        let member_ttl_ms = registry_member_ttl_ms(self.ttl);
        let cutoff = registry_cutoff_ms(now_ms, member_ttl_ms);
        self.client
            .zremrangebyscore::<(), _, _, _>(&keys.registry, expired_min(), expired_max(cutoff))
            .await?;
        let live: Vec<(String, f64)> = self
            .client
            .zrangebyscore(&keys.registry, live_min(cutoff), live_max(), true, None)
            .await?;
        // The score says when a session was last used, so it is not the
        // order: the oldest registration is, read from its own set. A session
        // registered before that set existed has no time in it and is
        // ordered by its score, the best time known for it, until it lapses.
        let registered: Vec<Option<f64>> = if live.is_empty() {
            Vec::new()
        } else {
            let members: Vec<&str> = live.iter().map(|(m, _)| m.as_str()).collect();
            self.client.zmscore(&keys.registered_at, members).await?
        };
        self.drop_orphan_registrations(&keys).await?;
        let ended: Option<f64> = self.client.zscore(&keys.ended_at, ENDED_AT_MEMBER).await?;
        let (live, registered): (Vec<_>, Vec<_>) = live
            .into_iter()
            .zip(registered.into_iter().chain(std::iter::repeat(None)))
            .filter(|((_, seen), registered)| {
                let held = Member {
                    seen: Some(*seen),
                    registered: *registered,
                };
                !held.pending() && held.stands(ended, now_ms, member_ttl_ms)
            })
            .unzip();
        // A session whose last recorded use is a TTL or more ago is listed
        // first, so the limit ends it before one in use.
        let ttl_ms = self.ttl.as_millis().min(i64::MAX as u128) as i64;
        let unused_since = registry_cutoff_ms(now_ms, ttl_ms);
        listed_keys(oldest_first(live, &registered, unused_since))
    }

    async fn watch_revocation(&self, user_id: &UserId, session: &SessionKey) {
        self.watch(user_id, session).await;
    }
}

#[cfg(test)]
mod moved_to_tests;

#[cfg(test)]
mod order_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// The nodes of a cluster have clocks of their own, so each instance asks
    /// the time of the node that holds the user's keys.
    #[test]
    fn the_time_is_asked_of_the_server_that_holds_the_users_keys() {
        let user = crate::authn::ids::testing::user("alice");
        for prefix in ["axess", "{axess}"] {
            let keys = user_keys(prefix, &user).unwrap();
            let slot = fred::util::redis_keyslot(keys.ended_at.as_bytes());
            assert_eq!(
                time_of(&keys).cluster_hash,
                fred::types::ClusterHash::Custom(slot),
                "{prefix}"
            );
        }
    }
}
