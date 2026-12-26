//! The mappings of sessions that have ended: kept, so that a logout token
//! for the `sid` names a session that is gone and is not taken for one about
//! the whole subject, which would end a login made since.
//!
//! Such a mapping is asked about no more: it is not among those the daily
//! check reads, not among a subject's sessions, and not counted or evicted
//! under the capacity. It goes when a session could not have lived any longer
//! ([`DEFAULT_SID_TTL`] after the mapping was last known to be in use), when
//! a login takes the `sid` over, or, the oldest first, when there are more of
//! them than [`KEPT_AT_LEAST`] and than mappings of live sessions.

use std::time::Duration;

use axess_clock::{SignedDuration, Timestamp};

use super::{SidKey, SidMap, SidState};
use crate::authn::ids::UserId;
use crate::session::id::SessionKey;

/// How long a `sid` mapping is kept: seven days and an hour, past the
/// default cap on a session's age
/// ([`SessionConfig::max_authenticated_age`](crate::session::SessionConfig::max_authenticated_age)),
/// so that it is on record for as long as its session may live.
///
/// The in-process map counts it from the last time the session was known to
/// be in use, and keeps the mapping of one the session registry holds
/// however old. `ValkeySidStore` counts it from the login and renews
/// nothing, so a deployment with a longer cap on a session's age, or none,
/// raises it there (`ValkeySidStore::with_sid_ttl`).
pub const DEFAULT_SID_TTL: Duration = Duration::from_secs((7 * 24 + 1) * 3600);

/// How many mappings of ended sessions are kept however few live ones there
/// are.
const KEPT_AT_LEAST: usize = 10_000;

impl SidState {
    /// The session of `user` has ended: its mappings under `issuer` stay as
    /// those of a session that is gone.
    pub(super) fn end_mappings(&mut self, issuer: &str, user: &UserId, session: &SessionKey) {
        for key in self.keys_of_session.get(session).into_iter().flatten() {
            let Some(stored) = self.entries.get(key) else {
                continue;
            };
            let item = (stored.at, key.clone());
            if key.0 == issuer && stored.user == *user && self.order.remove(&item) {
                self.ended.insert(item);
            }
        }
    }

    /// Whether the mapping of `key`, stamped `at`, is one of a session that
    /// ended.
    pub(super) fn has_ended(&self, at: Timestamp, key: &SidKey) -> bool {
        self.ended.contains(&(at, key.clone()))
    }

    /// Take the mapping of `key`, stamped `at`, out of the order it is in.
    pub(super) fn unorder(&mut self, at: Timestamp, key: &SidKey) {
        let item = (at, key.clone());
        if !self.order.remove(&item) {
            self.ended.remove(&item);
        }
    }

    /// Drop the mappings of ended sessions that are past their time at `now`,
    /// or too many.
    pub(super) fn drop_outlived(&mut self, now: Timestamp) {
        let cutoff = SignedDuration::try_from(DEFAULT_SID_TTL)
            .ok()
            .and_then(|kept| now.checked_sub(kept))
            .unwrap_or(Timestamp::MIN);
        while let Some((at, key)) = self.ended.pop_first() {
            let room = self.ended.len() < KEPT_AT_LEAST.max(self.order.len());
            if at >= cutoff && room {
                self.ended.insert((at, key));
                break;
            }
            self.remove(&key);
        }
    }
}

impl SidMap {
    /// Number of mapped `sid`s whose session is not known to have ended: what
    /// the capacity counts.
    pub(crate) fn unended(&self) -> usize {
        self.lock().order.len()
    }
}

#[cfg(test)]
mod tests;
