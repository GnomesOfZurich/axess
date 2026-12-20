//! The session layer's claim on a session it is ending.

use axess_clock::Timestamp;
use serde::{Deserialize, Serialize};

/// The session layer's claim on a session it is ending
/// ([`SessionData::ending`](super::SessionData::ending)): when the claim was
/// made, why the session ends, and whether its audit row is written.
///
/// A row written before `first_claimed` and `recorded` existed reads as a
/// claim no request resumed and whose audit row is not known to be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndingClaim {
    /// When the claim was made, on the layer's clock: the start of its
    /// lease ([`holds_at`](Self::holds_at)). A request that finishes an
    /// ending an earlier request did not finish stamps it anew.
    pub since: Timestamp,
    /// Why the session ends: the reason the audit row of the ending
    /// carries, whichever request writes it.
    pub reason: crate::session::layer::SessionEndReason,
    /// The `since` of the first claim on this ending, once a request has
    /// taken the ending over from one that did not finish it; `None` on the
    /// first claim. Kept through every later takeover, so that
    /// [`stamp`](Self::stamp) names the ending the same way on every call
    /// the audit sink gets for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_claimed: Option<Timestamp>,
    /// The audit row of the ending is written: the sink answered `Ok`, and
    /// the claim was marked in one compare-and-swap after it. A request
    /// that finishes a recorded ending removes the row without telling the
    /// sink again.
    #[serde(default, skip_serializing_if = "unrecorded")]
    pub recorded: bool,
}

impl EndingClaim {
    /// The first claim on an ending, made at `since` for `reason`: no
    /// earlier claim, and no audit row written yet.
    pub fn new(since: Timestamp, reason: crate::session::layer::SessionEndReason) -> Self {
        Self {
            since,
            reason,
            first_claimed: None,
            recorded: false,
        }
    }

    /// The claim a request makes when it takes this ending over at `now`,
    /// after the lease of this one lapsed: a new lease, the same reason,
    /// the same [`stamp`](Self::stamp), and the record as far as it went.
    pub(crate) fn taken_over_at(&self, now: Timestamp) -> Self {
        Self {
            since: now,
            first_claimed: Some(self.stamp()),
            ..*self
        }
    }

    /// When the ending was first claimed: the same on every claim a takeover
    /// makes of it, and the stamp
    /// [`LayerSessionEnded::claimed_at`](crate::session::layer::LayerSessionEnded::claimed_at)
    /// carries, so a sink can tell a second call for one ending from
    /// another ending.
    pub fn stamp(&self) -> Timestamp {
        self.first_claimed.unwrap_or(self.since)
    }

    /// Whether the request that made the claim may still be ending the
    /// session at `now`: the claim is younger than [`ENDING_CLAIM_LEASE`].
    /// A claim stamped further in the future than a lease (a clock that
    /// stepped) does not hold either, so no claim keeps a session waiting
    /// for longer than the lease.
    pub fn holds_at(&self, now: Timestamp) -> bool {
        // Younger than a lease, and not stamped a lease or more ahead: the
        // size of the age, whichever way it runs, is under the lease.
        now.since(self.since).unsigned_abs() < ENDING_CLAIM_LEASE
    }
}

/// Whether a claim's `recorded` mark is unset, so the field is left out of
/// the stored row as it was before the mark existed.
fn unrecorded(recorded: &bool) -> bool {
    !*recorded
}

/// How long a claim to end a session
/// ([`SessionData::ending`](super::SessionData::ending)) keeps other
/// requests from finishing the ending themselves. The audit write and the
/// delete that follow a claim take milliseconds; a claim older than this
/// was left by a request that did not finish.
pub const ENDING_CLAIM_LEASE: std::time::Duration = std::time::Duration::from_secs(30);
