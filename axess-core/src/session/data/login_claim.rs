//! The claim of the request that finishes a login on a stored session.
//!
//! Of several requests that finish a login on one row, one may register the
//! session, move its entry or make room for it under the session limit. The
//! request that does first writes this claim on the row, as a
//! compare-and-swap; the others find it and leave the session alone. The
//! claim goes with the row: the login is stored under a key of its own,
//! without it. One left by a request that did not finish lapses with its
//! lease, and the login's stamp, which it leaves in place, still bounds the
//! login.

use axess_clock::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{ENDING_CLAIM_LEASE, SessionData};
use crate::session::id::SessionKey;

/// Custom key of the claim, one of the library's own: an edit of the whole
/// bag and the cap leave it in place.
pub(super) const LOGIN_CLAIM_KEY: &str = "axess.login.claim";

/// Who finishes the login on a stored session, and since when.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LoginClaim {
    since: Timestamp,
    /// The key the claiming request minted for the session: no other request
    /// has it, so a claim is known for one's own.
    by: SessionKey,
}

impl LoginClaim {
    /// The claim of the request whose session is to live under `by`.
    pub(crate) fn new(since: Timestamp, by: SessionKey) -> Self {
        Self { since, by }
    }

    /// The claim `data` carries. One that does not read is nobody's.
    pub(crate) fn on(data: &SessionData) -> Option<Self> {
        let value = data.custom.get(LOGIN_CLAIM_KEY)?;
        serde_json::from_value(value.clone()).ok()
    }

    /// Put the claim on `data`, in place of any there is.
    pub(crate) fn put_on(&self, data: &mut SessionData) {
        if !data.custom.is_object() {
            data.custom = serde_json::json!({});
        }
        data.custom[LOGIN_CLAIM_KEY] = serde_json::json!(self);
    }

    /// Take any claim off a custom bag that goes to a row of its own.
    pub(crate) fn take_off(custom: &mut Value) {
        if let Some(bag) = custom.as_object_mut() {
            bag.remove(LOGIN_CLAIM_KEY);
        }
    }

    /// Whether the request that made the claim may still be finishing the
    /// login at `now`: the lease is that of a claim to end a session, and is
    /// judged as [`EndingClaim::holds_at`](super::EndingClaim::holds_at)
    /// judges it.
    pub(crate) fn holds_at(&self, now: Timestamp) -> bool {
        now.since(self.since).unsigned_abs() < ENDING_CLAIM_LEASE
    }
}
