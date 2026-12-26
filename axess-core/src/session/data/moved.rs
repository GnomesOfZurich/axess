//! The trace a rotation leaves of a session, under a layer without a registry.

use axess_clock::Timestamp;
use serde_json::Value;

use super::{AuthState, SessionData};
use crate::session::id::SessionKey;

/// Custom key of the trace, one of the library's own.
const MOVED_KEY: &str = "axess.session.moved";

/// Where the session that was stored under a key is stored now.
///
/// A registry keeps this record for a layer that has one. A layer without one
/// keeps it on the row the session left: a guest's, which nobody is signed in
/// on and no load serves. A sign-out that finds the session gone from under it
/// follows the trace, and ends the session where it went. The trace names a key
/// and grants nothing: a cookie carries the id the key was made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MovedTo(pub(crate) SessionKey);

impl MovedTo {
    /// The trace `data` is, when it is one.
    pub(crate) fn on(data: &SessionData) -> Option<Self> {
        if !matches!(data.auth_state, AuthState::Guest) {
            return None;
        }
        let Some(Value::String(key)) = data.custom.get(MOVED_KEY) else {
            return None;
        };
        key.parse().ok().map(Self)
    }

    /// The row that takes the place of the session at `revision`.
    pub(crate) fn row_after(&self, revision: u64, now: Timestamp) -> SessionData {
        let mut custom = serde_json::Map::new();
        custom.insert(MOVED_KEY.to_owned(), Value::String(self.0.to_string()));
        SessionData {
            custom: Value::Object(custom),
            revision: revision.wrapping_add(1),
            touched_at: Some(now),
            ..SessionData::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axess_rng::testing::MockRng;

    /// A trace reads back from its own row, and neither a signed-in session nor
    /// a guest with something else under the key is one.
    #[test]
    fn only_a_guests_row_with_a_key_is_a_trace() {
        let key = SessionKey::of(&crate::session::SessionId::new(&MockRng::new(3)));
        let now = Timestamp::from_unix_seconds(1_800_000_000).expect("in range");
        let row = MovedTo(key).row_after(7, now);
        assert_eq!(MovedTo::on(&row), Some(MovedTo(key)));
        assert_eq!(row.revision, 8);

        let signed_in = SessionData {
            auth_state: AuthState::Identifying {
                user_id: axess_identity::testing::user("u"),
                tenant_id: axess_identity::testing::tenant("t"),
            },
            ..row.clone()
        };
        assert_eq!(MovedTo::on(&signed_in), None);
        let mut other = row;
        other.custom[MOVED_KEY] = Value::String("elsewhere".to_owned());
        assert_eq!(MovedTo::on(&other), None);
        assert_eq!(MovedTo::on(&SessionData::default()), None);
    }
}
