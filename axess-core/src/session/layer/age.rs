//! How long the session layer's age caps leave a signed-in session.

use std::sync::Arc;
use std::time::Duration;

use axess_clock::{Clock, SignedDuration, Timestamp};

use crate::session::age::is_ahead;
use crate::session::config::SessionConfig;
use crate::session::data::Impersonation;

/// The caps of one session layer, and the clock it judges them by.
pub(crate) struct AgeCaps {
    authenticated: Option<Duration>,
    impersonation: Option<Duration>,
    clock: Arc<dyn Clock>,
}

impl AgeCaps {
    pub(crate) fn of(config: &SessionConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            authenticated: config.max_authenticated_age,
            impersonation: config.max_impersonation_age,
            clock,
        }
    }

    /// The time until the first cap ends a session signed in to at
    /// `signed_in_at`, zero once one has. `None` when no cap applies.
    pub(crate) fn remaining(
        &self,
        signed_in_at: Timestamp,
        impersonation: Option<&Impersonation>,
    ) -> Option<Duration> {
        let now = self.clock.now();
        let left = |cap: Option<Duration>, since: Timestamp| {
            // A start a little later than now has spent nothing of the cap.
            // One further ahead has no age, and the cap is taken for spent.
            let age = now.since(since).max(SignedDuration::ZERO).unsigned_abs();
            cap.map(|cap| match is_ahead(since, now) {
                true => Duration::ZERO,
                false => cap.saturating_sub(age),
            })
        };
        let login = left(self.authenticated, signed_in_at);
        let begun = impersonation.and_then(|begun| left(self.impersonation, begun.since));
        login.into_iter().chain(begun).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axess_clock::testing::Shift;

    const HOUR: Duration = Duration::from_secs(60 * 60);

    /// Both caps, read at ten hours past the epoch.
    fn caps(authenticated: Option<Duration>, impersonation: Option<Duration>) -> AgeCaps {
        let clock = crate::testing::MockClock::at(at(10));
        AgeCaps {
            authenticated,
            impersonation,
            clock: Arc::new(clock),
        }
    }

    fn at(hour: i64) -> Timestamp {
        Timestamp::from_unix_seconds(hour * 60 * 60).expect("a time in range")
    }

    fn begun(since: Timestamp) -> Impersonation {
        Impersonation {
            admin: axess_identity::testing::user("admin"),
            since,
        }
    }

    #[test]
    fn the_first_cap_counts_and_a_spent_one_leaves_nothing() {
        let both = caps(Some(HOUR * 8), Some(HOUR));
        assert_eq!(both.remaining(at(7), None), Some(HOUR * 5));
        assert_eq!(
            both.remaining(at(7), Some(&begun(at(9)))),
            Some(Duration::ZERO)
        );
        assert_eq!(both.remaining(at(1), None), Some(Duration::ZERO));
        assert_eq!(both.remaining(at(3), Some(&begun(at(10)))), Some(HOUR));
    }

    #[test]
    fn a_cap_that_is_off_does_not_hide_the_other() {
        let began = begun(at(10));
        assert_eq!(caps(None, None).remaining(at(1), Some(&began)), None);
        assert_eq!(caps(None, Some(HOUR)).remaining(at(1), None), None);
        let one = caps(None, Some(HOUR)).remaining(at(1), Some(&began));
        assert_eq!(one, Some(HOUR));
    }

    /// A login of an instance whose clock runs a little ahead leaves the
    /// whole cap and no more; one further ahead than two clocks may differ
    /// leaves nothing.
    #[test]
    fn a_login_later_than_now_leaves_the_whole_cap_or_nothing() {
        let eight = caps(Some(HOUR * 8), None);
        let near = at(10).plus(SignedDuration::minutes(1));
        let far = at(10).plus(SignedDuration::milliseconds(60_001));
        assert_eq!(eight.remaining(near, None), Some(HOUR * 8));
        assert_eq!(eight.remaining(far, None), Some(Duration::ZERO));
        let begun_far = caps(Some(HOUR * 8), Some(HOUR)).remaining(at(9), Some(&begun(far)));
        assert_eq!(begun_far, Some(Duration::ZERO));
    }
}
