//! The refresh token the IdP issued to each session, kept beside the
//! session rather than in it.
//!
//! A refresh spends the token it sends: a rotating IdP answers with a new
//! one and refuses the old one from then on. Two things follow, and the
//! session cannot give either:
//!
//! - The new token must be kept as soon as the IdP has answered, whether or
//!   not the request that asked for it is still there to answer the browser.
//!   A session's custom data is written when its response is, so a request
//!   the browser dropped half way would lose it.
//! - The old token goes back only when the IdP never saw it. Once it was
//!   sent, the IdP may have rotated it, whatever the answer turned out to be.
//!
//! So the token is held here, keyed by the session, and changed only by
//! [`replace_if`](RefreshTokens::replace_if): the token a refresh took is
//! replaced by the one it got, or by itself when nothing was sent, and only
//! while the session still holds that token. A logout that removed it in the
//! meantime is not undone.
//!
//! An entry lasts no longer than its session. A session also ends where no
//! handler sees it: at its idle timeout or its cap, or by an IdP's
//! back-channel logout or a forced logout the session layer acts on. So a
//! sweep ([`RefreshTokenSweep`](crate::app::RefreshTokenSweep)) asks the
//! session store and the session registry about each entry
//! [`settled`](RefreshTokens::settled) long enough to be stored, drops the
//! entry of a session that has ended, and revokes its token at the IdP. A production application keeps
//! the same entries sealed in its own database, ended with the session.
//!
//! The key is the session's as the login leaves it. An application that
//! rotates the session again after the login, for a step-up, moves the
//! entry to the new key with it.

use axess::authn::ZeroizedString;
use axess::federation::oauth::DpopKey;
use axess::{SessionKey, SignedDuration, Timestamp};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

/// What a refresh presents: the refresh token and, when the provider binds
/// its tokens, the DPoP key they are bound to. The key is kept with the
/// token because the token is good with that key and no other.
pub struct RefreshGrant {
    /// The provider that issued the token, by the name it is registered
    /// under: where the token is revoked once its session has ended.
    pub provider: String,
    /// The refresh token. Zeroized on drop.
    pub token: ZeroizedString,
    /// The DPoP key the tokens are bound to, when they are.
    pub dpop_key: Option<Arc<DpopKey>>,
}

impl std::fmt::Debug for RefreshGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshGrant")
            .field("provider", &self.provider)
            .field("token", &"<redacted>")
            .field("dpop_key", &self.dpop_key)
            .finish()
    }
}

/// One session's entry.
enum Held {
    /// The grant, ready for the next refresh.
    Ready(RefreshGrant),
    /// A refresh has taken the grant and is under way; the token it took is
    /// what [`RefreshTokens::replace_if`] compares with.
    InFlight(ZeroizedString),
}

/// One session's entry, and when the login made it.
struct Entry {
    held: Held,
    since: Timestamp,
}

/// The refresh grants of the signed-in sessions, by session key.
#[derive(Default)]
pub struct RefreshTokens {
    held: Mutex<HashMap<SessionKey, Entry>>,
}

impl RefreshTokens {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn held(&self) -> MutexGuard<'_, HashMap<SessionKey, Entry>> {
        // A panic while the lock was held leaves no entry half written: every
        // change below is one map operation.
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keep `grant` for `session`, as a login leaves it at `now`.
    pub fn insert(&self, session: SessionKey, grant: RefreshGrant, now: Timestamp) {
        self.held().insert(
            session,
            Entry {
                held: Held::Ready(grant),
                since: now,
            },
        );
    }

    /// Take the grant of `session` for a refresh. The session's entry stays,
    /// marked as under way, so that of two refreshes that arrive together
    /// exactly one gets the grant: the IdP never sees a refresh token twice,
    /// which a rotating IdP treats as theft and answers by revoking the whole
    /// family. `None` when the session holds no grant or a refresh already
    /// took it.
    pub fn take(&self, session: &SessionKey) -> Option<RefreshGrant> {
        let mut held = self.held();
        let entry = &mut held.get_mut(session)?.held;
        let Held::Ready(grant) = entry else {
            return None;
        };
        let token = ZeroizedString::from(&*grant.token);
        match std::mem::replace(entry, Held::InFlight(token)) {
            Held::Ready(grant) => Some(grant),
            Held::InFlight(_) => None,
        }
    }

    /// Put `new` in place of the grant whose token is `old`, and say whether
    /// it was put: only while the session's entry still holds `old`, taken or
    /// not. An entry removed since (a logout) or holding another token is
    /// left as it is, so a late answer never brings back what was ended.
    ///
    /// `old` is a [`ZeroizedString`], not a `&str`: the copy of the token a
    /// refresh keeps to compare with is wiped on drop, and cannot turn into a
    /// plain `String` left in memory.
    pub fn replace_if(
        &self,
        session: &SessionKey,
        old: &ZeroizedString,
        new: RefreshGrant,
    ) -> bool {
        let mut held = self.held();
        let Some(Entry { held: entry, .. }) = held.get_mut(session) else {
            return false;
        };
        let holds_old = match entry {
            Held::Ready(grant) => *grant.token == **old,
            Held::InFlight(token) => **token == **old,
        };
        if holds_old {
            *entry = Held::Ready(new);
        }
        holds_old
    }

    /// Drop the session's entry while it still holds `old`: after an answer
    /// that refused the refresh, when the IdP may have spent `old` and the
    /// session has nothing left to refresh with.
    pub fn remove_if(&self, session: &SessionKey, old: &ZeroizedString) {
        let mut held = self.held();
        let holds_old = match held.get(session).map(|entry| &entry.held) {
            Some(Held::Ready(grant)) => *grant.token == **old,
            Some(Held::InFlight(token)) => **token == **old,
            None => false,
        };
        if holds_old {
            held.remove(session);
        }
    }

    /// Drop the session's entry, whatever it holds: the session has ended.
    /// The grant, when it was ready; `None` when there was none, or a
    /// refresh had taken it, whose exchange then finds no entry to write
    /// back to and revokes the token it got.
    pub fn remove(&self, session: &SessionKey) -> Option<RefreshGrant> {
        match self.held().remove(session)?.held {
            Held::Ready(grant) => Some(grant),
            Held::InFlight(_) => None,
        }
    }

    /// The sessions whose entry was made at least `age` before `now`: those
    /// a sweep asks the session store about. A younger entry is skipped,
    /// since the login that made it may not have stored its session yet.
    pub fn settled(&self, now: Timestamp, age: SignedDuration) -> Vec<SessionKey> {
        self.held()
            .iter()
            .filter(|(_, entry)| now.since(entry.since) >= age)
            .map(|(session, _)| *session)
            .collect()
    }

    /// Whether the session holds a grant, ready or taken.
    pub fn holds(&self, session: &SessionKey) -> bool {
        self.held().contains_key(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(token: &str) -> RefreshGrant {
        RefreshGrant {
            provider: "idp".to_owned(),
            token: token.into(),
            dpop_key: None,
        }
    }

    fn token(value: &str) -> ZeroizedString {
        ZeroizedString::from(value)
    }

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_unix_seconds(1_700_000_000 + seconds).expect("an instant")
    }

    fn session(byte: u8) -> SessionKey {
        SessionKey::from_bytes([byte; 32])
    }

    #[test]
    fn a_taken_grant_is_not_taken_twice() {
        let tokens = RefreshTokens::new();
        tokens.insert(session(1), grant("r1"), at(0));

        let taken = tokens.take(&session(1)).expect("the grant");

        assert_eq!(&*taken.token, "r1");
        assert!(tokens.take(&session(1)).is_none(), "taken twice");
        assert!(
            tokens.holds(&session(1)),
            "the entry is kept while under way"
        );
    }

    #[test]
    fn the_rotated_token_replaces_the_one_taken() {
        let tokens = RefreshTokens::new();
        tokens.insert(session(1), grant("r1"), at(0));
        tokens.take(&session(1)).expect("the grant");

        assert!(tokens.replace_if(&session(1), &token("r1"), grant("r2")));

        let next = tokens.take(&session(1)).expect("the rotated grant");
        assert_eq!(&*next.token, "r2");
    }

    #[test]
    fn a_grant_that_was_sent_nothing_for_goes_back() {
        let tokens = RefreshTokens::new();
        tokens.insert(session(1), grant("r1"), at(0));
        let taken = tokens.take(&session(1)).expect("the grant");

        assert!(tokens.replace_if(&session(1), &token("r1"), taken));

        assert_eq!(&*tokens.take(&session(1)).expect("again").token, "r1");
    }

    #[test]
    fn a_late_answer_does_not_bring_back_an_ended_session() {
        let tokens = RefreshTokens::new();
        tokens.insert(session(1), grant("r1"), at(0));
        tokens.take(&session(1)).expect("the grant");
        tokens.remove(&session(1));

        assert!(!tokens.replace_if(&session(1), &token("r1"), grant("r2")));
        assert!(!tokens.holds(&session(1)));
    }

    #[test]
    fn a_refused_answer_leaves_nothing_to_refresh_with() {
        let tokens = RefreshTokens::new();
        tokens.insert(session(1), grant("r1"), at(0));
        tokens.take(&session(1)).expect("the grant");

        tokens.remove_if(&session(1), &token("r1"));

        assert!(!tokens.holds(&session(1)));
    }

    #[test]
    fn another_sessions_token_changes_nothing() {
        let tokens = RefreshTokens::new();
        tokens.insert(session(1), grant("r1"), at(0));
        tokens.insert(session(2), grant("s1"), at(0));

        assert!(!tokens.replace_if(&session(2), &token("r1"), grant("r2")));
        tokens.remove_if(&session(2), &token("r1"));

        assert_eq!(&*tokens.take(&session(2)).expect("kept").token, "s1");
    }

    #[test]
    fn removing_an_entry_hands_back_a_ready_grant_only() {
        let tokens = RefreshTokens::new();
        tokens.insert(session(1), grant("r1"), at(0));
        tokens.insert(session(2), grant("s1"), at(0));
        tokens.take(&session(2)).expect("the grant");

        let removed = tokens.remove(&session(1)).expect("the ready grant");
        assert_eq!(&*removed.token, "r1");
        assert!(tokens.remove(&session(2)).is_none(), "a taken grant");
        assert!(!tokens.holds(&session(1)) && !tokens.holds(&session(2)));
    }

    #[test]
    fn only_an_entry_of_the_given_age_is_settled() {
        let tokens = RefreshTokens::new();
        tokens.insert(session(1), grant("r1"), at(0));
        tokens.insert(session(2), grant("s1"), at(30));

        let settled = tokens.settled(at(60), SignedDuration::seconds(60));

        assert_eq!(settled, vec![session(1)]);
    }
}
