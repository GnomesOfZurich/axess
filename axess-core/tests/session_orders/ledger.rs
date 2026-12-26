//! What the statements are read from: a copy of every stored row, who
//! registered, evicted and ended what, and the audit rows that open and close
//! a session.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::Duration;

use axess_core::authn::event::{AuthEvent, AuthEventStatus, AuthEventType};
use axess_core::authn::ids::UserId;
use axess_core::session::{AuthFlow, AuthState, SessionData, SessionKey};
use axess_core::testing::fixtures as common;

/// Somebody who signs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Person {
    Alice,
    Bob,
    /// Who signs up. Carol has no account before.
    Carol,
}

impl Person {
    pub const ALL: [Self; 3] = [Self::Alice, Self::Bob, Self::Carol];

    pub fn id(self) -> UserId {
        common::uid(self.label())
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Alice => "u1",
            Self::Bob => "u2",
            Self::Carol => "u3",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Alice => "alice",
            Self::Bob => "bob",
            Self::Carol => "carol",
        }
    }

    fn of(user: &UserId) -> Self {
        Self::ALL
            .into_iter()
            .find(|person| person.id() == *user)
            .expect("a user of the walk")
    }

    /// Who is signed in on a session in `state`. One in a step-up is still
    /// the signed-in session the step-up began from.
    pub fn signed_in(state: &AuthState) -> Option<Self> {
        match state {
            AuthState::Authenticated { user_id, .. }
            | AuthState::Authenticating {
                user_id,
                flow: AuthFlow::StepUp { .. },
                ..
            } => Some(Self::of(user_id)),
            _ => None,
        }
    }
}

/// A stored row.
#[derive(Clone)]
pub struct Row {
    pub data: SessionData,
    pub ttl: Duration,
    pub person: Option<Person>,
    /// A digest of the row's text.
    print: u64,
}

impl Row {
    pub fn new(data: SessionData, ttl: Duration) -> Self {
        let text = serde_json::to_string(&data).expect("a session is written as text");
        let mut print = DefaultHasher::new();
        text.hash(&mut print);
        Self {
            person: Person::signed_in(&data.auth_state),
            data,
            ttl,
            print: print.finish(),
        }
    }

    pub fn print(&self) -> u64 {
        self.print
    }
}

/// The key a session moved to, as the row `data` it left under a layer without
/// a registry says.
pub fn moved_to(data: &SessionData) -> Option<SessionKey> {
    let key = data.custom.get("axess.session.moved")?;
    Some(key.as_str()?.parse().expect("the trace names a key"))
}

/// Who makes a call: the number of the request, and whether it signs
/// somebody in or out, or steps a session up.
#[derive(Clone, Copy)]
pub struct Caller {
    pub lane: usize,
    pub signs_in: bool,
    pub signs_out: bool,
    pub steps_up: bool,
    /// The session layer asks the registry for the session it loaded.
    pub layer_asks: bool,
}

#[derive(Clone, Default)]
pub struct Ledger {
    /// Whether Carol has an account.
    pub signed_up: bool,
    /// The secret of the last mail to Carol.
    pub secret: Option<String>,
    pub rows: BTreeMap<SessionKey, Row>,
    /// Every key a call named.
    pub keys: BTreeSet<SessionKey>,
    /// The success rows of the audit log.
    pub signed_in: BTreeSet<(Person, SessionKey)>,
    /// The keys a recorded ending names.
    pub ended: BTreeSet<SessionKey>,
    /// The keys one session had, in pairs of an earlier and a later one.
    pub carried: BTreeSet<(SessionKey, SessionKey)>,
    /// The signed-in sessions a login took the place of, and those a refused
    /// step-up left a guest of.
    pub replaced: BTreeSet<SessionKey>,
    /// The keys of a session and of the one a login of the same person put in
    /// its place. The entry of the first becomes that of the second.
    pub renewed: BTreeSet<(SessionKey, SessionKey)>,
    /// The entries the registry was asked to end, and did not say it did.
    pub kept: BTreeSet<SessionKey>,
    /// The rows the store lost by itself.
    pub lost: BTreeSet<SessionKey>,
    /// The sessions whose ending the audit log did not take: no row of it can
    /// tell of the ending, and a session the layer was ending keeps its stored
    /// row for the next request that presents it.
    pub unrecorded: BTreeSet<SessionKey>,
    /// The rows a call of the store did not answer for.
    pub unanswered_rows: BTreeSet<SessionKey>,
    /// The rows a request asked the store to rotate, and did not learn whether
    /// it had: the call was not answered, or it said that the row was gone and
    /// the read of the new key that follows was not answered.
    pub unrotated: BTreeSet<SessionKey>,
    /// The row each request was last told was gone when it asked for its
    /// rotation.
    pub turned_away: BTreeMap<usize, SessionKey>,
    /// The requests whose login was given up.
    pub given_up: BTreeSet<usize>,
    /// The entries a kick or a cut-off took.
    pub asked: BTreeSet<SessionKey>,
    /// The entries a sign-out took. The row falls with its entry.
    pub signed_out: BTreeSet<SessionKey>,
    /// Whether the session layer asks the registry for every session it loads.
    pub layer_asks: bool,
    /// The requests that loaded their session: the key their cookie named, and
    /// whether a session stood under it. A request whose cookie named none is
    /// a stranger: it has no session, and one it begins is a session of its
    /// own.
    pub loaded: BTreeMap<usize, (SessionKey, bool)>,
    /// The request that first named a key.
    pub born: BTreeMap<SessionKey, usize>,
    /// The keys that had a signed-in row.
    pub stood: BTreeSet<SessionKey>,
    /// The keys each request registered.
    registered: BTreeSet<(usize, SessionKey)>,
    /// The entries a login ended, and the request it was in.
    evicted: BTreeSet<(SessionKey, usize)>,
}

impl Ledger {
    /// `caller` names `key` in a call.
    pub fn names(&mut self, key: SessionKey, caller: Caller) {
        self.keys.insert(key);
        self.layer_asks = caller.layer_asks;
        self.born.entry(key).or_insert(caller.lane);
    }

    /// The request `lane` loads its session under `key`, and finds a row or
    /// none.
    pub fn loads(&mut self, lane: usize, key: SessionKey, found: bool) {
        self.loaded.entry(lane).or_insert((key, found));
    }

    /// The registry, asked for `key`, does not say that it holds it, and
    /// `answered` or not. The request goes on without its session when that is
    /// the one it loaded: another request moved or ended it since, or the layer
    /// cannot tell.
    pub fn is_not_held(&mut self, caller: Caller, key: SessionKey, answered: bool) {
        if let Some((loaded, found)) = self.loaded.get_mut(&caller.lane)
            && *loaded == key
            && (answered || caller.layer_asks)
        {
            *found = false;
        }
    }

    /// Whether the request `lane` presented a cookie that named no row any
    /// more.
    pub fn is_stranger(&self, lane: usize) -> bool {
        self.loaded.get(&lane).is_some_and(|(_, found)| !found)
    }

    /// The row under `key` is now `row`, by a write of `caller`.
    pub fn stored(&mut self, key: SessionKey, row: Option<Row>, caller: Caller) {
        self.names(key, caller);
        let before = self.rows.get(&key).and_then(|row| row.person);
        let after = row.as_ref().and_then(|row| row.person);
        if after.is_some() {
            self.stood.insert(key);
        }
        if before.is_some() && before != after && caller.signs_in {
            self.replaced.insert(key);
        }
        match row {
            Some(row) => {
                // Written anew, it is not a lost one any more.
                self.lost.remove(&key);
                self.rows.insert(key, row);
            }
            None => {
                self.rows.remove(&key);
            }
        }
    }

    /// The row under `old` is now `row`, under `new`. What is left under `old`,
    /// when anything is, is stored after it.
    pub fn moved(&mut self, old: SessionKey, new: SessionKey, row: Option<Row>, caller: Caller) {
        self.names(old, caller);
        let before = self.rows.remove(&old).and_then(|row| row.person);
        let after = row.as_ref().and_then(|row| row.person);
        let refused = caller.steps_up && after.is_none();
        let guest = row
            .as_ref()
            .is_none_or(|row| row.data.auth_state.is_guest());
        let given_up = guest && self.given_up.contains(&caller.lane);
        if before.is_some() && (caller.signs_in || refused) && !given_up {
            self.replaced.insert(old);
            if before == after {
                self.renewed.insert((old, new));
            }
        } else if before.is_some() && before == after {
            self.carried.insert((old, new));
        }
        self.stored(new, row, caller);
    }

    pub fn registers(&mut self, key: SessionKey, caller: Caller) {
        self.registered.insert((caller.lane, key));
    }

    /// A call of `caller` ended the entries `taken`.
    pub fn takes(&mut self, taken: impl IntoIterator<Item = SessionKey>, caller: Caller) {
        if caller.signs_out {
            self.signed_out.extend(taken);
        } else if caller.signs_in || caller.steps_up {
            let evicted = taken.into_iter().map(|key| (key, caller.lane));
            self.evicted.extend(evicted);
        }
    }

    /// Whether the audit row `event` is one the statements read.
    pub fn reads(event: &AuthEvent) -> bool {
        event.event_status == AuthEventStatus::Success
            && matches!(
                event.event_type,
                AuthEventType::Authenticated
                    | AuthEventType::SignupCompleted
                    | AuthEventType::LogoutAttempt
                    | AuthEventType::SessionInvalidated
            )
    }

    /// The audit log took `event`.
    pub fn records(&mut self, event: &AuthEvent) {
        if !Self::reads(event) {
            return;
        }
        match (&event.event_type, event.session_key) {
            (AuthEventType::Authenticated | AuthEventType::SignupCompleted, Some(key)) => {
                let user = event.user_id.as_ref().expect("a sign-in names its user");
                self.signed_in.insert((Person::of(user), key));
            }
            (_, Some(key)) => {
                self.ended.insert(key);
            }
            // The row of a kick or a cut-off names no session: it answers for
            // every session it took.
            (_, None) => self.ended.extend(self.asked.iter().copied()),
        }
    }

    /// The audit log did not take `event`.
    pub fn does_not_record(&mut self, event: &AuthEvent) {
        match (&event.event_type, event.session_key) {
            (AuthEventType::Authenticated | AuthEventType::SignupCompleted, _) => {}
            (_, Some(key)) => {
                self.unrecorded.insert(key);
            }
            (_, None) => self.unrecorded.extend(self.asked.iter().copied()),
        }
    }

    /// The store loses the row under `key`, if there is one.
    pub fn loses(&mut self, key: SessionKey, caller: Caller) {
        let Some(row) = self.rows.get(&key) else {
            return;
        };
        // The row a session left behind says where it went, and no session is
        // lost with it.
        let session = moved_to(&row.data).is_none();
        self.stored(key, None, caller);
        if session {
            self.lost.insert(key);
        }
    }

    /// Every key the session under `key` had.
    pub fn names_of(&self, key: SessionKey) -> BTreeSet<SessionKey> {
        let mut names = BTreeSet::from([key]);
        loop {
            let more: Vec<SessionKey> = self
                .carried
                .iter()
                .flat_map(|(old, new)| [(old, new), (new, old)])
                .filter(|(one, other)| names.contains(*one) && !names.contains(*other))
                .map(|(_, other)| *other)
                .collect();
            if more.is_empty() {
                return names;
            }
            names.extend(more);
        }
    }

    /// Every key the session under `key` had, and those of the sessions it
    /// renewed: the keys its entry may have been ended by.
    pub fn entry_names_of(&self, key: SessionKey) -> BTreeSet<SessionKey> {
        let mut names = self.names_of(key);
        loop {
            let renewed = self.renewed.iter();
            let more: Vec<SessionKey> = renewed
                .filter(|(old, new)| names.contains(new) && !names.contains(old))
                .flat_map(|(old, _)| self.names_of(*old))
                .collect();
            if more.is_empty() {
                return names;
            }
            names.extend(more);
        }
    }

    /// Whether a sign-out took the entry of the session under `key` by a call
    /// the registry did not answer. The request then does not learn under which
    /// key the session was.
    pub fn signed_out_unanswered(&self, key: SessionKey) -> bool {
        let names = self.entry_names_of(key);
        !names.is_disjoint(&self.signed_out) && !names.is_disjoint(&self.kept)
    }

    /// The signed-in sessions of the audit log that no recorded ending
    /// answers, each by all its keys.
    pub fn unanswered(&self) -> BTreeSet<BTreeSet<SessionKey>> {
        self.signed_in
            .iter()
            .map(|(_, key)| self.names_of(*key))
            .filter(|names| names.is_disjoint(&self.ended))
            .collect()
    }

    /// Whether the entry under `key` was taken by a login that stands, as
    /// the session limit asks: the login had a signed-in row of its own.
    pub fn made_room(&self, key: SessionKey) -> bool {
        self.evicted.iter().any(|(gone, lane)| {
            *gone == key
                && self
                    .registered
                    .iter()
                    .any(|(by, new)| by == lane && self.stood.contains(new) && *new != key)
        })
    }

    pub fn digest(&self, digest: &mut impl Hasher) {
        (self.signed_up, &self.secret).hash(digest);
        for (key, row) in &self.rows {
            (key, row.print).hash(digest);
        }
        self.keys.hash(digest);
        self.signed_in.hash(digest);
        self.ended.hash(digest);
        self.carried.hash(digest);
        self.replaced.hash(digest);
        self.renewed.hash(digest);
        self.asked.hash(digest);
        self.signed_out.hash(digest);
        self.loaded.hash(digest);
        self.born.hash(digest);
        self.lost.hash(digest);
        self.unrecorded.hash(digest);
        self.unanswered_rows.hash(digest);
        self.unrotated.hash(digest);
        self.turned_away.hash(digest);
        self.kept.hash(digest);
        self.given_up.hash(digest);
        self.stood.hash(digest);
        self.registered.hash(digest);
        self.evicted.hash(digest);
    }
}
