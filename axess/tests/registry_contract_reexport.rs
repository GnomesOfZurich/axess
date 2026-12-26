//! A session registry of an adopter's own, written against the facade's
//! paths alone, and held to the registry contract the facade names under
//! `axess::testing`.

#![cfg(feature = "testing")]

use axess::authn::UserId;
use axess::session::MAX_MOVE_RECORDS_PER_USER;
use axess::{
    Admission, Clock, CutOff, MoveOutcome, RegisterOutcome, SessionKey, SessionRegistry,
    StandOutcome,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// One user's sessions in registration order, the records of their moves
/// (former key, key now) in the order the moves were made, those of the
/// sessions whose login does not stand yet, and when all of the user's
/// sessions were last ended.
#[derive(Default)]
struct Book {
    sessions: Vec<SessionKey>,
    moves: Vec<(SessionKey, SessionKey)>,
    pending: HashSet<SessionKey>,
    ended_at: Option<axess::Timestamp>,
}

impl Book {
    /// Refuse, from now on, a session admitted before `now`. One admitted at
    /// `now` came after the cut-off, so the time kept is a tick back.
    fn cut_off_at(&mut self, now: axess::Timestamp) {
        let before = now
            .checked_sub(axess::SignedDuration::nanoseconds(1))
            .expect("in range");
        self.ended_at = Some(self.ended_at.map_or(before, |earlier| earlier.max(before)));
    }

    /// Enter a session, pending or not. One that stands already stays so.
    fn enter(
        &mut self,
        session: &SessionKey,
        admitted: axess::Timestamp,
        pending: bool,
    ) -> RegisterOutcome {
        if self.ended_at.is_some_and(|ended| admitted <= ended) {
            return RegisterOutcome::EndedSince;
        }
        if !self.sessions.contains(session) {
            self.sessions.push(*session);
            self.pending.remove(session);
            if pending {
                self.pending.insert(*session);
            }
        } else if !pending {
            self.settle(session);
        }
        self.moves.retain(|(former, _)| former != session);
        RegisterOutcome::Registered
    }

    /// A pending session stands, as the newest.
    fn settle(&mut self, session: &SessionKey) {
        if self.pending.remove(session) {
            self.sessions.retain(|s| s != session);
            self.sessions.push(*session);
        }
    }

    /// The key the session once under `session` is under now.
    fn current(&self, session: &SessionKey) -> Option<SessionKey> {
        if self.sessions.contains(session) {
            return Some(*session);
        }
        self.moves
            .iter()
            .find(|(former, _)| former == session)
            .map(|(_, now)| *now)
            .filter(|now| self.sessions.contains(now))
    }
}

/// A registry with no lifetimes: every entry lives until it is ended. Each
/// method takes the one lock once, so each is one step. It reads the time
/// of an ending, and of an admission, from its clock.
#[derive(Clone)]
struct OwnRegistry {
    books: Arc<Mutex<HashMap<UserId, Book>>>,
    clock: axess::testing::MockClock,
}

impl OwnRegistry {
    fn on(clock: axess::testing::MockClock) -> Self {
        Self {
            books: Arc::default(),
            clock,
        }
    }
}

/// The registry cannot fail.
type Never = std::convert::Infallible;

impl SessionRegistry for OwnRegistry {
    type Error = Never;

    async fn register(
        &self,
        user: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> Result<RegisterOutcome, Never> {
        let admitted = admission.admitted_at(self.clock.now());
        let mut books = self.books.lock().unwrap();
        let book = books.entry(*user).or_default();
        Ok(book.enter(session, admitted, false))
    }

    async fn register_pending(
        &self,
        user: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> Result<RegisterOutcome, Never> {
        let admitted = admission.admitted_at(self.clock.now());
        let mut books = self.books.lock().unwrap();
        let book = books.entry(*user).or_default();
        Ok(book.enter(session, admitted, true))
    }

    async fn stand(&self, user: &UserId, session: &SessionKey) -> Result<StandOutcome, Never> {
        let mut books = self.books.lock().unwrap();
        Ok(match books.get_mut(user) {
            Some(book) if book.sessions.contains(session) => {
                book.settle(session);
                StandOutcome::Stands
            }
            _ => StandOutcome::NotHeld,
        })
    }

    async fn is_valid(&self, user: &UserId, session: &SessionKey) -> Result<bool, Never> {
        let books = self.books.lock().unwrap();
        Ok(books
            .get(user)
            .is_some_and(|book| book.sessions.contains(session)))
    }

    async fn invalidate_user(&self, user: &UserId) -> Result<(), Never> {
        // The time is read under the lock and never moves back.
        let mut books = self.books.lock().unwrap();
        let now = self.clock.now();
        let ended_at = books
            .get(user)
            .and_then(|book| book.ended_at)
            .map_or(now, |earlier| earlier.max(now));
        let ended = Book {
            ended_at: Some(ended_at),
            ..Book::default()
        };
        books.insert(*user, ended);
        Ok(())
    }

    async fn invalidate_session(
        &self,
        user: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, Never> {
        let mut books = self.books.lock().unwrap();
        let mut target = None;
        if let Some(book) = books.get_mut(user) {
            target = book.current(session);
            book.sessions.retain(|s| s != session && Some(*s) != target);
            book.moves
                .retain(|(former, now)| former != session && Some(*now) != target);
        }
        Ok(target)
    }

    async fn invalidate_other_sessions(
        &self,
        user: &UserId,
        keep: &SessionKey,
    ) -> Result<CutOff, Never> {
        let mut books = self.books.lock().unwrap();
        let now = self.clock.now();
        let Some(book) = books.get_mut(user) else {
            return Ok(CutOff::NotHeld);
        };
        if book.sessions.contains(keep) {
            let ended = book
                .sessions
                .iter()
                .filter(|s| *s != keep)
                .copied()
                .collect();
            book.sessions.retain(|s| s == keep);
            book.moves.retain(|(_, now)| now == keep);
            book.cut_off_at(now);
            return Ok(CutOff::KeptOne {
                ended,
                missed: None,
            });
        }
        if book.current(keep).is_none() {
            return Ok(CutOff::NotHeld);
        }
        let ended = book.sessions.clone();
        book.sessions.clear();
        book.moves.clear();
        book.cut_off_at(now);
        Ok(CutOff::KeptNone {
            ended,
            missed: None,
        })
    }

    async fn move_session(
        &self,
        user: &UserId,
        old: &SessionKey,
        new: &SessionKey,
    ) -> Result<MoveOutcome, Never> {
        let mut books = self.books.lock().unwrap();
        let Some(book) = books.get_mut(user) else {
            return Ok(MoveOutcome::OldGone);
        };
        let Some(at) = book.sessions.iter().position(|s| s == old) else {
            return Ok(MoveOutcome::OldGone);
        };
        if old == new {
            return Ok(MoveOutcome::Moved);
        }
        if book.moves.len() >= MAX_MOVE_RECORDS_PER_USER {
            // The earliest record whose session was seen before is not that
            // session's first former key.
            let mut seen = HashSet::new();
            match book.moves.iter().position(|(_, now)| !seen.insert(*now)) {
                Some(given_up) => {
                    book.moves.remove(given_up);
                }
                None => return Ok(MoveOutcome::Full),
            }
        }
        book.sessions[at] = *new;
        if book.pending.remove(old) {
            book.pending.insert(*new);
        } else {
            book.pending.remove(new);
        }
        if let Some(other) = book
            .sessions
            .iter()
            .enumerate()
            .position(|(n, s)| s == new && n != at)
        {
            book.sessions.remove(other);
        }
        for (_, now) in &mut book.moves {
            if now == old {
                *now = *new;
            }
        }
        book.moves
            .retain(|(former, _)| former != new && former != old);
        book.moves.push((*old, *new));
        Ok(MoveOutcome::Moved)
    }

    async fn current_key(
        &self,
        user: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, Never> {
        let books = self.books.lock().unwrap();
        Ok(books.get(user).and_then(|book| book.current(session)))
    }

    async fn active_sessions(&self, user: &UserId) -> Result<Vec<SessionKey>, Never> {
        let books = self.books.lock().unwrap();
        Ok(books
            .get(user)
            .map(|book| {
                let listed = book.sessions.iter().filter(|s| !book.pending.contains(s));
                listed.copied().collect()
            })
            .unwrap_or_default())
    }
}

#[tokio::test]
async fn a_registry_of_ones_own_keeps_the_registry_contract_through_the_facade() {
    let registry = OwnRegistry::on(axess::testing::MockClock::at_reference());
    axess::testing::registry_contract::assert_registry_contract(&registry).await;
}
