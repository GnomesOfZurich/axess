//! The in-memory session store and registry, and the mock identity store,
//! with each call a step of the request that makes it.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axess_core::authn::ids::UserId;
use axess_core::session::store::{
    Admission, ConditionalUpdate, CutOff, CycleOutcome, MemorySessionRegistry, MemorySessionStore,
    MoveOutcome, RegisterOutcome, SessionRegistry, SessionStore, StandOutcome,
};
use axess_core::session::{SessionData, SessionKey};
use axess_core::testing::MockClock;

use crate::ledger::{Caller, Ledger, Row, moved_to};
use crate::steps::{At, Grant, Lane};

/// What the requests of one walk share.
#[derive(Clone)]
pub struct Shared {
    pub clock: MockClock,
    pub rows: MemorySessionStore,
    pub entries: MemorySessionRegistry,
    ledger: Arc<Mutex<Ledger>>,
}

impl Shared {
    pub fn new(clock: &MockClock, ledger: Ledger) -> Self {
        let shared_clock = Arc::new(clock.clone());
        Self {
            clock: clock.clone(),
            rows: MemorySessionStore::new().with_clock(shared_clock.clone()),
            entries: MemorySessionRegistry::new().with_clock(shared_clock),
            ledger: Arc::new(Mutex::new(ledger)),
        }
    }

    pub fn ledger(&self) -> MutexGuard<'_, Ledger> {
        self.ledger.lock().expect("no request panicked at a call")
    }

    pub async fn row(&self, key: &SessionKey, ttl: Duration) -> Option<Row> {
        let Ok(row) = self.rows.load(key).await;
        row.map(|data| Row::new(data, ttl))
    }

    /// The keys of `user`'s entries, those of logins under way among them,
    /// which no listing shows.
    pub async fn held(&self, user: &UserId) -> BTreeSet<SessionKey> {
        let named = self.ledger().keys.clone();
        let mut held = BTreeSet::new();
        for key in named {
            let Ok(current) = self.entries.current_key(user, &key).await;
            held.extend(current);
        }
        held
    }
}

/// The part of one request in the shared stores.
#[derive(Clone)]
pub struct Gated {
    pub shared: Shared,
    pub lane: Lane,
    pub caller: Caller,
}

/// The answer of a session store or registry that cannot answer.
#[derive(Debug, thiserror::Error)]
#[error("the call was not answered")]
pub struct Unanswered;

impl Gated {
    /// Make `work` as the next step, and note what it answered.
    async fn call<T: Hash>(
        &self,
        at: At,
        what: &'static str,
        work: impl Future<Output = T>,
    ) -> Result<T, Unanswered> {
        let grant = self.lane.step(at, what).await;
        if grant == Grant::Refused {
            self.lane.note(&"no answer");
            return Err(Unanswered);
        }
        let answer = work.await;
        if grant == Grant::AnswerLost {
            self.lane.note(&"no answer");
            return Err(Unanswered);
        }
        self.lane.note(&answer);
        Ok(answer)
    }

    /// Register `session`, and note whether the registry took it.
    async fn register(
        &self,
        what: &'static str,
        session: &SessionKey,
        registration: impl Future<Output = RegisterOutcome>,
    ) -> Result<RegisterOutcome, Unanswered> {
        let registered = self.call(At::Registry, what, async {
            let taken = registration.await == RegisterOutcome::Registered;
            let mut ledger = self.shared.ledger();
            ledger.names(*session, self.caller);
            if taken {
                ledger.registers(*session, self.caller);
            }
            taken
        });
        Ok(if registered.await? {
            RegisterOutcome::Registered
        } else {
            RegisterOutcome::EndedSince
        })
    }

    /// Wait for a call of the session store about `key`.
    async fn row_step(&self, what: &'static str, key: &SessionKey) -> Grant {
        let grant = self.lane.step(At::Store, what).await;
        self.shared.ledger().names(*key, self.caller);
        if matches!(grant, Grant::Refused | Grant::AnswerLost) {
            let mut ledger = self.shared.ledger();
            ledger.unanswered_rows.insert(*key);
            if what.starts_with("cycle") {
                ledger.unrotated.insert(*key);
            } else if let Some(old) = ledger.turned_away.get(&self.caller.lane).copied()
                && ledger.born.get(key) == Some(&self.caller.lane)
            {
                ledger.unrotated.insert(old);
            } else if what == "save"
                && let Some((old, true)) = ledger.loaded.get(&self.caller.lane).copied()
                && old != *key
                && ledger.born.get(key) == Some(&self.caller.lane)
            {
                // The first step of a rotation that leaves a trace.
                ledger.unrotated.insert(old);
            }
        }
        if grant == Grant::RowLost {
            let Ok(()) = self.shared.rows.delete(key).await;
            self.shared.ledger().loses(*key, self.caller);
        }
        grant
    }

    /// Answer a call of the session store that was let through as `grant`.
    fn row_answer<T>(&self, grant: Grant, answer: T, seen: impl Hash) -> Result<T, Unanswered> {
        if grant == Grant::AnswerLost {
            self.lane.note(&"no answer");
            return Err(Unanswered);
        }
        self.lane.note(&seen);
        Ok(answer)
    }

    fn row_refused<T>(&self) -> Result<T, Unanswered> {
        self.lane.note(&"no answer");
        Err(Unanswered)
    }

    /// Take the row under `key` over into the ledger.
    async fn note_row(&self, key: &SessionKey, ttl: Duration) {
        let row = self.shared.row(key, ttl).await;
        self.shared.ledger().stored(*key, row, self.caller);
    }

    async fn note_move(
        &self,
        moved: CycleOutcome,
        old: &SessionKey,
        new: &SessionKey,
        ttl: Duration,
    ) {
        if moved == CycleOutcome::Rotated {
            let row = self.shared.row(new, ttl).await;
            self.shared.ledger().moved(*old, *new, row, self.caller);
        } else if moved == CycleOutcome::SessionGone {
            let mut ledger = self.shared.ledger();
            ledger.turned_away.insert(self.caller.lane, *old);
        }
    }

    /// Run an ending of `user`'s entries, and note which it took.
    async fn ending<T>(
        &self,
        user: &UserId,
        ending: impl Future<Output = T>,
    ) -> (T, Vec<SessionKey>) {
        let before = self.shared.held(user).await;
        let outcome = ending.await;
        let after = self.shared.held(user).await;
        (outcome, before.difference(&after).copied().collect())
    }
}

/// The session store of one request.
#[derive(Clone)]
pub struct GatedRows(pub Gated);

impl SessionStore for GatedRows {
    type Error = Unanswered;

    /// A store that did not answer, never a row that does not read.
    fn is_unreadable_row(_: &Unanswered) -> bool {
        false
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Unanswered> {
        let grant = self.0.row_step("load", key).await;
        let lane = self.0.caller.lane;
        if grant == Grant::Refused {
            self.0.shared.ledger().loads(lane, *key, false);
            return self.0.row_refused();
        }
        let Ok(row) = self.0.shared.rows.load(key).await;
        // A row that another request is ending is served to nobody: the request
        // runs as a guest.
        // So does one that finds only where the session went.
        let served = row
            .as_ref()
            .is_some_and(|row| row.ending.is_none() && moved_to(row).is_none());
        let found = served && grant != Grant::AnswerLost;
        self.0.shared.ledger().loads(lane, *key, found);
        let print = self.0.shared.ledger().rows.get(key).map(Row::print);
        self.0.row_answer(grant, row, print)
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Unanswered> {
        let grant = self.0.row_step("save", key).await;
        if grant == Grant::Refused {
            return self.0.row_refused();
        }
        let Ok(()) = self.0.shared.rows.save(key, data, ttl).await;
        self.0.note_row(key, ttl).await;
        self.0.row_answer(grant, (), ())
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Unanswered> {
        let grant = self.0.row_step("delete", key).await;
        if grant == Grant::Refused {
            return self.0.row_refused();
        }
        let Ok(()) = self.0.shared.rows.delete(key).await;
        self.0.note_row(key, Duration::ZERO).await;
        self.0.row_answer(grant, (), ())
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Unanswered> {
        let grant = self.0.row_step("update", key).await;
        if grant == Grant::Refused {
            return self.0.row_refused();
        }
        let Ok(written) = self.0.shared.rows.update(key, data, ttl).await;
        self.0.note_row(key, ttl).await;
        self.0.row_answer(grant, written, written)
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Unanswered> {
        // The swap a layer without a registry moves a session by is its
        // rotation.
        let what = match moved_to(data) {
            Some(_) => "cycle by a swap",
            None => "update_if_revision",
        };
        let grant = self.0.row_step(what, key).await;
        if grant == Grant::Refused {
            return self.0.row_refused();
        }
        let rows = &self.0.shared.rows;
        let Ok(written) = rows
            .update_if_revision(key, expected_revision, data, ttl)
            .await;
        if written == ConditionalUpdate::Written {
            if let Some(new) = moved_to(data) {
                let row = self.0.shared.row(&new, ttl).await;
                self.0.shared.ledger().moved(*key, new, row, self.0.caller);
            }
            self.0.note_row(key, ttl).await;
        }
        self.0.row_answer(grant, written, format!("{written:?}"))
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Unanswered> {
        let grant = self.0.row_step("cycle", old).await;
        if grant == Grant::Refused {
            return self.0.row_refused();
        }
        let rows = &self.0.shared.rows;
        let Ok(moved) = rows.cycle(old, new, data, ttl, require_old).await;
        self.0.note_move(moved, old, new, ttl).await;
        self.0.row_answer(grant, moved, format!("{moved:?}"))
    }

    async fn cycle_if_revision(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
        expected_revision: u64,
    ) -> Result<CycleOutcome, Unanswered> {
        let grant = self.0.row_step("cycle_if_revision", old).await;
        if grant == Grant::Refused {
            return self.0.row_refused();
        }
        let rows = &self.0.shared.rows;
        let Ok(moved) = rows
            .cycle_if_revision(old, new, data, ttl, require_old, expected_revision)
            .await;
        self.0.note_move(moved, old, new, ttl).await;
        self.0.row_answer(grant, moved, format!("{moved:?}"))
    }

    async fn prune_expired(&self) -> Result<u64, Unanswered> {
        let Ok(pruned) = self.0.shared.rows.prune_expired().await;
        Ok(pruned)
    }

    async fn find_sessions_for_user(
        &self,
        user_id: &UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Unanswered> {
        let rows = &self.0.shared.rows;
        let search = async {
            let Ok(found) = rows.find_sessions_for_user(user_id, limit).await;
            found
        };
        if self.0.lane.step(At::Store, "find_sessions_for_user").await == Grant::Refused {
            return self.0.row_refused();
        }
        let found = search.await;
        let keys: Vec<SessionKey> = found.iter().map(|(key, _)| *key).collect();
        self.0.row_answer(Grant::Go, found, keys)
    }
}

/// The session registry of one request.
#[derive(Clone)]
pub struct GatedEntries(pub Gated);

/// What an in-memory registry answered: it always does.
async fn sure<T>(answer: impl Future<Output = Result<T, Infallible>>) -> T {
    let Ok(answer) = answer.await;
    answer
}

impl SessionRegistry for GatedEntries {
    type Error = Unanswered;

    async fn register(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> Result<RegisterOutcome, Unanswered> {
        let entries = &self.0.shared.entries;
        let registration = sure(entries.register(user_id, session, admission));
        self.0.register("register", session, registration).await
    }

    async fn register_pending(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> Result<RegisterOutcome, Unanswered> {
        let entries = &self.0.shared.entries;
        let registration = sure(entries.register_pending(user_id, session, admission));
        self.0
            .register("register_pending", session, registration)
            .await
    }

    async fn stand(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<StandOutcome, Unanswered> {
        let entries = &self.0.shared.entries;
        let standing =
            async { sure(entries.stand(user_id, session)).await == StandOutcome::Stands };
        let stands = self.0.call(At::Registry, "stand", standing).await?;
        Ok(if stands {
            StandOutcome::Stands
        } else {
            StandOutcome::NotHeld
        })
    }

    async fn is_valid(&self, user_id: &UserId, session: &SessionKey) -> Result<bool, Unanswered> {
        let entries = &self.0.shared.entries;
        let asked = sure(entries.is_valid(user_id, session));
        let held = self.0.call(At::Registry, "is_valid", asked).await;
        if !matches!(held, Ok(true)) {
            let mut ledger = self.0.shared.ledger();
            ledger.is_not_held(self.0.caller, *session, held.is_ok());
        }
        held
    }

    async fn invalidate_user(&self, user_id: &UserId) -> Result<(), Unanswered> {
        let gated = &self.0;
        let kick = gated.call(At::Registry, "invalidate_user", async {
            let ending = sure(gated.shared.entries.invalidate_user(user_id));
            let (done, taken) = gated.ending(user_id, ending).await;
            gated.shared.ledger().asked.extend(taken);
            gated.shared.clock.advance_secs(1);
            done
        });
        kick.await
    }

    async fn invalidate_session(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, Unanswered> {
        let gated = &self.0;
        let ended = gated.call(At::Registry, "invalidate_session", async {
            let ending = sure(gated.shared.entries.invalidate_session(user_id, session));
            let (done, taken) = gated.ending(user_id, ending).await;
            gated.shared.ledger().takes(taken, gated.caller);
            done
        });
        let ended = ended.await;
        if ended.is_err() {
            gated.shared.ledger().kept.insert(*session);
        }
        ended
    }

    async fn invalidate_other_sessions(
        &self,
        user_id: &UserId,
        keep: &SessionKey,
    ) -> Result<CutOff, Unanswered> {
        let gated = &self.0;
        let grant = gated
            .lane
            .step(At::Registry, "invalidate_other_sessions")
            .await;
        if grant == Grant::Refused {
            return gated.row_refused();
        }
        let ending = sure(
            gated
                .shared
                .entries
                .invalidate_other_sessions(user_id, keep),
        );
        let (cut, taken) = gated.ending(user_id, ending).await;
        gated.shared.ledger().asked.extend(taken);
        gated.shared.clock.advance_secs(1);
        let seen = format!("{cut:?}");
        gated.row_answer(grant, cut, seen)
    }

    async fn move_session(
        &self,
        user_id: &UserId,
        old: &SessionKey,
        new: &SessionKey,
    ) -> Result<MoveOutcome, Unanswered> {
        let gated = &self.0;
        let grant = gated.lane.step(At::Registry, "move_session").await;
        if grant == Grant::Refused {
            return gated.row_refused();
        }
        gated.shared.ledger().names(*new, gated.caller);
        let outcome = sure(gated.shared.entries.move_session(user_id, old, new)).await;
        let seen = format!("{outcome:?}");
        gated.row_answer(grant, outcome, seen)
    }

    async fn current_key(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, Unanswered> {
        let entries = &self.0.shared.entries;
        let asked = sure(entries.current_key(user_id, session));
        self.0.call(At::Registry, "current_key", asked).await
    }

    async fn active_sessions(&self, user_id: &UserId) -> Result<Vec<SessionKey>, Unanswered> {
        let entries = &self.0.shared.entries;
        let asked = sure(entries.active_sessions(user_id));
        self.0.call(At::Registry, "active_sessions", asked).await
    }
}
