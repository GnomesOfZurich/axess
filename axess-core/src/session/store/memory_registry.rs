//! [`MemorySessionRegistry`]: the in-memory [`SessionRegistry`] for tests and
//! single-node development.

use super::{
    Admission, CutOff, MAX_MOVE_RECORDS_PER_USER, MoveOutcome, RegisterOutcome, SessionRegistry,
    StandOutcome,
};
use crate::authn::ids::UserId;
use crate::health::{HealthCheck, HealthStatus};
use crate::locked::lock;
use crate::session::id::SessionKey;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// In-memory session registry backed by one `Mutex<HashMap>`.
///
/// Maps each user to their entries (insertion-ordered) and the records of
/// their sessions' moves. **For testing and single-node development only.**
///
/// The entries are a `Vec<SessionKey>` whose push order tracks insertion order so
/// [`Self::active_sessions`] returns sessions oldest-first, those unused for
/// a lifetime before the others, satisfying
/// the [`SessionRegistry::active_sessions`] "ordered oldest first"
/// contract (load-bearing for the
/// [`max_sessions_per_user`](crate::authn::service::AuthnServiceBuilder::with_max_sessions_per_user)
/// FIFO eviction in `complete_factor_step`). A move replaces a session's
/// key in place, so the session keeps its place in that order, and a pending
/// session goes last when it comes to stand. The cost is
/// O(N) lookup for `is_valid` and `invalidate_session`, but N is bounded by
/// the concurrent-session limit (typically ≤10) and the Memory registry is
/// testing-only.
///
/// Every method takes the one lock once, so each is one step: no other
/// call on the registry falls inside a move, a cut-off or an ending.
///
/// # Lifetime
///
/// Each entry carries the time it was registered or last used. A session
/// that is used keeps its entry: `is_valid` moves the stamp forward once
/// an eighth of the registry's TTL has gone (24 hours by default, as in
/// `ValkeySessionRegistry`; see [`with_ttl`](Self::with_ttl)). An entry is
/// forgotten nine eighths of a TTL after its stamp, so it lives for at least
/// a whole TTL after the check that last found it. A move record lives as
/// long as the entry it leads to. The clock is injectable with [`with_clock`](Self::with_clock).
///
/// [`invalidate_user`](SessionRegistry::invalidate_user) keeps the latest
/// time it ran for a user, for as long as an entry lives, so a session admitted at or before
/// it is refused by `register` and not held valid by `is_valid`; each entry
/// keeps the time its session was admitted, which a move carries to the new
/// key. [`invalidate_other_sessions`](SessionRegistry::invalidate_other_sessions)
/// keeps the time too, one tick back, and admits the kept session again at
/// the time it ran.
#[derive(Clone)]
pub struct MemorySessionRegistry {
    pub(super) valid: Arc<Mutex<HashMap<Arc<str>, UserEntries>>>,
    ttl: Duration,
    clock: Arc<dyn axess_clock::Clock>,
    /// The number of users at which `register` next drops the expired
    /// entries of every user, not only the registering one.
    sweep_at: Arc<std::sync::atomic::AtomicUsize>,
}

/// The fewest users a registry holds before it sweeps for expired entries;
/// after a sweep the next one waits for twice the users that remained, so a
/// sweep's cost is spread over the registrations that fill the map.
const MIN_SWEEP_USERS: usize = 32;

/// A session's entry: its key, when it was registered or last used, and
/// when the session was admitted ([`Admission`]), and whether its login
/// stands ([`SessionRegistry::stand`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RegisteredSession {
    pub(super) key: SessionKey,
    pub(super) seen: axess_clock::Timestamp,
    pub(super) admitted: axess_clock::Timestamp,
    pub(super) stands: bool,
}

/// A move record: the session that was under `former` is under `target`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MoveRecord {
    pub(super) former: SessionKey,
    pub(super) target: SessionKey,
}

/// One user's entries, in registration order, the records of their
/// sessions' moves, in the order the moves were made (a record keeps its
/// place when it is re-pointed, and a new one goes last), and when the
/// user's sessions were last ended.
#[derive(Debug, Default)]
pub(super) struct UserEntries {
    pub(super) sessions: Vec<RegisteredSession>,
    pub(super) moves: Vec<MoveRecord>,
    pub(super) ended_at: Option<axess_clock::Timestamp>,
}

impl UserEntries {
    /// Drop the entries older than `cutoff`, the records that lead to none
    /// of the entries left, and the time of an ending older than `cutoff`.
    fn prune(&mut self, cutoff: axess_clock::Timestamp) {
        self.sessions.retain(|entry| entry.seen > cutoff);
        let held: HashSet<SessionKey> = self.sessions.iter().map(|entry| entry.key).collect();
        self.moves.retain(|record| held.contains(&record.target));
        self.ended_at = self.ended_at.filter(|at| *at > cutoff);
    }

    /// Whether a session admitted at `admitted` came after the user's
    /// sessions were last ended.
    fn admits(&self, admitted: axess_clock::Timestamp) -> bool {
        self.ended_at.is_none_or(|ended| admitted > ended)
    }

    /// Whether the entry is live at `cutoff` and came after the user's
    /// sessions were last ended.
    fn holds(&self, entry: &RegisteredSession, cutoff: axess_clock::Timestamp) -> bool {
        entry.seen > cutoff && self.admits(entry.admitted)
    }

    /// Record that the user's sessions admitted before `now` were cut off.
    /// The time kept is a tick back, so a sign-in admitted at `now` itself
    /// came after, and it never moves back.
    fn cut_off_at(&mut self, now: axess_clock::Timestamp) {
        let before = now
            .checked_sub(axess_clock::SignedDuration::nanoseconds(1))
            .unwrap_or(axess_clock::Timestamp::MIN);
        self.ended_at = Some(self.ended_at.map_or(before, |earlier| earlier.max(before)));
    }

    /// Whether nothing is left to keep: no entry and no time of an ending.
    fn is_empty(&self) -> bool {
        self.sessions.is_empty() && self.ended_at.is_none()
    }

    /// Whether the entry under `session` is live at `cutoff`.
    fn live(&self, session: &SessionKey, cutoff: axess_clock::Timestamp) -> bool {
        self.sessions
            .iter()
            .any(|entry| entry.key == *session && self.holds(entry, cutoff))
    }

    /// Enter `session`, seen `now`, unless the user's sessions were ended
    /// since it was admitted. A session held already keeps its entry, and its
    /// place unless it comes to stand with this.
    fn enter(
        &mut self,
        session: &SessionKey,
        now: axess_clock::Timestamp,
        admitted: axess_clock::Timestamp,
        stands: bool,
    ) -> RegisterOutcome {
        if !self.admits(admitted) {
            return RegisterOutcome::EndedSince;
        }
        match self.sessions.iter_mut().find(|e| e.key == *session) {
            Some(found) => {
                found.seen = now;
                if stands {
                    self.settle(session);
                }
            }
            None => self.sessions.push(RegisteredSession {
                key: *session,
                seen: now,
                admitted,
                stands,
            }),
        }
        // A registered key is not a former one.
        self.moves.retain(|record| record.former != *session);
        RegisterOutcome::Registered
    }

    /// The session under `session` stands: one that was pending takes the
    /// last place, as the newest.
    fn settle(&mut self, session: &SessionKey) {
        let pending = |entry: &RegisteredSession| entry.key == *session && !entry.stands;
        if let Some(at) = self.sessions.iter().position(pending) {
            let entry = self.sessions.remove(at);
            self.sessions.push(RegisteredSession {
                stands: true,
                ..entry
            });
        }
    }

    /// The key the session once under `session` is under now, when live.
    fn current(&self, session: &SessionKey, cutoff: axess_clock::Timestamp) -> Option<SessionKey> {
        if self.live(session, cutoff) {
            return Some(*session);
        }
        self.moves
            .iter()
            .find(|record| record.former == *session)
            .map(|record| record.target)
            .filter(|target| self.live(target, cutoff))
    }

    /// At the bound, give up the earliest record that is not the first
    /// former key of its session. The records are in the order the moves
    /// were made, so the first record seen for a target is that session's
    /// first former key; the first record whose target was seen before is
    /// the one given up. `false` when every record is a first former key.
    fn give_up_one_record(&mut self) -> bool {
        let mut seen = HashSet::new();
        let Some(at) = self
            .moves
            .iter()
            .position(|record| !seen.insert(record.target))
        else {
            return false;
        };
        self.moves.remove(at);
        true
    }
}

impl Default for MemorySessionRegistry {
    fn default() -> Self {
        Self {
            valid: Arc::default(),
            ttl: Duration::from_secs(24 * 60 * 60),
            clock: Arc::new(axess_clock::SystemClock),
            sweep_at: Arc::new(std::sync::atomic::AtomicUsize::new(MIN_SWEEP_USERS)),
        }
    }
}

impl MemorySessionRegistry {
    /// Create an empty in-memory session registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// This registry as the handle [`Sessions::new`](crate::session::layer::Sessions::new)
    /// takes.
    pub fn handle(self) -> Arc<dyn super::SessionRegistryHandle> {
        Arc::new(super::SessionRegistryAdapter(self))
    }

    /// Set how long a session lives without being used: the TTL of the
    /// sessions, or longer. An entry lives for at least this long after its
    /// last use, and for at most an eighth longer. Defaults to 24 hours.
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Inject a [`Clock`](axess_clock::Clock) for deterministic simulation
    /// testing. Defaults to [`SystemClock`](axess_clock::SystemClock).
    pub fn with_clock(mut self, clock: Arc<dyn axess_clock::Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The oldest stamp that is still live at `now`.
    fn cutoff(&self, now: axess_clock::Timestamp) -> axess_clock::Timestamp {
        before(now, super::entry_lifetime(self.ttl))
    }

    /// Both registrations: the check of the user's last ending and the write
    /// are under one hold of the lock.
    fn enter(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
        stands: bool,
    ) -> RegisterOutcome {
        let now = self.clock.now();
        let cutoff = self.cutoff(now);
        let mut valid = lock(&self.valid);
        // Entries past the TTL go, and so do the records that led to them.
        let entry = valid.entry(Arc::from(user_id.to_string())).or_default();
        entry.prune(cutoff);
        let outcome = entry.enter(session, now, admission.admitted_at(now), stands);
        if outcome == RegisterOutcome::EndedSince {
            return outcome;
        }
        // Users who never return would keep their entries for ever, since
        // the prune above reaches only the registering user. Once the map
        // has grown to the sweep size, every user's expired entries go.
        use std::sync::atomic::Ordering::Relaxed;
        if valid.len() >= self.sweep_at.load(Relaxed) {
            valid.retain(|_, entry| {
                entry.prune(cutoff);
                !entry.is_empty()
            });
            self.sweep_at
                .store(valid.len().saturating_mul(2).max(MIN_SWEEP_USERS), Relaxed);
        }
        outcome
    }
}

/// The time `lifetime` before `now`, or the earliest there is when that lies
/// before the range: then no stamp is older.
fn before(now: axess_clock::Timestamp, lifetime: Duration) -> axess_clock::Timestamp {
    axess_clock::SignedDuration::try_from(lifetime)
        .ok()
        .and_then(|lifetime| now.checked_sub(lifetime))
        .unwrap_or(axess_clock::Timestamp::MIN)
}

/// Infallible error for the in-memory registry. The in-memory backend
/// cannot fail at the storage boundary, so callers can prove statically
/// that no error case is possible. Aliased to `std::convert::Infallible`
/// rather than carrying an empty enum so `?`-propagation and exhaustive
/// matches behave the canonical way.
pub type MemoryRegistryError = std::convert::Infallible;

impl SessionRegistry for MemorySessionRegistry {
    type Error = MemoryRegistryError;

    async fn register(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> Result<RegisterOutcome, Self::Error> {
        Ok(self.enter(user_id, session, admission, true))
    }

    async fn register_pending(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> Result<RegisterOutcome, Self::Error> {
        Ok(self.enter(user_id, session, admission, false))
    }

    async fn stand(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<StandOutcome, Self::Error> {
        let cutoff = self.cutoff(self.clock.now());
        let mut valid = lock(&self.valid);
        Ok(match valid.get_mut(user_id.to_string().as_str()) {
            Some(entry) if entry.live(session, cutoff) => {
                entry.settle(session);
                StandOutcome::Stands
            }
            _ => StandOutcome::NotHeld,
        })
    }

    async fn is_valid(&self, user_id: &UserId, session: &SessionKey) -> Result<bool, Self::Error> {
        // The entries alone decide: a key the session was moved away from
        // has a record and no entry, so it is not valid.
        let now = self.clock.now();
        let cutoff = self.cutoff(now);
        let mut valid = lock(&self.valid);
        let Some(entry) = valid.get_mut(user_id.to_string().as_str()) else {
            return Ok(false);
        };
        let due = axess_clock::SignedDuration::try_from(super::stamp_due_after(self.ttl))
            .unwrap_or(axess_clock::SignedDuration::MAX);
        let ended_at = entry.ended_at;
        Ok(entry
            .sessions
            .iter_mut()
            .find(|e| e.key == *session)
            .is_some_and(|found| {
                // An entry admitted at or before the user's last ending is
                // not valid, whatever its age.
                let live =
                    found.seen > cutoff && ended_at.is_none_or(|ended| found.admitted > ended);
                // A session that is used keeps its entry, as in the Valkey
                // registry: the stamp moves forward once an eighth of
                // the TTL has gone.
                if live && now.since(found.seen) >= due {
                    found.seen = now;
                }
                live
            }))
    }

    async fn invalidate_user(&self, user_id: &UserId) -> Result<(), Self::Error> {
        // The entries and the records go; the time of the ending stays, for
        // as long as an entry lives, so a session admitted before it cannot register after.
        // The time is read under the lock and never moves back: of two
        // endings that overlap, or of two on a clock set back between them,
        // the later time stays.
        let mut valid = lock(&self.valid);
        let now = self.clock.now();
        let key: Arc<str> = Arc::from(user_id.to_string());
        let ended_at = valid
            .get(&key)
            .and_then(|entry| entry.ended_at)
            .map_or(now, |earlier| earlier.max(now));
        valid.insert(
            key,
            UserEntries {
                ended_at: Some(ended_at),
                ..UserEntries::default()
            },
        );
        Ok(())
    }

    async fn invalidate_session(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, Self::Error> {
        // One hold of the lock: the session `session` names, or the one a
        // move took it to, is ended with everything under `session` and the
        // records that led to it.
        let cutoff = self.cutoff(self.clock.now());
        let key = user_id.to_string();
        let mut valid = lock(&self.valid);
        let mut target = None;
        if let Some(entry) = valid.get_mut(key.as_str()) {
            target = entry.current(session, cutoff);
            entry
                .sessions
                .retain(|e| e.key != *session && Some(e.key) != target);
            entry
                .moves
                .retain(|record| record.former != *session && Some(record.target) != target);
        }
        // A user with no session left, and no ending to remember, keeps no
        // entry.
        valid.retain(|k, v| &**k != key.as_str() || !v.is_empty());
        Ok(target)
    }

    async fn invalidate_other_sessions(
        &self,
        user_id: &UserId,
        keep: &SessionKey,
    ) -> Result<CutOff, Self::Error> {
        // One hold of the map's lock from the look for `keep` to the last
        // removal: a registration or a move lands before it and is ended, or
        // after it. The time it ran stays, so one whose checks passed before
        // it cannot register after it.
        let mut valid = lock(&self.valid);
        let now = self.clock.now();
        let cutoff = self.cutoff(now);
        let key = user_id.to_string();
        let Some(entry) = valid.get_mut(key.as_str()) else {
            return Ok(CutOff::NotHeld);
        };
        if entry.live(keep, cutoff) {
            let ended = entry
                .sessions
                .iter()
                .filter(|e| e.key != *keep)
                .map(|e| e.key)
                .collect();
            entry.sessions.retain(|e| e.key == *keep);
            entry.moves.retain(|record| record.target == *keep);
            entry.cut_off_at(now);
            for kept in &mut entry.sessions {
                kept.admitted = kept.admitted.max(now);
            }
            return Ok(CutOff::KeptOne {
                ended,
                missed: None,
            });
        }
        if entry.current(keep, cutoff).is_none() {
            return Ok(CutOff::NotHeld);
        }
        // Another request moved the session to keep: every session of the
        // user ends, that one included (see the trait).
        let ended = entry.sessions.iter().map(|e| e.key).collect();
        entry.sessions.clear();
        entry.moves.clear();
        entry.cut_off_at(now);
        Ok(CutOff::KeptNone {
            ended,
            missed: None,
        })
    }

    async fn move_session(
        &self,
        user_id: &UserId,
        old: &SessionKey,
        new: &SessionKey,
    ) -> Result<MoveOutcome, Self::Error> {
        // One hold of the lock from the look for `old` to the last record
        // written: no registration, ending or cut-off of the user falls
        // between them.
        let now = self.clock.now();
        let cutoff = self.cutoff(now);
        let mut valid = lock(&self.valid);
        let Some(entry) = valid.get_mut(user_id.to_string().as_str()) else {
            return Ok(MoveOutcome::OldGone);
        };
        entry.prune(cutoff);
        let Some(at) = entry
            .sessions
            .iter()
            .position(|e| e.key == *old && entry.admits(e.admitted))
        else {
            // The move was made already, and is asked for again.
            let made = old != new && entry.current(old, cutoff) == Some(*new);
            return Ok(if made {
                MoveOutcome::Moved
            } else {
                MoveOutcome::OldGone
            });
        };
        if old == new {
            entry.sessions[at].seen = now;
            return Ok(MoveOutcome::Moved);
        }
        if entry.moves.len() >= MAX_MOVE_RECORDS_PER_USER && !entry.give_up_one_record() {
            return Ok(MoveOutcome::Full);
        }
        // An entry already under `new` gives way: the session keeps the
        // place `old` had, which is its registration time.
        let at = match entry.sessions.iter().position(|e| e.key == *new) {
            Some(other) => {
                entry.sessions.remove(other);
                if other < at { at - 1 } else { at }
            }
            None => at,
        };
        // The session keeps the time it was admitted, and stands or is
        // pending as it was.
        entry.sessions[at].key = *new;
        entry.sessions[at].seen = now;
        for record in &mut entry.moves {
            if record.target == *old {
                record.target = *new;
            }
        }
        entry
            .moves
            .retain(|record| record.former != *new && record.former != *old);
        entry.moves.push(MoveRecord {
            former: *old,
            target: *new,
        });
        Ok(MoveOutcome::Moved)
    }

    async fn current_key(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, Self::Error> {
        let cutoff = self.cutoff(self.clock.now());
        Ok(lock(&self.valid)
            .get(user_id.to_string().as_str())
            .and_then(|entry| entry.current(session, cutoff)))
    }

    async fn active_sessions(&self, user_id: &UserId) -> Result<Vec<SessionKey>, Self::Error> {
        let now = self.clock.now();
        let cutoff = self.cutoff(now);
        let unused_since = before(now, self.ttl);
        let valid = lock(&self.valid);
        let Some(entry) = valid.get(user_id.to_string().as_str()) else {
            return Ok(Vec::new());
        };
        // The sessions that stand, in registration order, but a session whose
        // last recorded use is a TTL or more ago first, so the limit ends it
        // before one in use.
        let (in_use, unused): (Vec<&RegisteredSession>, Vec<_>) = entry
            .sessions
            .iter()
            .filter(|e| e.stands && entry.holds(e, cutoff))
            .partition(|e| e.seen > unused_since);
        Ok(unused.into_iter().chain(in_use).map(|e| e.key).collect())
    }
}

impl HealthCheck for MemorySessionRegistry {
    fn check(&self) -> Pin<Box<dyn Future<Output = HealthStatus> + Send + '_>> {
        Box::pin(async { HealthStatus::Healthy })
    }
}
