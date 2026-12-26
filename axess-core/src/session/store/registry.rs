//! The [`SessionRegistry`] trait: which sessions of a user are valid, the
//! one-step move of a session to a new key, the records a move leaves, and
//! the time each user's sessions were last ended, which refuses a session
//! admitted before it.

use crate::authn::ids::UserId;
use crate::session::id::SessionKey;
use std::future::Future;
use std::time::Duration;

/// How old a check lets an entry's stamp grow before it moves it, for a
/// registry told that a session lives for `ttl` after its last use: an
/// eighth of it, so that a session in use costs at most eight writes a `ttl`
/// and not one a request.
#[cfg(any(test, feature = "memory", feature = "valkey"))]
pub(crate) fn stamp_due_after(ttl: Duration) -> Duration {
    ttl / 8
}

/// How long an entry lives after its stamp, for the same registry: `ttl`,
/// and as long again as a check leaves the stamp unmoved
/// ([`stamp_due_after`]).
///
/// A request can leave the stamp nearly that old while it writes the
/// session's row for a whole `ttl` more. An entry that lapsed `ttl` after its
/// stamp would be gone while the row lives, and the person signed out before
/// the session's lifetime is over. The surplus is kept small because an
/// unused session counts toward the per-user cap while its entry lives.
#[cfg(any(test, feature = "memory", feature = "valkey"))]
pub(crate) fn entry_lifetime(ttl: Duration) -> Duration {
    ttl.saturating_add(stamp_due_after(ttl))
}

/// When the checks that admitted a session ran (the account's status, the
/// credentials, the refresh token), as [`SessionRegistry::register`] is
/// told: how long before the registration, measured on the caller's own
/// clock.
///
/// The registry sets that age back from its own clock to find when the
/// session was admitted, and refuses the session when the user's sessions
/// were ended at or after that time
/// ([`invalidate_user`](SessionRegistry::invalidate_user)), or cut off
/// after it
/// ([`invalidate_other_sessions`](SessionRegistry::invalidate_other_sessions)).
/// So a sign-in or
/// a refresh whose checks passed before an ending cannot register its
/// session after it, on whichever path it registers. An age is carried
/// rather than a time, so the caller's clock and the registry's (a Valkey
/// server's) need not agree: what can go wrong is the time a call spends
/// on the way to the registry, by which an ending that lands just after
/// the checks may look as if it came first.
///
/// ```rust
/// use axess_clock::Timestamp;
/// use axess_core::session::store::Admission;
/// use std::time::Duration;
///
/// // A refresh checked at `checked_at`, registered at `now`, both read from
/// // one clock.
/// let checked_at = Timestamp::from_unix_seconds(1_800_000_000).unwrap();
/// let now = Timestamp::from_unix_seconds(1_800_000_002).unwrap();
/// assert_eq!(Admission::since(checked_at, now).age(), Duration::from_secs(2));
/// // A clock read backwards counts as no time at all.
/// assert_eq!(Admission::since(now, checked_at).age(), Duration::ZERO);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    age: Duration,
}

impl Admission {
    /// Checks that ran at `checked_at`, for a registration made at `now`,
    /// both read from the same clock. A `checked_at` after `now` (a clock
    /// stepped back) counts as checks made just now.
    pub fn since(checked_at: axess_clock::Timestamp, now: axess_clock::Timestamp) -> Self {
        let age = Duration::try_from(now.since(checked_at)).unwrap_or(Duration::ZERO);
        Self { age }
    }

    /// Checks that ran as the session is registered, with nothing between
    /// them that waits: a session made and registered in one step, or a
    /// test's.
    pub const fn immediate() -> Self {
        Self {
            age: Duration::ZERO,
        }
    }

    /// How long before the registration the checks ran.
    pub const fn age(self) -> Duration {
        self.age
    }

    /// When the checks ran on a clock that reads `now`: `now` set back by
    /// the age, or the earliest time there is when that lies before it.
    pub fn admitted_at(self, now: axess_clock::Timestamp) -> axess_clock::Timestamp {
        axess_clock::SignedDuration::try_from(self.age)
            .ok()
            .and_then(|age| now.checked_sub(age))
            .unwrap_or(axess_clock::Timestamp::MIN)
    }
}

/// What [`SessionRegistry::register`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// The registry holds the session for the user.
    Registered,
    /// The user's sessions were ended at or after the time the session was
    /// admitted, or cut off after it ([`Admission`]). Nothing was registered, and the session is
    /// not valid: the caller ends it.
    EndedSince,
}

/// What [`SessionRegistry::stand`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum StandOutcome {
    /// The registry holds the session, and it stands: it is listed, and it
    /// counts towards the session limit.
    Stands,
    /// The registry holds no live entry under the key. Nothing was changed.
    NotHeld,
}

/// What [`SessionRegistry::move_session`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum MoveOutcome {
    /// The registry holds the session under `new` and no longer under `old`:
    /// this call moved it, or an earlier one had.
    Moved,
    /// The registry held no live entry under `old`. Nothing was changed. A
    /// registry may answer this to a move that was made already.
    OldGone,
    /// The user holds [`MAX_MOVE_RECORDS_PER_USER`] move records and every
    /// one is the first former key of a live session, so none can be given
    /// up. Nothing was changed: the session is still under `old`.
    Full,
}

/// A notice of ended sessions that the registry could not give: the
/// sessions are ended in the registry, and the watchers of them elsewhere
/// ([`SessionRegistry::watch_revocation`] on other nodes) were not told. A
/// long-lived connection one of them holds stays open until it checks the
/// registry again. Carries why the notice failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the ended sessions' watchers were not told: {0}")]
pub struct MissedNotice(pub String);

/// What [`SessionRegistry::invalidate_other_sessions`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum CutOff {
    /// The registry holds the session to keep: every other session of the
    /// user was ended.
    KeptOne {
        /// The keys of the sessions that were ended.
        ended: Vec<SessionKey>,
        /// The notice of their ending the registry could not give, when it
        /// could not. The sessions are ended either way.
        missed: Option<MissedNotice>,
    },
    /// The session to keep had been moved to another key before this step
    /// ran, so every session of the user was ended, that one included.
    KeptNone {
        /// The keys of the sessions that were ended.
        ended: Vec<SessionKey>,
        /// The notice of their ending the registry could not give, when it
        /// could not. The sessions are ended either way.
        missed: Option<MissedNotice>,
    },
    /// The registry holds no session under the key to keep and no record
    /// of a move from it. Nothing was ended.
    NotHeld,
}

/// How many move records a registry keeps for one user. It bounds the work
/// of every registry step that reads a user's records, whatever a session
/// does. At the bound a move gives up the oldest record that is not the
/// first former key of its session (the key its entry was registered
/// under, which a provider's logout looks a session up by), so a session
/// that rotates on every request is never ended for it.
pub const MAX_MOVE_RECORDS_PER_USER: usize = 1024;

/// Tracks which sessions are valid for each user, enabling forced logout.
///
/// Implementors:
#[cfg_attr(
    feature = "memory",
    doc = "[`MemorySessionRegistry`](super::MemorySessionRegistry),"
)]
#[cfg_attr(not(feature = "memory"), doc = "`MemorySessionRegistry`,")]
/// `ValkeySessionRegistry`.
///
/// A session is named by its [`SessionKey`], the name the session store and
/// the audit records give it, never by the value its cookie carries: a
/// registry's members, and every list it returns, hold no credential.
///
/// All methods accept the typed [`UserId`] so the trait surface cannot
/// accidentally degrade to `&str` at the storage boundary; implementations
/// that need the underlying string can call `.as_str()`.
///
/// # Moves and their records
///
/// A rotation moves a session to a new key in one step,
/// [`move_session`](Self::move_session). The move leaves a record per user:
/// "the session that was under this former key is under that key now". Each
/// record has its place in the order the user's moves were made. A record's
/// target is always the key the session is under at present: a move
/// re-points every record that led to the key it moves, so resolving a
/// former key is one hop, never a chain, and no ring can form. The records
/// whose target is one key are the former keys of one session; the earliest
/// of them is the session's first former key, the key its entry was
/// registered under, which is what a provider's logout and the sid store
/// know it by.
///
/// A record lives as long as the entry it leads to, unless the bound
/// [`MAX_MOVE_RECORDS_PER_USER`] gives it up first (never a first former
/// key). It is removed in the step that removes that entry: an ending by
/// key, the cut-off of a user's other sessions, the removal of all of a
/// user's sessions. A record whose target has lapsed is not followed, and
/// is removed by the user's next move, cut-off or ending by key. Its
/// lifetime has no setting of its own: it is the entry's, which the
/// registry's own lifetime governs. [`register`](Self::register) removes a
/// record kept under the key it registers: a registered key is not a former
/// one.
///
/// # How long an entry lives
///
/// The session layer ends a session whose entry is gone, so an entry must
/// not lapse before the session's row does. A registry that lets entries
/// lapse keeps one for at least the session's lifetime after the last
/// [`is_valid`](Self::is_valid) that found it. One that moves an entry's
/// stamp less often than that, to spare writes, adds the longest time it
/// leaves the stamp unmoved: the shipped registries move it after an
/// eighth of their `ttl` and keep the entry for nine eighths.
///
/// # A login under way
///
/// A login is registered before it is known to stand: its session is stored,
/// and its audit row written, only afterwards, and either can fail. Such an
/// entry is made with [`register_pending`](Self::register_pending) and is an
/// entry like any other to every ending, to [`is_valid`](Self::is_valid), to
/// [`current_key`](Self::current_key) and to a move, which carries it on as
/// pending. It takes no place among the user's sessions:
/// [`active_sessions`](Self::active_sessions) leaves it out, so the session
/// limit neither counts it nor ends another session for it. It takes its
/// place, as the newest, when the login stands ([`stand`](Self::stand)).
/// [`register`](Self::register) enters a session that stands at once.
///
/// # The ending of all of a user's sessions
///
/// [`invalidate_user`](Self::invalidate_user) records when it ran, on the
/// registry's clock, beside removing the user's entries.
/// [`register`](Self::register) refuses a session admitted at or before
/// that time ([`RegisterOutcome::EndedSince`]), and
/// [`is_valid`](Self::is_valid) does not hold valid an entry admitted at or
/// before it, should one have stayed. The time is kept for the registry's
/// own lifetime of an entry: a session admitted earlier than that and not
/// yet registered is a sign-in no deployment keeps waiting. So a sign-in or
/// a refresh that passed its checks before the ending, and registers after
/// it, is refused on every path, a caller's own registration included,
/// whether or not it checks again.
///
/// [`invalidate_other_sessions`](Self::invalidate_other_sessions) keeps the
/// time the same way: a session admitted before the cut-off is refused
/// after it, and only the session it kept, which it admits again at the
/// time it ran, stays valid. One admitted at that very time, to the
/// resolution of the registry's clock, counts as later.
///
/// What a holder of a former key can rely on: the first former key of a
/// session finds it for as long as the session lives; any other former key
/// finds it until the session has rotated past the bound since, which a
/// holder of a key read a moment ago (a request in flight, a list just read)
/// does not reach.
///
/// A record never grants anything. It is written only by a move from a live
/// entry, it is per user, and it leads only along the moves of one session.
/// [`is_valid`](Self::is_valid) and
/// [`watch_revocation`](Self::watch_revocation) never read one: a moved key
/// is not valid.
///
/// `testing::registry_contract::assert_registry_contract` holds a registry
/// to this.
pub trait SessionRegistry: Send + Sync + Clone + 'static {
    /// The error type returned by registry operations.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Register a session as belonging to a user, admitted when
    /// `admission` says its checks ran. A move record kept under `session`
    /// as a former key is removed.
    ///
    /// When the user's sessions were ended at or after the time the session
    /// was admitted, nothing is registered and the answer is
    /// [`RegisterOutcome::EndedSince`]. A registration of a key the registry
    /// holds already keeps the time the session was first admitted; one it
    /// holds as pending stands from now on, as after
    /// [`stand`](Self::stand).
    ///
    /// The check of the ending and the registration are one step of the
    /// store, as an ending is: a registration either finds the time of an
    /// ending made before it, or is removed by an ending made after it.
    /// **This method is required** to make that one step: a registry that
    /// read the time and then wrote the entry would let an ending fall
    /// between the two.
    fn register(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> impl Future<Output = Result<RegisterOutcome, Self::Error>> + Send;

    /// Register the session of a login that does not stand yet: everything
    /// [`register`](Self::register) says of the ending of the user's sessions
    /// and of the one step holds here too, but the entry is pending. It is
    /// valid, and every ending ends it, while
    /// [`active_sessions`](Self::active_sessions) leaves it out until
    /// [`stand`](Self::stand). A key the registry holds already keeps its
    /// entry as it is, pending or not. An entry whose login never comes to
    /// stand lapses like any other.
    ///
    /// **This method is required**: a registry that entered the session as
    /// one that stands would let a login that comes to nothing end another
    /// session under the session limit.
    fn register_pending(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> impl Future<Output = Result<RegisterOutcome, Self::Error>> + Send;

    /// The login of a pending session stands: from now on
    /// [`active_sessions`](Self::active_sessions) lists the session, as the
    /// newest of the user's. One that stands already keeps its place, and the
    /// answer is [`StandOutcome::Stands`] as well. When the registry holds no
    /// live entry under `session` (it was ended, or moved to another key),
    /// nothing changes and the answer is [`StandOutcome::NotHeld`]: an ended
    /// session is not brought back.
    ///
    /// **This method is required**: a registry that did not carry it out
    /// would leave a session out of the session limit for good.
    fn stand(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> impl Future<Output = Result<StandOutcome, Self::Error>> + Send;

    /// Return `true` if the given session is still valid for the user. A
    /// key the session was moved away from is not valid, and neither is an
    /// entry admitted at or before the time the user's sessions were last
    /// ended.
    fn is_valid(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send;

    /// Invalidate all sessions for a user (e.g. global logout, credential
    /// rotation), and every move record of the user with them, and record
    /// when, so that a session admitted at or before that time cannot
    /// register afterwards (see the type's documentation). The time kept
    /// never moves back: of two endings of the user that overlap, the later
    /// time stays, whichever lands last.
    ///
    /// `Ok` once the sessions are ended. A registry that tells their
    /// watchers afterwards and could not logs it and still answers `Ok`, as
    /// [`invalidate_session`](Self::invalidate_session) does: an error says
    /// the sessions may still be valid.
    fn invalidate_user(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// End one session of a user, by the key it is under or by a key it was
    /// under before a move, as one step of the store: the entry
    /// [`current_key`](Self::current_key) names is ended when there is one,
    /// anything left under `session` itself is removed, and so are the
    /// records that led to what was ended. So an ending that names a key the
    /// session held before a rotation (the session limit's eviction from a
    /// list read a moment earlier, a provider's logout by the key it knows)
    /// ends the session.
    ///
    /// `Ok` once the session is ended, with the key it was under: `session`, or
    /// the one a move had taken it to; `None` when no live session was. The
    /// answer is of the same step as the ending, so whoever signs a session out
    /// or kicks it knows which row went with the entry, whatever moved it
    /// meanwhile. A registry that tells its watchers
    /// afterwards and could not logs it and still answers `Ok`: an error
    /// says the session may still be valid.
    fn invalidate_session(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> impl Future<Output = Result<Option<SessionKey>, Self::Error>> + Send;

    /// End every session of a user but `keep`, as one step of the store.
    ///
    /// - `keep` is a live entry: every other entry of the user is ended, and
    ///   every record that does not lead to `keep`;
    ///   [`CutOff::KeptOne`] with their keys.
    /// - `keep` is not live, and the record kept under it leads to a live
    ///   entry: every entry of the user is ended, that one included, and
    ///   every record of the user is removed; [`CutOff::KeptNone`] with
    ///   their keys.
    /// - Otherwise nothing is ended: [`CutOff::NotHeld`].
    ///
    /// The answer is `Ok` once the step is made. A registry that tells the
    /// watchers of the ended sessions afterwards (a publish) and could not
    /// says so in the answer's `missed`, never with an error: the sessions
    /// are ended, and the caller removes their rows and records the cut-off
    /// as made.
    ///
    /// Why a moved `keep` ends the moved session too: a cut-off names the
    /// session to keep by the key the caller's request holds. When that key
    /// was moved meanwhile, another request that carried the same cookie
    /// rotated the session, and the new cookie went to whoever sent that
    /// request. A second tab of the same person and someone who copied the
    /// cookie hold the same value, and nothing the registry holds tells them
    /// apart. A credential change is the moment a person evicts a thief; it
    /// must not leave a copied cookie's session as the one that survives. So
    /// the step ends it with the rest and says so with an answer of its own,
    /// and the person signs in again with the new credential. An honest race
    /// of two tabs costs one sign-in.
    ///
    /// The caller is kept when its own request holds the current key: a
    /// cut-off that names the key the registry holds the session under
    /// finds a live entry and answers `KeptOne`, whatever the session's
    /// earlier keys were. After a cut-off that answers `KeptOne` or
    /// `KeptNone`, no session of the user that was registered before the
    /// step remains except, for `KeptOne`, the entry under `keep`, and no
    /// session admitted before the step registers after it: the step records
    /// when it ran as [`invalidate_user`](Self::invalidate_user) does, and
    /// admits `keep` again at that time. A refresh checks its token and
    /// registers its session in two steps, and the cut-off may fall between
    /// them.
    ///
    /// The step is the cut-off of a credential change, so no other registry
    /// call may fall inside it: every session the registry holds for the
    /// user when it runs is ended or kept as above when it returns, and a
    /// session admitted after it is a sign-in that came later. A listing
    /// followed by one invalidation per session does not do: a session that
    /// registers, or moves to a new key, between the listing and its turn
    /// would outlive the cut-off. Take one lock, or run one server-side
    /// script, over the user's whole set.
    ///
    /// **This method is required**: a registry that ended the other
    /// sessions one by one would report a cut-off it had not made.
    fn invalidate_other_sessions(
        &self,
        user_id: &UserId,
        keep: &SessionKey,
    ) -> impl Future<Output = Result<CutOff, Self::Error>> + Send;

    /// Move the session under `old` to `new`, as one step of the store: no
    /// other call on the same user falls inside it.
    ///
    /// - When the registry holds a live entry under `old` for the user, it
    ///   holds the session under `new` and nothing under `old` afterwards.
    ///   `new` takes the registration time `old` had, so its place in the
    ///   oldest-first order of [`active_sessions`](Self::active_sessions)
    ///   (which the session limit evicts by) does not move among sessions
    ///   registered at other times, and is last seen
    ///   now. An entry that was pending under `old` is pending under `new`.
    ///   A record from `old` to `new` is written, every record that led
    ///   to `old` leads to `new`, and no record is kept under `new` as a
    ///   former key. The answer is [`MoveOutcome::Moved`], whether or not
    ///   `new` was registered already: an entry found under `new` takes
    ///   `old`'s registration time.
    /// - When it holds no live entry under `old` (never registered, revoked,
    ///   lapsed), nothing changes, `new` included, and the answer is
    ///   [`MoveOutcome::OldGone`]: a session that was revoked is not brought
    ///   back by moving it. A registry may answer [`MoveOutcome::Moved`]
    ///   instead when the record kept under `old` leads to `new` and `new` is
    ///   live: the move was made already, by a call whose answer was lost
    ///   with its connection, for one. The registries of this crate do.
    /// - When `old == new`, the answer is `Moved` with the last-seen time
    ///   renewed for a live entry, `OldGone` otherwise, and no record is
    ///   written.
    /// - When the user already holds [`MAX_MOVE_RECORDS_PER_USER`] records
    ///   whose targets are live, the move first gives up one record, then
    ///   proceeds as above: the earliest record of the user, in the order
    ///   the moves were made, that is not the first former key of its
    ///   session, whichever session's it is. Only when every record is the
    ///   first former key of a live session does nothing change, and the
    ///   answer is [`MoveOutcome::Full`].
    ///
    /// A move publishes nothing and wakes no watcher: a watcher of `old`
    /// finds it no longer valid at its next check.
    ///
    /// **This method is required**: a registration of `new` followed by a
    /// removal of `old` holds both keys between the two, and a cut-off or a
    /// revocation that lands there misses one of them.
    fn move_session(
        &self,
        user_id: &UserId,
        old: &SessionKey,
        new: &SessionKey,
    ) -> impl Future<Output = Result<MoveOutcome, Self::Error>> + Send;

    /// The key a session is under now: `session` itself when the registry
    /// holds a live entry under it; otherwise the target of the move record
    /// kept under `session`, when that target is live; otherwise `None`. It
    /// reads and changes nothing, and does not renew the entry.
    ///
    /// **This method is required**: a caller that holds a key from before a
    /// rotation (a provider's logout, the sid store) finds the session by it.
    fn current_key(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> impl Future<Output = Result<Option<SessionKey>, Self::Error>> + Send;

    /// Return the keys of all active sessions of a user, ordered oldest
    /// first: by the time each was registered, or came to stand when it was
    /// registered as pending, a moved session by the time
    /// of the key it left. A session that is pending is not among them. Two sessions registered at the same time, to the
    /// resolution of the registry's clock, are equally old and in no
    /// promised order between them.
    ///
    /// A registry that holds an entry past the lifetime of a session nobody
    /// uses, as one that spares stamp writes does, lists the sessions whose
    /// last recorded use is that lifetime or more ago before all others. The
    /// session limit ends from the front, so such a session goes before one
    /// in use. The memory and Valkey registries record a use at most once an
    /// eighth of their `ttl`, so the last use can be up to an eighth later
    /// than recorded.
    ///
    /// Used by the concurrent-session-limit enforcement on
    /// [`AuthnServiceBuilder::with_max_sessions_per_user`](crate::authn::service::AuthnServiceBuilder::with_max_sessions_per_user)
    /// to FIFO-evict the oldest session when a new login would cross the
    /// cap. **This method is required**: a silent empty result here
    /// disables the limit without any warning, which is a security
    /// regression on every deployment using the cap. Backends that
    /// genuinely cannot enumerate (rare) should panic with
    /// `unimplemented!` so misconfiguration surfaces loudly, not
    /// silently.
    fn active_sessions(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<Vec<SessionKey>, Self::Error>> + Send;

    /// Resolve when the named session is invalidated (on this or another
    /// node), otherwise stay pending. Lets long-lived connections
    /// (WebSocket, SSE) react proactively to revocation rather than
    /// discovering it on the next message attempt. The future never
    /// resolves except on actual revocation, so `select!` callers don't
    /// need to guard against spurious wakeups.
    ///
    /// The default impl returns `std::future::pending()`; backends
    /// without push support (memory, SQLite without LISTEN/NOTIFY) thus
    /// compile but won't surface revocations. `ValkeySessionRegistry`
    /// overrides via Redis pub/sub.
    fn watch_revocation(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> impl Future<Output = ()> + Send {
        let _ = (user_id, session);
        std::future::pending()
    }
}
