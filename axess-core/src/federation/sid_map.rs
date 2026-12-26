//! The OIDC `sid` map: which local session a logout from the IdP ends.
//!
//! Populated by `complete_oauth_login` for every login whose ID token carries
//! a `sid`, read by the back-channel and front-channel logout handlers.
//!
//! A session a logout ended, by its `sid` or by its `sub`, leaves its
//! subject's record and keeps its `sid` entry until that ages out
//! ([`DEFAULT_SID_TTL`]) or a login takes the `sid` over. So does one found
//! gone from the session registry. The provider sends a token to each of its
//! clients and again to one that did not answer, and a `sid` that maps to
//! nothing is taken for a token about the whole subject: it would end a login
//! made since.
//!
//! # Why the key is the issuer and not the client
//!
//! A `sid` names a session at the IdP, not a session of one client of it, and
//! it is unique within the issuer's namespace only. The map is keyed by
//! `(issuer, sid)` because that is the whole identity a logout token carries
//! once it has verified; adding the client id to the key would add a part the
//! lookup cannot supply. Several providers sharing an issuer are told apart
//! where it matters, at verification: the token's `aud` picks the client whose
//! keys and pins check it, and a duplicate issuer and client id pair is
//! refused when the handler is built.
//!
//! # Shape
//!
//! One lock guards the structures below:
//!
//! - the entries, keyed `(issuer, sid)`;
//! - an index from `(issuer, subject)` to the `sid`s of that IdP subject under
//!   the issuer, so a logout by `sub` finds a subject's sessions without a
//!   scan of the map;
//! - the entries ordered by insertion time, so ageing out the oldest costs
//!   the number of entries aged out, not the size of the map. The order is by
//!   the TIME each entry carries (when it was inserted, or last renewed
//!   because its session is in use) and not by arrival: after the clock steps
//!   back, an entry stamped before its predecessors still sorts to the front
//!   and is due on schedule, instead of waiting behind a newer one.
//!
//! Subjects are the IdP's own `sub` values, as the verified ID token carried
//! them, and are never the local user id: after account linking the two
//! differ, and a logout token names only the IdP's. Each session also records
//! the local user it belongs to, because ending a session in the registry
//! takes that id.
//!
//! A fourth structure, the subject registry, is separate in meaning: it maps
//! `(issuer, subject)` to every session an OAuth login of that subject under
//! that issuer established, whether or not the ID token carried a `sid`. A logout
//! by `sub` alone reaches a session through it even when the login has no
//! `sid` mapping, or when the mapping was dropped at capacity. Capacity
//! eviction of the `sid` entries never touches it, because the session may be
//! live; an entry leaves it when its session ends (a `sid` logout, a `sub`
//! logout, an aged-out mapping, a refused login) or when a bounded sweep finds
//! the session gone from the session registry. A `sid`-keyed logout for a
//! mapping that capacity evicted finds nothing under its key, and falls
//! through to the `sub` path when the logout token carries both.
//!
//! # Tenant scope
//!
//! A mapping and a subject record carry the tenant the login was in, when it
//! was recorded with one (`insert`, `register_subject_session`; every
//! insert names its tenant or `None`, and the login path passes the tenant of
//! a tenant provider and `None` for a global one). A logout token verified by a tenant's
//! provider reads the map with that tenant as its scope (`get_in`,
//! `subject_sessions_in`) and sees only that tenant's records, so one
//! tenant's IdP cannot end another tenant's sessions of the same subject
//! through a shared issuer. A token verified by a global provider has no
//! scope and sees every record, as before. A record made for a global
//! provider (`None`) is invisible to a tenant scope, as that provider's
//! tokens are not a tenant's.
//!
//! Two ordered sets, of the entries whose session has ended and of the rest,
//! hold exactly one item per entry between them: an entry that is removed or
//! replaced takes its item with it, so they are never larger than the map.
//!
//! A last structure holds the sessions owed an end: a session whose mapping
//! the login path's store displaced ([`SidStore::insert_displacing`]) stays
//! owed, with the issuer and user to end it under, until the end is settled
//! or its mapping is put back. See
//! [`SidStore::owed_ends_before`](crate::federation::sid_store::SidStore::owed_ends_before).
//!
//! Beside them the map keeps whom the logouts of the last hour named, for a
//! login that was not complete when its logout arrived. See
//! [`SidStore::note_logout`](crate::federation::sid_store::SidStore::note_logout).
//!
//! No registry call happens under the lock. Eviction returns what it removed
//! and the caller decides what to do with the sessions.
//!
//! [`SidStore::insert_displacing`]: crate::federation::sid_store::SidStore::insert_displacing

use super::logout_note::{NoteKey, Notes};
use crate::authn::ids::{TenantId, UserId};
use crate::session::id::SessionKey;
use axess_clock::Timestamp;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

mod answers;
mod ended;
pub use answers::{DisplacedSid, RestoreOutcome, SidLookup, SubjectSession};
pub use ended::DEFAULT_SID_TTL;

/// Key of the `sid` map: `(issuer, sid)`.
///
/// The `sid` is per-issuer in OIDC: two providers can legitimately mint the
/// same `sid` for different sessions, so the issuer is part of the key.
/// Without it a malicious or buggy IdP could log out sessions established
/// through another provider with a colliding `sid`.
pub type SidKey = (String, String);

/// What a `sid` maps to: the local user, their session named by its
/// [`SessionKey`] (never by the id a cookie carries), and when the mapping
/// was inserted, or last renewed.
pub type SidEntry = (UserId, SessionKey, Timestamp);

/// Shared map from `(issuer, sid)` to the local session.
///
/// Cheap to clone; clones share one map. See the [module docs](self) for the
/// structure behind it.
#[derive(Clone, Default)]
pub struct SidMap {
    state: Arc<Mutex<SidState>>,
}

/// A `sid` mapping together with the IdP subject it belongs to.
struct Stored {
    subject: String,
    tenant: Option<TenantId>,
    user: UserId,
    session: SessionKey,
    at: Timestamp,
}

impl Stored {
    fn entry(&self) -> SidEntry {
        (self.user, self.session, self.at)
    }
}

/// A session owed an end: the issuer and user to end it under, and when the
/// mapping that displaced its own was written.
struct Owed {
    issuer: String,
    user: UserId,
    since: Timestamp,
}

/// What the subject registry knows about one session.
struct SubjectOf {
    issuer: String,
    subject: String,
    sid: Option<String>,
    tenant: Option<TenantId>,
    user: UserId,
}

#[derive(Default)]
struct SidState {
    entries: HashMap<SidKey, Stored>,
    /// Session -> the keys that map to it, so unwinding one login costs its
    /// own entries and not a scan of the map.
    keys_of_session: HashMap<SessionKey, HashSet<SidKey>>,
    /// `(issuer, subject)` -> the `sid`s of that subject under that issuer.
    by_subject: HashMap<(String, String), HashSet<String>>,
    /// One item per entry whose session is not known to have ended, ordered
    /// by the entry's insertion time, oldest first (ties by key).
    order: BTreeSet<(Timestamp, SidKey)>,
    /// The same of the entries whose session has ended.
    ended: BTreeSet<(Timestamp, SidKey)>,
    /// `(issuer, subject)` -> sessions their OAuth logins established, each
    /// with the local user it belongs to.
    subjects: HashMap<(String, String), HashSet<(UserId, SessionKey)>>,
    /// Session -> the subject registry record that holds it. One login
    /// establishes one session, so a session has at most one record.
    subject_of: HashMap<SessionKey, SubjectOf>,
    /// Rotation queue over the subject triples, for the bounded sweep. May
    /// hold items whose triple has since been forgotten.
    subject_order: VecDeque<(String, UserId, SessionKey)>,
    /// Sessions owed an end because a mapping displaced theirs.
    owed: HashMap<SessionKey, Owed>,
    /// One item per owed session, by the time it became owed, oldest first.
    owed_order: BTreeSet<(Timestamp, SessionKey)>,
    /// Whom the logouts of the last hour named.
    notes: Notes,
}

/// Compact the subject sweep queue once it exceeds this many items beyond
/// twice the number of live sessions.
const QUEUE_SLACK: usize = 64;

impl SidState {
    fn insert(&mut self, key: SidKey, stored: Stored) -> Option<Stored> {
        let at = stored.at;
        let slot = (key.0.clone(), stored.subject.clone());
        let session = stored.session;
        let displaced = self.entries.insert(key.clone(), stored);
        if let Some(old) = &displaced {
            if old.subject != slot.1 {
                self.unindex(&key.0, &old.subject, &key.1);
            }
            self.unlink_session(&old.session, &key);
            self.unorder(old.at, &key);
        }
        self.keys_of_session
            .entry(session)
            .or_default()
            .insert(key.clone());
        self.by_subject
            .entry(slot)
            .or_default()
            .insert(key.1.clone());
        self.order.insert((at, key));
        displaced
    }

    fn register_subject(
        &mut self,
        issuer: &str,
        subject: &str,
        sid: Option<&str>,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
    ) {
        if let Some(held) = self.subject_of.get(&session) {
            if held.issuer == issuer
                && held.subject == subject
                && held.sid.as_deref() == sid
                && held.tenant == tenant
                && held.user == user
            {
                return;
            }
            // The session was recorded under another subject; a session
            // belongs to one login.
            let (old_issuer, old_user) = (held.issuer.clone(), held.user);
            self.forget_subject(&old_issuer, &old_user, &session);
        }
        self.subjects
            .entry((issuer.to_string(), subject.to_string()))
            .or_default()
            .insert((user, session));
        self.subject_of.insert(
            session,
            SubjectOf {
                issuer: issuer.to_string(),
                subject: subject.to_string(),
                sid: sid.map(str::to_owned),
                tenant,
                user,
            },
        );
        self.subject_order
            .push_back((issuer.to_string(), user, session));
        if self.subject_order.len() > 2 * self.subject_of.len() + QUEUE_SLACK {
            let subject_of = &self.subject_of;
            self.subject_order.retain(|(iss, u, s)| {
                subject_of
                    .get(s)
                    .is_some_and(|held| held.issuer == *iss && held.user == *u)
            });
        }
    }

    /// Drop `session` from the subject registry when the record names this
    /// issuer and user.
    fn forget_subject(&mut self, issuer: &str, user: &UserId, session: &SessionKey) -> bool {
        let matches = self
            .subject_of
            .get(session)
            .is_some_and(|held| held.issuer == issuer && held.user == *user);
        if !matches {
            return false;
        }
        let Some(held) = self.subject_of.remove(session) else {
            return false;
        };
        let slot = (held.issuer, held.subject);
        if let Some(set) = self.subjects.get_mut(&slot) {
            set.remove(&(held.user, *session));
            if set.is_empty() {
                self.subjects.remove(&slot);
            }
        }
        true
    }

    /// Record `session` as owed an end since `since`, under `issuer` and
    /// `user`, in place of any earlier record of it.
    fn owe(&mut self, issuer: &str, user: UserId, session: SessionKey, since: Timestamp) {
        let owed = Owed {
            issuer: issuer.to_string(),
            user,
            since,
        };
        if let Some(earlier) = self.owed.insert(session, owed) {
            self.owed_order.remove(&(earlier.since, session));
        }
        self.owed_order.insert((since, session));
    }

    /// Drop the record of the end owed `session`; whether there was one.
    fn settle_owed(&mut self, session: &SessionKey) -> bool {
        let Some(owed) = self.owed.remove(session) else {
            return false;
        };
        self.owed_order.remove(&(owed.since, *session));
        true
    }

    fn unlink_session(&mut self, session: &SessionKey, key: &SidKey) {
        if let Some(keys) = self.keys_of_session.get_mut(session) {
            keys.remove(key);
            if keys.is_empty() {
                self.keys_of_session.remove(session);
            }
        }
    }

    fn unindex(&mut self, issuer: &str, subject: &str, sid: &str) {
        let slot = (issuer.to_string(), subject.to_string());
        if let Some(sids) = self.by_subject.get_mut(&slot) {
            sids.remove(sid);
            if sids.is_empty() {
                self.by_subject.remove(&slot);
            }
        }
    }

    fn remove(&mut self, key: &SidKey) -> Option<Stored> {
        let stored = self.entries.remove(key)?;
        self.unorder(stored.at, key);
        self.unindex(&key.0, &stored.subject, &key.1);
        self.unlink_session(&stored.session, key);
        Some(stored)
    }

    /// Remove up to `max` entries from the front of the time order. Each
    /// removal costs a logarithm of the map's size, and a call costs the
    /// entries it removes.
    fn evict_front(&mut self, max: usize) -> Vec<(SidKey, SidEntry)> {
        let mut evicted = Vec::new();
        while evicted.len() < max {
            let Some((_, key)) = self.order.pop_first() else {
                break;
            };
            if let Some(stored) = self.remove(&key) {
                evicted.push((key, stored.entry()));
            }
        }
        evicted
    }
}

/// Put `stored` under `key`, returning the mapping it displaced in full.
fn displace(state: &mut SidState, key: SidKey, stored: Stored) -> Option<DisplacedSid> {
    state.drop_outlived(stored.at);
    state.insert(key, stored).map(|old| DisplacedSid {
        subject: old.subject,
        tenant: old.tenant,
        user: old.user,
        session: old.session,
        inserted_at: old.at,
    })
}

/// Whether a record made for `recorded` is visible to a logout verified for
/// `scope`: everything is to a global provider (`None`), and only the same
/// tenant's records are to a tenant's.
fn in_scope(recorded: Option<&TenantId>, scope: Option<&TenantId>) -> bool {
    match scope {
        None => true,
        Some(tenant) => recorded == Some(tenant),
    }
}

impl SidMap {
    /// An empty map.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, SidState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Map `key` to the session of `user`, who logged in as the IdP subject
    /// `subject`. Returns the entry it displaced, if the key was already
    /// mapped; the caller owns ending that session.
    ///
    /// `tenant` is the tenant of the provider the user logged in through, or
    /// `None` for a global provider's login. A logout verified by a tenant's
    /// provider ends only the mappings recorded for that tenant; one verified
    /// by a global provider sees every mapping.
    pub fn insert(
        &self,
        key: SidKey,
        subject: &str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: Timestamp,
    ) -> Option<SidEntry> {
        self.insert_displacing(key, subject, tenant, user, session, inserted_at)
            .map(|old| (old.user, old.session, old.inserted_at))
    }

    /// [`insert`](Self::insert), returning the displaced mapping in full
    /// (with its subject), so [`restore_if_vacant`](Self::restore_if_vacant)
    /// can put it back.
    pub fn insert_displacing(
        &self,
        key: SidKey,
        subject: &str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: Timestamp,
    ) -> Option<DisplacedSid> {
        let stored = Stored {
            subject: subject.to_string(),
            tenant,
            user,
            session,
            at: inserted_at,
        };
        displace(&mut self.lock(), key, stored)
    }

    /// [`insert_displacing`](Self::insert_displacing), recording a displaced
    /// mapping of another session, in the same step, as owed an end since
    /// `inserted_at`: what the login path writes, through
    /// [`SidStore::insert_displacing`](crate::federation::sid_store::SidStore::insert_displacing).
    pub(crate) fn insert_owing(
        &self,
        key: SidKey,
        subject: &str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: Timestamp,
    ) -> Option<DisplacedSid> {
        let issuer = key.0.clone();
        let stored = Stored {
            subject: subject.to_string(),
            tenant,
            user,
            session,
            at: inserted_at,
        };
        let mut state = self.lock();
        let displaced = displace(&mut state, key, stored);
        if let Some(old) = &displaced
            && old.session != session
        {
            state.owe(&issuer, old.user, old.session, inserted_at);
        }
        displaced
    }

    /// Up to `max` sessions owed an end since before `cutoff`, oldest first,
    /// each with the issuer and user to end it under. Nothing is removed.
    pub(crate) fn owed_ends_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> Vec<(String, UserId, SessionKey)> {
        let state = self.lock();
        state
            .owed_order
            .iter()
            .take_while(|(since, _)| *since < cutoff)
            .take(max)
            .filter_map(|(_, session)| {
                state
                    .owed
                    .get(session)
                    .map(|owed| (owed.issuer.clone(), owed.user, *session))
            })
            .collect()
    }

    /// The end owed `session` is done: drop its record. Whether there was
    /// one.
    pub(crate) fn settle_owed_end(&self, session: &SessionKey) -> bool {
        self.lock().settle_owed(session)
    }

    /// Put back a mapping that [`insert_displacing`](Self::insert_displacing)
    /// took out, with its original insertion time, because the login that
    /// displaced it was refused. Does nothing when the key has been mapped
    /// again since ([`Taken`](RestoreOutcome::Taken): the newer mapping wins).
    /// A session put back is no longer owed an end; the mapping of one that
    /// has left the subject registry is back as that of an ended session
    /// ([`Gone`](RestoreOutcome::Gone)).
    pub fn restore_if_vacant(&self, key: SidKey, displaced: DisplacedSid) -> RestoreOutcome {
        let mut state = self.lock();
        if state.entries.contains_key(&key) {
            return RestoreOutcome::Taken;
        }
        let (issuer, user, session) = (key.0.clone(), displaced.user, displaced.session);
        state.insert(key, displaced.into());
        if state.subject_of.contains_key(&session) {
            state.settle_owed(&session);
            return RestoreOutcome::Restored;
        }
        state.end_mappings(&issuer, &user, &session);
        RestoreOutcome::Gone
    }

    /// The entry for `key`, if any.
    pub fn get(&self, key: &SidKey) -> Option<SidEntry> {
        self.get_in(key, None)
    }

    /// The entry for `key`, if any and if it was recorded for `scope`: with
    /// `Some(tenant)` only a mapping recorded for that tenant is returned.
    pub fn get_in(&self, key: &SidKey, scope: Option<&TenantId>) -> Option<SidEntry> {
        self.lock()
            .entries
            .get(key)
            .filter(|s| in_scope(s.tenant.as_ref(), scope))
            .map(Stored::entry)
    }

    /// What `key` maps to for `scope`: [`get_in`](Self::get_in) that tells a
    /// mapping outside the scope from none.
    pub fn look_up_in(&self, key: &SidKey, scope: Option<&TenantId>) -> SidLookup {
        match self.lock().entries.get(key) {
            None => SidLookup::Unmapped,
            Some(s) if in_scope(s.tenant.as_ref(), scope) => SidLookup::Mapped(s.entry()),
            Some(_) => SidLookup::OutOfScope,
        }
    }

    /// Whether `key` is mapped.
    pub fn contains_key(&self, key: &SidKey) -> bool {
        self.lock().entries.contains_key(key)
    }

    /// Remove and return the entry for `key`, and forget its session in the
    /// subject registry, only when `expected` holds for the entry the key
    /// maps to now, under the one lock: a caller that looked the key up and
    /// then ended its session removes that mapping and not one a later login
    /// put in its place. Returns `None` when the key is unmapped or maps to
    /// something else; nothing moves then.
    pub fn remove_if(
        &self,
        key: &SidKey,
        expected: impl FnOnce(&SidEntry) -> bool,
    ) -> Option<SidEntry> {
        let mut state = self.lock();
        if !state.entries.get(key).is_some_and(|s| expected(&s.entry())) {
            return None;
        }
        let stored = state.remove(key)?;
        state.forget_subject(&key.0, &stored.user, &stored.session);
        Some(stored.entry())
    }

    /// Record that `session` was established for the local `user`, who logged
    /// in under `issuer` as the IdP subject `subject`, whether or not the
    /// login has a `sid` mapping. A `sub`-only logout reaches the session
    /// through [`subject_sessions`](Self::subject_sessions). `sid` is the one
    /// the login carried, `None` when it carried none or one too long to map;
    /// `tenant` is as for [`insert`](Self::insert).
    pub fn register_subject_session(
        &self,
        issuer: &str,
        subject: &str,
        sid: Option<&str>,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
    ) {
        self.lock()
            .register_subject(issuer, subject, sid, tenant, user, session);
    }

    /// Drop one session from the subject registry; returns whether it was
    /// there. Called once the session is known to have ended: its `sid`
    /// entries stay as those of a session that is gone, which is no session
    /// of the subject any more.
    pub fn forget_subject_session(
        &self,
        issuer: &str,
        user: &UserId,
        session: &SessionKey,
    ) -> bool {
        let mut state = self.lock();
        state.end_mappings(issuer, user, session);
        state.forget_subject(issuer, user, session)
    }

    /// Every session of the IdP subject `subject` under `issuer`, each with
    /// its local user, sorted: those in the subject registry and those of
    /// the `sid` entries that map to the same subject and issuer. Other
    /// issuers and other subjects are not included, and nothing is removed.
    /// A caller ends each session in the session registry first and then
    /// calls [`forget_subject_session`](Self::forget_subject_session) for it,
    /// so a session the registry could not end stays reachable for a retry.
    pub fn subject_sessions(&self, issuer: &str, subject: &str) -> Vec<(UserId, SessionKey)> {
        self.subject_sessions_in(issuer, subject, None)
    }

    /// [`subject_sessions`](Self::subject_sessions), only those recorded for
    /// `scope`: with `Some(tenant)` the sessions of other tenants, and those
    /// recorded without one, are left out.
    pub fn subject_sessions_in(
        &self,
        issuer: &str,
        subject: &str,
        scope: Option<&TenantId>,
    ) -> Vec<(UserId, SessionKey)> {
        self.subject_records_in(issuer, subject, scope)
            .into_iter()
            .map(|held| (held.user, held.session))
            .collect()
    }

    /// [`subject_sessions_in`](Self::subject_sessions_in), each session with
    /// the `sid` its login carried.
    pub fn subject_records_in(
        &self,
        issuer: &str,
        subject: &str,
        scope: Option<&TenantId>,
    ) -> Vec<SubjectSession> {
        let state = self.lock();
        let slot = (issuer.to_string(), subject.to_string());
        let registered = state.subjects.get(&slot).into_iter().flatten();
        let mut out: Vec<SubjectSession> = registered
            .filter_map(|(user, session)| {
                let held = state.subject_of.get(session)?;
                in_scope(held.tenant.as_ref(), scope).then(|| SubjectSession {
                    user: *user,
                    session: *session,
                    sid: held.sid.clone(),
                })
            })
            .collect();
        for sid in state.by_subject.get(&slot).into_iter().flatten() {
            if let Some(stored) = state
                .entries
                .get(&(issuer.to_string(), sid.clone()))
                .filter(|s| in_scope(s.tenant.as_ref(), scope))
                && !state.has_ended(stored.at, &(issuer.to_string(), sid.clone()))
                && !out
                    .iter()
                    .any(|held| (held.user, held.session) == (stored.user, stored.session))
            {
                out.push(SubjectSession {
                    user: stored.user,
                    session: stored.session,
                    sid: Some(sid.clone()),
                });
            }
        }
        out.sort_unstable();
        out
    }

    /// Up to `max` subject triples to check for liveness, rotated to the back
    /// of the sweep queue so repeated calls cover the whole registry. Items
    /// whose triple was forgotten are dropped on the way.
    pub fn sweep_subject_candidates(&self, max: usize) -> Vec<(String, UserId, SessionKey)> {
        let mut state = self.lock();
        let mut out: Vec<(String, UserId, SessionKey)> = Vec::new();
        let mut named: std::collections::HashSet<SessionKey> = std::collections::HashSet::new();
        for _ in 0..max.min(state.subject_order.len()) {
            let Some((iss, user, session)) = state.subject_order.pop_front() else {
                break;
            };
            let live = state
                .subject_of
                .get(&session)
                .is_some_and(|held| held.issuer == iss && held.user == user);
            // A triple forgotten and registered again leaves two items; the
            // second is dropped here, so it names the session once.
            if live && named.insert(session) {
                state.subject_order.push_back((iss.clone(), user, session));
                out.push((iss, user, session));
            }
        }
        out
    }

    /// Number of sessions in the subject registry.
    pub fn subject_len(&self) -> usize {
        self.lock().subject_of.len()
    }

    /// Remove every entry that maps to `session`, in the subject registry too;
    /// returns how many `sid` entries went.
    ///
    /// Costs the session's own entries, through an index; the rare path that
    /// unwinds one login calls it.
    pub fn remove_session(&self, session: &SessionKey) -> usize {
        let mut state = self.lock();
        let keys: Vec<SidKey> = state
            .keys_of_session
            .get(session)
            .map(|keys| keys.iter().cloned().collect())
            .unwrap_or_default();
        let removed = keys.iter().filter_map(|k| state.remove(k)).count();
        if let Some(held) = state.subject_of.get(session) {
            let (issuer, user) = (held.issuer.clone(), held.user);
            state.forget_subject(&issuer, &user, session);
        }
        removed
    }

    /// Up to `max` entries inserted or renewed before `cutoff`, oldest first,
    /// without those of a session known to have ended.
    /// Nothing is removed: which of their sessions have ended is for the
    /// session registry to say. The caller renews ([`renew`](Self::renew))
    /// each, or forgets its session
    /// ([`forget_subject_session`](Self::forget_subject_session)).
    pub fn mappings_before(&self, cutoff: Timestamp, max: usize) -> Vec<(SidKey, SidEntry)> {
        let state = self.lock();
        state
            .order
            .iter()
            .take_while(|(at, _)| *at < cutoff)
            .take(max)
            .filter_map(|(_, key)| Some((key.clone(), state.entries.get(key)?.entry())))
            .collect()
    }

    /// Stamp the entry for `key` with `at`, only if it still maps to
    /// `session`: the session is in use, so its mapping stays. Whether it was
    /// stamped; the entry of a session known to have ended is not.
    pub fn renew(&self, key: &SidKey, session: &SessionKey, at: Timestamp) -> bool {
        let mut guard = self.lock();
        let state = &mut *guard;
        let Some(stored) = state
            .entries
            .get_mut(key)
            .filter(|stored| stored.session == *session)
        else {
            return false;
        };
        let was = (stored.at, key.clone());
        if !state.order.remove(&was) {
            return false;
        }
        stored.at = at;
        state.order.insert((at, was.1));
        true
    }

    /// Remove up to `max` of the oldest entries whose session is not known to
    /// have ended.
    pub fn evict_oldest(&self, max: usize) -> Vec<(SidKey, SidEntry)> {
        self.lock().evict_front(max)
    }

    /// Note a logout at `at` under `keys`.
    pub(crate) fn note(&self, keys: &[NoteKey], at: Timestamp) {
        self.lock().notes.note(keys, at);
    }

    /// Whether a logout later than `after` is noted under one of `keys`.
    pub(crate) fn noted_after(&self, keys: &[NoteKey], after: Timestamp) -> bool {
        self.lock().notes.any_after(keys, after)
    }

    /// Number of mapped `sid`s, those of ended sessions included.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether nothing is mapped.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl std::fmt::Debug for SidMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SidMap")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
