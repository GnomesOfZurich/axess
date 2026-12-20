//! The OIDC `sid` map: which local session a logout from the IdP ends.
//!
//! Populated by `complete_oauth_login` for every login whose ID token carries
//! a `sid`, read by the back-channel and front-channel logout handlers, which
//! drop a session's mappings once the session registry has ended it.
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
//!   the TIME each entry carries and not by arrival: after the clock steps
//!   back, an entry stamped before its predecessors still sorts to the front
//!   and ages out on schedule, instead of waiting behind a newer one.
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
//! The ordered set holds exactly one item per entry: an entry that is removed
//! or replaced takes its item with it, so the set is never larger than the
//! map.
//!
//! A last structure holds the sessions owed an end: a session whose mapping
//! the login path's store displaced ([`SidStore::insert_displacing`]) stays
//! owed, with the issuer and user to end it under, until the end is settled
//! or its mapping is put back. See
//! [`SidStore::owed_ends_before`](crate::federation::sid_store::SidStore::owed_ends_before).
//!
//! No registry call happens under the lock. Eviction returns what it removed
//! and the caller decides what to do with the sessions.
//!
//! [`SidStore::insert_displacing`]: crate::federation::sid_store::SidStore::insert_displacing

use crate::authn::ids::{TenantId, UserId};
use crate::session::id::SessionKey;
use axess_clock::Timestamp;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

/// Key of the `sid` map: `(issuer, sid)`.
///
/// The `sid` is per-issuer in OIDC: two providers can legitimately mint the
/// same `sid` for different sessions, so the issuer is part of the key.
/// Without it a malicious or buggy IdP could log out sessions established
/// through another provider with a colliding `sid`.
pub type SidKey = (String, String);

/// What a `sid` maps to: the local user, their session named by its
/// [`SessionKey`] (never by the id a cookie carries), and when the mapping
/// was inserted.
pub type SidEntry = (UserId, SessionKey, Timestamp);

/// What an [`insert`](SidMap::insert_displacing) took out of the map: a `sid`
/// mapping in full, so the caller can put it back if the login that displaced
/// it is refused.
#[derive(Debug, Clone)]
pub struct DisplacedSid {
    /// The IdP subject the displaced mapping belonged to.
    pub subject: String,
    /// The tenant the displaced mapping was recorded for, if any.
    pub tenant: Option<TenantId>,
    /// The local user of the displaced session.
    pub user: UserId,
    /// The displaced session, by its key.
    pub session: SessionKey,
    /// When the displaced mapping was inserted.
    pub inserted_at: Timestamp,
}

/// What [`restore_if_vacant`](SidMap::restore_if_vacant) found for a mapping
/// that a refused login had displaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// The mapping is back, with its original insertion time.
    Restored,
    /// Another login has mapped the key since, and its mapping stays. The
    /// displaced session is now out of reach of every logout for its `sid`,
    /// so the caller ends it.
    Taken,
    /// The displaced session has left the subject registry: it has ended,
    /// and a mapping for it would only accumulate.
    Gone,
}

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
    /// One item per entry, ordered by the entry's insertion time, oldest
    /// first (ties by key).
    order: BTreeSet<(Timestamp, SidKey)>,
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
            self.order.remove(&(old.at, key.clone()));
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
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
    ) {
        if let Some(held) = self.subject_of.get(&session) {
            if held.issuer == issuer
                && held.subject == subject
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
        self.order.remove(&(stored.at, key.clone()));
        self.unindex(&key.0, &stored.subject, &key.1);
        self.unlink_session(&stored.session, key);
        Some(stored)
    }

    /// Remove up to `max` entries from the front of the time order while
    /// `due` holds for the entry's insertion time. Each removal costs a
    /// logarithm of the map's size, and a call costs the entries it removes.
    fn evict_front(
        &mut self,
        max: usize,
        due: impl Fn(Timestamp) -> bool,
    ) -> Vec<(SidKey, SidEntry)> {
        let mut evicted = Vec::new();
        while evicted.len() < max {
            match self.order.first() {
                Some((at, _)) if due(*at) => {}
                _ => break,
            }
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
    /// again since ([`Taken`](RestoreOutcome::Taken): the newer mapping wins)
    /// or when the displaced session has left the subject registry
    /// ([`Gone`](RestoreOutcome::Gone)). A mapping put back is no longer
    /// owed an end.
    pub fn restore_if_vacant(&self, key: SidKey, displaced: DisplacedSid) -> RestoreOutcome {
        let mut state = self.lock();
        if state.entries.contains_key(&key) {
            return RestoreOutcome::Taken;
        }
        if !state.subject_of.contains_key(&displaced.session) {
            return RestoreOutcome::Gone;
        }
        state.settle_owed(&displaced.session);
        state.insert(
            key,
            Stored {
                subject: displaced.subject,
                tenant: displaced.tenant,
                user: displaced.user,
                session: displaced.session,
                at: displaced.inserted_at,
            },
        );
        RestoreOutcome::Restored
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
    /// through [`subject_sessions`](Self::subject_sessions). `tenant` is as
    /// for [`insert`](Self::insert).
    pub fn register_subject_session(
        &self,
        issuer: &str,
        subject: &str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
    ) {
        self.lock()
            .register_subject(issuer, subject, tenant, user, session);
    }

    /// Drop one session from the subject registry; returns whether it was
    /// there. Called once the session is known to have ended.
    pub fn forget_subject_session(
        &self,
        issuer: &str,
        user: &UserId,
        session: &SessionKey,
    ) -> bool {
        self.lock().forget_subject(issuer, user, session)
    }

    /// Every session of the IdP subject `subject` under `issuer`, each with
    /// its local user, sorted: those in the subject registry and those of
    /// the `sid` entries that map to the same subject and issuer. Other
    /// issuers and other subjects are not included, and nothing is removed.
    /// A caller ends each session in the session registry first and then
    /// calls [`remove_session`](Self::remove_session) for it, so a session
    /// the registry could not end stays reachable for a retry.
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
        let state = self.lock();
        let slot = (issuer.to_string(), subject.to_string());
        let mut out: Vec<(UserId, SessionKey)> = state
            .subjects
            .get(&slot)
            .map(|set| {
                set.iter()
                    .filter(|(_, session)| {
                        let tenant = state
                            .subject_of
                            .get(session)
                            .and_then(|s| s.tenant.as_ref());
                        in_scope(tenant, scope)
                    })
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        if let Some(sids) = state.by_subject.get(&slot) {
            for sid in sids {
                if let Some(stored) = state
                    .entries
                    .get(&(issuer.to_string(), sid.clone()))
                    .filter(|s| in_scope(s.tenant.as_ref(), scope))
                {
                    let pair = (stored.user, stored.session);
                    if !out.contains(&pair) {
                        out.push(pair);
                    }
                }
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

    /// Remove up to `max` entries inserted before `cutoff`, oldest first.
    pub fn evict_inserted_before(&self, cutoff: Timestamp, max: usize) -> Vec<(SidKey, SidEntry)> {
        self.lock().evict_front(max, |at| at < cutoff)
    }

    /// Remove up to `max` of the oldest entries.
    pub fn evict_oldest(&self, max: usize) -> Vec<(SidKey, SidEntry)> {
        self.lock().evict_front(max, |_| true)
    }

    /// Number of mapped `sid`s.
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
