//! What a request knows of the registry entries of its session, and what
//! becomes of them once the session is written.
//!
//! The entry follows the row. The entry of the row the request loaded
//! belongs to whoever holds that row: the request disposes of it only when it
//! retired the row itself, or was asked to sign the session out. An entry the
//! request made under a key it minted is its own until the row stands under
//! that key. [`EntryLedger::settle`] is the one place that decides; no
//! handler removes or moves an entry on a guess of what the finish will do.

use std::pin::Pin;
use std::sync::Arc;

use super::lifecycle::{Entry, RowEntries, anchor_of, entries_left};
use crate::authn::ids::UserId;
use crate::metrics::MetricSinks;
use crate::session::data::SessionData;
use crate::session::id::SessionKey;
use crate::session::store::SessionRegistryHandle;

/// An entry this request asked the registry for.
#[derive(Debug, Clone, Copy)]
struct Own {
    entry: Entry,
    /// The registry answered that it holds the entry. Until then it may or
    /// may not.
    confirmed: bool,
}

/// What became of the row the request ran under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowFate {
    /// A row stands under this key, as the request left the session.
    Stands(SessionKey),
    /// The request retired the row, and none stands in its place.
    Retired,
    /// The row stands as it was stored: the request's changes are not in it.
    Kept,
    /// Another request moved, ended or holds the row.
    Elsewhere,
}

/// What a login left for the end of the finish. Dropped uncalled, it does its
/// work all the same, on a task.
pub(crate) type AfterFinish =
    Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// The entries of one request.
#[derive(Default)]
pub(crate) struct EntryLedger {
    /// The entries of the row the request loaded, when that was signed in: its
    /// own, and the one an impersonation stands on under its administrator.
    stored: RowEntries,
    own: Vec<Own>,
    /// The registry that holds them: the layer's, else that of the service
    /// that registered or rotated the session, or asked for its ending.
    registry: Option<Arc<dyn SessionRegistryHandle>>,
    /// The session was signed out on request (`AuthSession::clear`, a
    /// logout), and not because a login was refused: it ends wherever
    /// another request moved it.
    signed_out: bool,
    /// The keys the registry said sessions were under when this request ended
    /// their entries.
    ended: Vec<SessionKey>,
    /// The limit a login of this request is held to.
    limit: Option<Arc<SessionLimit>>,
    /// What waits until the session is written and its entries are settled.
    after_finish: Option<AfterFinish>,
}

/// How many sessions `user` may have, who signed in: those over the limit are
/// ended from the front of the registry's list, unused ones before the oldest
/// in use, once the login's row stands and not before ([`over`](Self::over)).
pub(crate) struct SessionLimit {
    pub(crate) user: UserId,
    pub(crate) max: usize,
    /// The entry the session had for this user before it signed in, which the
    /// new one replaces: it goes once that stands, and is not counted.
    pub(crate) replaced: Option<SessionKey>,
    /// For a sign-in that takes over the entry of a session the user had, and
    /// its place in the list, as an impersonation does: the sessions the user
    /// had as it began. `None` for one that takes the last place.
    pub(crate) stood_before: Option<Vec<SessionKey>>,
    /// Told of every session ended to make room.
    pub(crate) metrics: MetricSinks,
}

impl SessionLimit {
    /// The sessions of `held`, a user's as the registry lists them, that end
    /// for the sign-in under `login`; `None` when it is not among them.
    ///
    /// Every sign-in goes by the one order all of them read, the registry's,
    /// and counts what stands before it. One that took over an earlier
    /// session's place has others after it: it counts those the user had as it
    /// began, and leaves any that came since, which count it in their turn. It
    /// ends neither itself nor the newest of all. So of any number of sign-ins
    /// that finish at once the newest is left, whichever of them ends the
    /// others.
    pub(crate) fn over(&self, login: &SessionKey, held: &[SessionKey]) -> Option<Vec<SessionKey>> {
        let at = held.iter().position(|key| key == login)?;
        let (up_to_it, after) = held.split_at(at + 1);
        let stood = self.stood_before.as_deref().unwrap_or_default();
        let after = after.iter().filter(|key| stood.contains(key));
        let counted: Vec<&SessionKey> = up_to_it.iter().chain(after).collect();
        let excess = counted.len().saturating_sub(self.max);
        let newest = held.last();
        Some(
            counted
                .into_iter()
                .filter(|key| *key != login && Some(*key) != newest)
                .take(excess)
                .copied()
                .collect(),
        )
    }

    /// Whether the sessions registered after `login` fill the limit alone, in
    /// `held`, a user's sessions as the registry lists them: that login has
    /// lost to them. One that took over an earlier session's place opened no
    /// session, and never loses.
    pub(crate) fn filled_after(&self, login: &SessionKey, held: &[SessionKey]) -> bool {
        self.stood_before.is_none()
            && held.iter().rev().take_while(|key| *key != login).count() >= self.max
    }
}

impl EntryLedger {
    /// The ledger of a request that loaded a row whose entries are `stored`,
    /// under a layer that holds `registry`.
    pub(crate) fn of(stored: RowEntries, registry: Option<Arc<dyn SessionRegistryHandle>>) -> Self {
        Self {
            stored,
            registry,
            ..Self::default()
        }
    }

    pub(crate) fn registry(&self) -> Option<Arc<dyn SessionRegistryHandle>> {
        self.registry.clone()
    }

    /// Note the registry a service uses for the session. The layer's stays.
    pub(crate) fn note_registry(&mut self, registry: Option<Arc<dyn SessionRegistryHandle>>) {
        if self.registry.is_none() {
            self.registry = registry;
        }
    }

    /// Note an entry before the registry is asked for it, so that it is
    /// accounted for whatever becomes of the call.
    pub(crate) fn note(&mut self, entry: Entry) {
        self.drop_entry(&entry);
        self.own.push(Own {
            entry,
            confirmed: false,
        });
    }

    /// The registry answered that it holds `entry`.
    pub(crate) fn confirm(&mut self, entry: &Entry) {
        for own in &mut self.own {
            own.confirmed |= own.entry == *entry;
        }
    }

    /// The registry answered that it holds `entry` no more.
    pub(crate) fn drop_entry(&mut self, entry: &Entry) {
        self.own.retain(|own| own.entry != *entry);
        self.stored.remove(entry);
    }

    /// The registry moved the entry of `user` from `from` to `to` for this
    /// request.
    pub(crate) fn moved(&mut self, user: UserId, from: &SessionKey, to: SessionKey) {
        self.drop_entry(&(user, *from));
        self.note((user, to));
        self.confirm(&(user, to));
    }

    /// Leave the row, and so its entries, to another request.
    pub(crate) fn forget_stored(&mut self) {
        self.stored = RowEntries::default();
    }

    /// The session is signed out on request.
    pub(crate) fn sign_out(&mut self) {
        self.signed_out = true;
    }

    pub(crate) fn signed_out(&self) -> bool {
        self.signed_out
    }

    /// The registry ended an entry for this request, whose session was under
    /// `key`.
    pub(crate) fn ended_under(&mut self, key: SessionKey) {
        self.ended.push(key);
    }

    /// The keys of [`ended_under`](Self::ended_under).
    pub(crate) fn ended(&self) -> &[SessionKey] {
        &self.ended
    }

    /// Hold the login of this request to `limit`, once its row stands.
    pub(crate) fn hold_to(&mut self, limit: SessionLimit) {
        self.limit = Some(Arc::new(limit));
    }

    pub(crate) fn limit(&self) -> Option<Arc<SessionLimit>> {
        self.limit.clone()
    }

    /// The limit, taken out: for a sign-in with no finish to hold it, which
    /// does so itself once it stands.
    pub(crate) fn take_limit(&mut self) -> Option<Arc<SessionLimit>> {
        self.limit.take()
    }

    /// The sign-in of this request was given up with no finish to dispose of
    /// its entries: no entry it knows of is the session's any more. They stay
    /// noted, so that the next sign-in on the session ends any that is left.
    pub(crate) fn give_up(&mut self) {
        for entry in std::mem::take(&mut self.stored).iter() {
            self.note(entry);
        }
        for own in &mut self.own {
            own.confirmed = false;
        }
        self.limit = None;
    }

    /// The entries the registry did not confirm to this request.
    pub(crate) fn in_doubt(&self) -> Vec<Entry> {
        let doubtful = self.own.iter().filter(|own| !own.confirmed);
        doubtful.map(|own| own.entry).collect()
    }

    /// Leave `work` for the end of the finish.
    #[cfg(feature = "oauth")]
    pub(crate) fn after_finish(&mut self, work: AfterFinish) {
        self.after_finish = Some(work);
    }

    pub(crate) fn take_after_finish(&mut self) -> Option<AfterFinish> {
        self.after_finish.take()
    }

    /// The key the registry holds the session under for `user`: the last one
    /// it confirmed to this request, else that of the row.
    pub(crate) fn held_for(&self, user: &UserId) -> Option<SessionKey> {
        let confirmed = self.own.iter().rev().filter(|own| own.confirmed);
        confirmed
            .map(|own| own.entry)
            .chain(self.stored.iter())
            .find(|(holder, _)| holder == user)
            .map(|(_, key)| key)
    }

    /// The key the registry holds the session of `user` under, now that its
    /// row stands under `new`. An entry this request made there is the
    /// session's, and the one it had before goes; without one, that one is
    /// moved.
    pub(crate) fn held_beside(&self, user: &UserId, new: SessionKey) -> Option<SessionKey> {
        let made = self.own.iter().any(|own| own.entry == (*user, new));
        if made {
            return Some(new);
        }
        self.held_for(user)
    }

    /// The entries that are to stand now that the session, left as `left`,
    /// does under `new`: those of the people this request registered it for,
    /// which are pending in the registry until then. None when the request
    /// registered nothing.
    pub(crate) fn to_stand(&self, left: &SessionData, new: SessionKey) -> Vec<Entry> {
        entries_left(left, new)
            .iter()
            .filter(|(holder, _)| self.own.iter().any(|own| own.entry.0 == *holder))
            .collect()
    }

    /// The entries this request asked the registry for.
    pub(crate) fn made_here(&self) -> Vec<Entry> {
        self.own.iter().map(|own| own.entry).collect()
    }

    /// The administrator's own entry, when this request began the impersonation
    /// `left` is in: the settlement moves it to the one the impersonation stands
    /// on, so that every ending of the session it began on ends it too.
    pub(crate) fn began_on(&self, left: &SessionData) -> Option<Entry> {
        let anchor = anchor_of(left)?;
        if !self.own.iter().any(|own| own.entry == anchor) {
            return None;
        }
        let confirmed = self.own.iter().rev().filter(|own| own.confirmed);
        confirmed
            .map(|own| own.entry)
            .chain(self.stored.iter())
            .find(|entry| entry.0 == anchor.0 && *entry != anchor)
    }

    /// The entries of people other than `user`, whom the request signed in as
    /// `left`. The one an impersonation stands on, under its administrator, is
    /// the session's own, and so is the one it [`began_on`](Self::began_on).
    pub(crate) fn of_others(&self, user: &UserId, left: &SessionData) -> Vec<Entry> {
        let mut entries = self.all();
        let began_on = self.began_on(left);
        entries.retain(|entry @ (holder, key)| {
            holder != user && Some(*entry) != began_on && !entries_left(left, *key).contains(entry)
        });
        entries
    }

    /// Every entry the request knows of.
    pub(crate) fn all(&self) -> Vec<Entry> {
        let own = self.own.iter().map(|own| own.entry);
        own.chain(self.stored.iter()).collect()
    }

    /// The entries to remove, now that the row met `fate` and the request
    /// left the session as `left`. The entries of a session that stands are not
    /// among them, under its new key or under the one the registry is to move
    /// it from. Nor is the one an impersonation that stands
    /// [`began_on`](Self::began_on), which was moved: an ending by it would end
    /// the impersonation.
    pub(crate) fn settle(&self, fate: RowFate, left: &SessionData) -> Vec<Entry> {
        let stands = match (fate, left.auth_state.signed_in()) {
            (RowFate::Stands(key), Some(signed_in)) => {
                let held = self.held_beside(signed_in.user_id, key);
                entries_left(left, held.unwrap_or(key))
            }
            _ => RowEntries::default(),
        };
        let stored_goes = match fate {
            RowFate::Stands(_) | RowFate::Retired => true,
            RowFate::Kept => false,
            RowFate::Elsewhere => self.signed_out,
        };
        let moved = match fate {
            RowFate::Stands(_) => self.began_on(left),
            RowFate::Retired | RowFate::Kept | RowFate::Elsewhere => None,
        };
        let own = self.own.iter().map(|own| own.entry);
        own.chain(self.stored.iter().filter(|_| stored_goes))
            .filter(|entry| !stands.contains(entry) && Some(*entry) != moved)
            .collect()
    }
}

#[cfg(test)]
mod tests;
