//! What a sid store keeps of a logout token beyond the sessions it ended:
//! whom the token named and when, for a login the provider vouched for just
//! before it and that has no session yet.
//!
//! A note is a digest of the names and the time of the logout, so its size
//! does not depend on what a token carries.

use std::collections::{BTreeSet, HashMap};

use axess_clock::{SignedDuration, Timestamp};
use sha2::{Digest, Sha256};

use crate::authn::ids::TenantId;

/// How long a note is kept. A login that waits longer between its callback
/// and its completion is refused, whether the provider ended it or not.
pub(crate) const RETENTION: SignedDuration = SignedDuration::hours(1);

/// The digest a note is kept under.
pub(crate) type NoteKey = [u8; 32];

/// How a token names its sessions.
#[derive(Clone, Copy)]
enum Named {
    /// The one session of this `sid`.
    Sid = 1,
    /// Every session of this `sub`: the token carries no `sid`.
    Subject = 2,
    /// The subject of a token that carries a `sid` as well. Only a login
    /// without a `sid` is measured against it: another says which of the
    /// subject's sessions it is.
    SubjectBesideSid = 3,
}

fn key(named: Named, tenant: Option<&TenantId>, issuer: &str, value: &str) -> NoteKey {
    let tenant = tenant.map(ToString::to_string).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update([named as u8]);
    for part in [tenant.as_str(), issuer, value] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hasher.finalize().into()
}

/// The keys to note a logout under: the token's `sid` and `sub`, verified by
/// a provider of `scope`.
pub(crate) fn keys_of_logout(
    issuer: &str,
    sid: Option<&str>,
    subject: Option<&str>,
    scope: Option<&TenantId>,
) -> Vec<NoteKey> {
    let beside = match sid {
        Some(_) => Named::SubjectBesideSid,
        None => Named::Subject,
    };
    sid.map(|sid| key(Named::Sid, scope, issuer, sid))
        .into_iter()
        .chain(subject.map(|subject| key(beside, scope, issuer, subject)))
        .collect()
}

/// The keys under which a logout that names this login may be noted. A
/// logout a tenant's provider verified names that tenant's logins alone; one
/// of a global provider names every login.
pub(crate) fn keys_of_login(
    issuer: &str,
    sid: Option<&str>,
    subject: &str,
    tenant: Option<&TenantId>,
) -> Vec<NoteKey> {
    let own = match sid {
        Some(sid) => (Named::Sid, sid),
        None => (Named::SubjectBesideSid, subject),
    };
    let scopes = [None, tenant];
    let scopes = if tenant.is_some() {
        &scopes[..]
    } else {
        &scopes[..1]
    };
    scopes
        .iter()
        .flat_map(|scope| {
            [
                key(Named::Subject, *scope, issuer, subject),
                key(own.0, *scope, issuer, own.1),
            ]
        })
        .collect()
}

/// The notes of one process.
#[derive(Default)]
pub(crate) struct Notes {
    /// The latest logout noted under each key.
    at: HashMap<NoteKey, Timestamp>,
    /// One item per note, oldest first.
    order: BTreeSet<(Timestamp, NoteKey)>,
}

impl Notes {
    /// Note a logout at `at` under `keys`, and drop the notes that are past
    /// their retention by then.
    pub(crate) fn note(&mut self, keys: &[NoteKey], at: Timestamp) {
        let cutoff = at.checked_sub(RETENTION).unwrap_or(Timestamp::MIN);
        while let Some(&(oldest, key)) = self.order.first() {
            if oldest >= cutoff {
                break;
            }
            self.order.remove(&(oldest, key));
            self.at.remove(&key);
        }
        for key in keys {
            let earlier = self.at.get(key).copied();
            if earlier.is_some_and(|earlier| earlier >= at) {
                continue;
            }
            if let Some(earlier) = earlier {
                self.order.remove(&(earlier, *key));
            }
            self.at.insert(*key, at);
            self.order.insert((at, *key));
        }
    }

    /// Whether a logout later than `after` is noted under one of `keys`.
    pub(crate) fn any_after(&self, keys: &[NoteKey], after: Timestamp) -> bool {
        keys.iter()
            .any(|key| self.at.get(key).is_some_and(|at| *at > after))
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        assert_eq!(self.at.len(), self.order.len(), "one item per note");
        self.at.len()
    }
}

#[cfg(test)]
mod tests;
