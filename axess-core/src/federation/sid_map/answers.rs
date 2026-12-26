//! What the map answers: a mapping a login took over, what became of one put
//! back, what a `sid` maps to for a scope, and one session of a subject.

use super::{SidEntry, Stored};
use crate::authn::ids::{TenantId, UserId};
use crate::session::id::SessionKey;
use axess_clock::Timestamp;

/// What an [`insert`](super::SidMap::insert_displacing) took out of the map: a `sid`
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

impl From<DisplacedSid> for Stored {
    fn from(displaced: DisplacedSid) -> Self {
        Self {
            subject: displaced.subject,
            tenant: displaced.tenant,
            user: displaced.user,
            session: displaced.session,
            at: displaced.inserted_at,
        }
    }
}

/// What [`restore_if_vacant`](super::SidMap::restore_if_vacant) found for a mapping
/// that a refused login had displaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// The mapping is back, with its original insertion time.
    Restored,
    /// Another login has mapped the key since, and its mapping stays. The
    /// displaced session is now out of reach of every logout for its `sid`,
    /// so the caller ends it.
    Taken,
    /// The displaced session has left the subject registry: it has ended.
    /// The mapping is back all the same, as that of an ended session, since
    /// a `sid` that maps to nothing is taken for one about the whole subject.
    Gone,
}

/// What a `sid` maps to for one scope
/// ([`SidStore::look_up`](crate::federation::sid_store::SidStore::look_up)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidLookup {
    /// The `sid` maps to nothing.
    Unmapped,
    /// The `sid` maps to a session outside the scope: another tenant's, or
    /// one of a global provider. The scope may still have a login of the
    /// `sid`, whose own mapping expired or was evicted before.
    OutOfScope,
    /// The mapping, recorded for the scope.
    Mapped(SidEntry),
}

/// One session of an IdP subject
/// ([`SidStore::subject_sessions`](crate::federation::sid_store::SidStore::subject_sessions)).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SubjectSession {
    /// The local user.
    pub user: UserId,
    /// The session, by its key.
    pub session: SessionKey,
    /// The `sid` the login carried, kept past the `sid`'s own mapping.
    /// `None` when it carried none or one too long to record, and when its
    /// record does not say (one written before 0.22.0): a logout for a `sid`
    /// may then be about this session.
    pub sid: Option<String>,
}
