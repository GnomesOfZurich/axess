//! The session a request named and no store could be asked about.

use crate::authn::ids::UserId;
use crate::session::id::SessionKey;

/// The session a client's cookie names, on a request for which the session
/// store, the session registry or the judge of its device key's proof did not
/// answer
/// ([`ReadOnlySession::is_unverified`](crate::session::ReadOnlySession::is_unverified)).
///
/// A sign-out hands it back in
/// [`AuthnError::SessionNotEnded`](crate::authn::AuthnError::SessionNotEnded).
/// Keep both parts, in a queue or a table, and end the session with
/// [`end_unchecked_session`](crate::authn::service::RequestAuthnService::end_unchecked_session)
/// once the stores answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UncheckedSession {
    /// The key the session was stored under when the request arrived.
    pub key: SessionKey,
    /// The user its row names, when the row was read (the registry was what
    /// did not answer); `None` when the session store did not answer. The
    /// row was not checked against the registry, so this says whose session
    /// to end and never who the request is from.
    pub user: Option<UserId>,
}
