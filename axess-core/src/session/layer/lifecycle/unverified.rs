//! The finish of a request whose session could not be checked.

use super::FinalizeOutcome;
use crate::session::layer::entries::RowFate;
use crate::session::layer::handle::{SessionHandle, SessionInner};
use crate::session::layer::held::HeldData;

/// Leave the session a request could not check as it was: no row is written
/// or removed, no id is minted for the client, and the response sets no
/// session cookie, whatever the handler did.
///
/// The guest the request ran under stood in for a session that may be alive.
/// Stored, it would replace that session in the client's cookie, and one
/// failed read would sign the person out for good. What the handler wrote is
/// dropped, with a line that says so: a handler that must not lose it
/// requires the write
/// ([`AuthSession::must_persist`](crate::session::extractor::AuthSession::must_persist))
/// and is answered 503.
pub(super) fn leave_unverified(
    handle: &SessionHandle,
    guard: &mut SessionInner,
) -> FinalizeOutcome {
    if guard.modified || guard.regenerate || guard.needs_persist {
        tracing::warn!(
            target: "axess::session",
            session = %guard.client_key().prefix(),
            changed = guard.modified || guard.regenerate,
            "nothing of this request's session is stored: the session its cookie names could not \
             be checked, and stays as it was"
        );
    }
    // Someone the request signed in may have an entry in the registry, for a
    // session that will never exist. The ledger is told of it, also when the
    // handler registered it itself, and the finish removes it with the other
    // entries this request made.
    let signed_in = guard.data.auth_state.signed_in();
    if let Some(user) = signed_in.map(|signed_in| *signed_in.user_id) {
        let entry = (user, guard.registered_key());
        guard.entries.note(entry);
    }
    // A guest's from here: what the finish does after the write finds nobody
    // signed in.
    guard.data = HeldData::default();
    handle.note_left_unverified();
    FinalizeOutcome {
        session: guard.session,
        session_changed: false,
        rotation: None,
        row: RowFate::Elsewhere,
    }
}
