//! The registry entries an impersonation registers before it stands, held so
//! that a call dropped on the way cannot leave them behind, and the release
//! of an entry that the registry did not end when it was asked.
//!
//! An impersonation registers the anchor under the administrator and then
//! the new session under the target, and writes its audit row after both.
//! Every refusal on the way ends what was registered; but the caller can
//! drop the future at any of those awaits (a client that hangs up, a
//! timeout), and nothing after the drop runs. An anchor left registered
//! counts against the administrator's sessions until the registry's
//! lifetime of an entry passes without a request using it, or until the
//! administrator's sessions are ended; and a target session registered
//! without its audit row is an impersonation nobody can see.
//!
//! [`PendingEntries`] owes the end of each entry from just before its
//! registration is asked for. [`settle`](PendingEntries::settle) says the
//! call accounted for them itself (it stood, or a refusal ended them); a
//! holder dropped unsettled ends every owed entry on a spawned task, which
//! outlives the cancelled caller. A refusal whose release of the anchor the
//! registry did not confirm hands the anchor to
//! [`release_later`](PendingEntries::release_later): the settled holder ends
//! it on the same kind of task, asking again a bounded number of times.
//!
//! The task is spawned on the runtime the drop runs in, or, for a holder
//! dropped on a thread outside any runtime, on the runtime it was built in,
//! while that one still runs. A runtime that is shutting down cancels the
//! task unrun; the entries then stay until the registry's lifetime of an
//! entry passes or the administrator's sessions are ended.

use crate::authn::ids::UserId;
use crate::session::id::SessionKey;
use crate::session::store::SessionRegistryHandle;
use std::sync::Arc;
use std::time::Duration;

/// How many times an entry is asked to end again after an ending the
/// registry did not confirm.
const RETRIES: u32 = 5;

/// The pause before the first of those; each later pause is twice the one
/// before, so the last ask comes some 15 seconds after the first failure.
const FIRST_PAUSE: Duration = Duration::from_millis(500);

/// Registry entries owed an end unless the impersonation settles them.
pub(super) struct PendingEntries {
    registry: Option<Arc<dyn SessionRegistryHandle>>,
    owed: Vec<(UserId, SessionKey)>,
    /// Entries a refusal could not end, ended again in the background.
    retried: Vec<(UserId, SessionKey)>,
    settled: bool,
    /// The runtime the holder was built in, if any: where a drop outside
    /// every runtime spawns the endings.
    runtime: Option<tokio::runtime::Handle>,
}

impl PendingEntries {
    /// A holder with nothing owed. Without a registry nothing is registered
    /// and nothing is ever owed.
    pub(super) fn new(registry: Option<Arc<dyn SessionRegistryHandle>>) -> Self {
        Self {
            registry,
            owed: Vec::new(),
            retried: Vec::new(),
            settled: false,
            runtime: tokio::runtime::Handle::try_current().ok(),
        }
    }

    /// Owe the end of `session` under `user`; called before its registration
    /// is asked for, so a drop while the registry answers is covered.
    pub(super) fn owe(&mut self, user: UserId, session: SessionKey) {
        self.owed.push((user, session));
    }

    /// The registry did not confirm the end of `session` under `user`, which
    /// a refusal asked for: ask again in the background once the holder is
    /// settled or dropped.
    pub(super) fn release_later(&mut self, user: UserId, session: SessionKey) {
        self.retried.push((user, session));
    }

    /// The call accounted for every owed entry: it stood, or its refusal
    /// ended them or left them to [`release_later`](Self::release_later).
    pub(super) fn settle(mut self) {
        self.settled = true;
    }
}

impl Drop for PendingEntries {
    fn drop(&mut self) {
        let mut ending = std::mem::take(&mut self.retried);
        if !self.settled {
            ending.extend(std::mem::take(&mut self.owed));
        }
        if ending.is_empty() {
            return;
        }
        let Some(registry) = self.registry.clone() else {
            return;
        };
        match tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime.clone())
        {
            Some(runtime) => {
                if !self.settled {
                    tracing::warn!(
                        entries = ending.len(),
                        "an impersonation was dropped before it stood; ending what it registered"
                    );
                }
                runtime.spawn(end_entries(registry, ending));
            }
            None => tracing::error!(
                entries = ending.len(),
                "an impersonation's entries were left outside a runtime; they stay until the \
                 registry's lifetime of an entry passes or the administrator's sessions are ended"
            ),
        }
    }
}

/// End each entry, asking again after a pause when the registry does not
/// confirm it, [`RETRIES`] times at most.
async fn end_entries(registry: Arc<dyn SessionRegistryHandle>, entries: Vec<(UserId, SessionKey)>) {
    for (user, session) in entries {
        let mut pause = FIRST_PAUSE;
        let mut retries = 0;
        while let Err(e) = registry.invalidate_session(&user, &session).await {
            if retries == RETRIES {
                tracing::error!(
                    error = %e,
                    "the registry did not end an impersonation's entry after every retry; it \
                     stays until the registry's lifetime of an entry passes or the \
                     administrator's sessions are ended"
                );
                break;
            }
            tracing::warn!(error = %e, "the registry did not end an impersonation's entry; retrying");
            tokio::time::sleep(pause).await;
            pause = pause.saturating_mul(2);
            retries += 1;
        }
    }
}

#[cfg(test)]
mod tests;
