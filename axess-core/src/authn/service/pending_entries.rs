//! What a sign-in owes before it stands, held so that a call dropped on the
//! way cannot leave it behind: the registry entries it registers and those its
//! session had, and, with no layer behind the session, the session itself.
//! Also the release of an entry that the registry did not end when it was
//! asked.
//!
//! A login registers its session and then writes its audit row and is held to
//! the session limit; a signup registers its session and then writes the
//! account and its audit row. An impersonation registers the anchor under the
//! administrator, then the new session under the target, and writes its audit
//! row after both. Every refusal on the way ends what was registered; but the
//! caller can drop the future at any of those awaits (a client that hangs up,
//! a timeout), and nothing after the drop runs. An entry left registered
//! counts against the user's sessions until the registry's lifetime of an
//! entry passes without a request using it, or until the user's sessions are
//! ended; and a target session registered without its audit row is an
//! impersonation nobody can see.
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
//! entry passes or the user's sessions are ended.
//!
//! Behind a session layer the layer's ledger ends the same entries at the
//! finish of the request, which also leaves a guest in the session. A login and
//! a signup leave them to it; a dropped impersonation there is accounted for
//! twice, and ending an entry that is gone does nothing. With no layer the
//! holder does what that finish would: the session is a guest's as soon as the
//! call is dropped, and the one the sign-in began on, a step-up's among them,
//! has ended.

use super::AuthnService;
use crate::authn::ids::UserId;
use crate::authn::store::{FactorStore, IdentityStore};
use crate::session::extractor::AuthSession;
use crate::session::id::SessionKey;
use crate::session::layer::handle::{SessionInner, SettledBy};
use crate::session::layer::lifecycle::{ended_record, record_ending};
use crate::session::store::SessionRegistryHandle;
use crate::session::{LayerSessionEnded, SessionEndAudit, SessionEndReason};
use std::sync::Arc;
use std::time::Duration;

/// How many times an entry is asked to end again after an ending the
/// registry did not confirm.
const RETRIES: u32 = 5;

/// The pause before the first of those; each later pause is twice the one
/// before, so the last ask comes some 15 seconds after the first failure.
const FIRST_PAUSE: Duration = Duration::from_millis(500);

/// What is owed an end unless the sign-in settles it.
pub(super) struct PendingEntries {
    registry: Option<Arc<dyn SessionRegistryHandle>>,
    owed: Vec<(UserId, SessionKey)>,
    /// Entries a refusal could not end, ended again in the background.
    retried: Vec<(UserId, SessionKey)>,
    /// The session the sign-in runs on, when no layer stands behind it.
    unfinished: Option<Unfinished>,
    settled: bool,
    /// The runtime the holder was built in, if any: where a drop outside
    /// every runtime spawns the endings.
    runtime: Option<tokio::runtime::Handle>,
}

/// A session no layer stands behind, while a sign-in runs on it.
struct Unfinished {
    session: AuthSession,
    /// The key the sign-in minted. A session under another one has gone on
    /// without it.
    key: SessionKey,
    /// The ending of the session the sign-in began on, when that was the same
    /// person's.
    before: Option<LayerSessionEnded>,
    audit: Arc<dyn SessionEndAudit>,
}

/// The endings of an [`Unfinished`] session that are still to be recorded.
type Endings = [Option<LayerSessionEnded>; 2];

impl Unfinished {
    /// Leave a guest in `inner`, the session, and answer the endings to record.
    fn give_up(&mut self, inner: &mut SessionInner) -> Endings {
        if *inner.session.key() != self.key {
            return [None, None];
        }
        inner.give_up_sign_in(self.before.take())
    }

    /// [`give_up`](Self::give_up) at once, so that whoever dropped the call
    /// finds a guest; `None` while somebody else holds the session.
    fn give_up_now(&mut self) -> Option<Endings> {
        let session = self.session.clone();
        let mut inner = session.handle().0.try_write().ok()?;
        Some(self.give_up(&mut inner))
    }

    /// Record the endings; `given_up` are those of a session that was given up
    /// already, and `None` has it given up first.
    async fn record(mut self, given_up: Option<Endings>) {
        let endings = match given_up {
            Some(endings) => endings,
            None => {
                let session = self.session.clone();
                let mut inner = session.handle().0.write().await;
                self.give_up(&mut inner)
            }
        };
        for ending in &endings {
            record_ending(&*self.audit, ending.as_ref()).await;
        }
    }
}

impl PendingEntries {
    /// A holder with nothing owed. Without a registry nothing is registered
    /// and no entry is ever ended.
    pub(super) fn new(registry: Option<Arc<dyn SessionRegistryHandle>>) -> Self {
        Self {
            registry,
            owed: Vec::new(),
            retried: Vec::new(),
            unfinished: None,
            settled: false,
            runtime: tokio::runtime::Handle::try_current().ok(),
        }
    }

    /// Owe the end of `session` under `user`; called before its registration
    /// is asked for, so a drop while the registry answers is covered.
    pub(super) fn owe(&mut self, user: UserId, session: SessionKey) {
        let entry = (user, session);
        if !self.owed.contains(&entry) {
            self.owed.push(entry);
        }
    }

    /// Owe `session` itself, which no layer stands behind and a sign-in has
    /// just changed, with every entry it has. `before` is the ending of the
    /// session the sign-in began on, for `audit` to be told of with that of
    /// the sign-in.
    pub(super) async fn owe_session(
        &mut self,
        session: &AuthSession,
        before: Option<LayerSessionEnded>,
        audit: Arc<dyn SessionEndAudit>,
    ) {
        for (user, key) in session.entries(|known| known.all()).await {
            self.owe(user, key);
        }
        self.unfinished = Some(Unfinished {
            session: session.clone(),
            key: session.session_key().await,
            before,
            audit,
        });
    }

    /// The registry did not confirm the end of `session` under `user`, which
    /// a refusal asked for: ask again in the background once the holder is
    /// settled or dropped.
    pub(super) fn release_later(&mut self, user: UserId, session: SessionKey) {
        self.retried.push((user, session));
    }

    /// The call accounted for every owed entry: it stood, or its refusal
    /// ended them or left them to [`release_later`](Self::release_later).
    pub(super) fn settle(&mut self) {
        self.settled = true;
    }
}

impl Drop for PendingEntries {
    fn drop(&mut self) {
        let mut ending = std::mem::take(&mut self.retried);
        let mut unfinished = None;
        if !self.settled {
            ending.append(&mut self.owed);
            unfinished = self.unfinished.take().map(|mut unfinished| {
                let given_up = unfinished.give_up_now();
                (unfinished, given_up)
            });
        }
        let registry = self.registry.take();
        if unfinished.is_none() && (ending.is_empty() || registry.is_none()) {
            return;
        }
        match tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime.clone())
        {
            Some(runtime) => {
                if !self.settled {
                    tracing::warn!(
                        entries = ending.len(),
                        "a sign-in was dropped before it stood; ending what it registered"
                    );
                }
                let entries = async move {
                    if let Some(registry) = registry {
                        end_entries(registry, ending).await;
                    }
                };
                let session = async move {
                    if let Some((unfinished, given_up)) = unfinished {
                        unfinished.record(given_up).await;
                    }
                };
                runtime.spawn(async move { tokio::join!(entries, session) });
            }
            None => tracing::error!(
                entries = ending.len(),
                "a sign-in's entries were left outside a runtime; they stay until the \
                 registry's lifetime of an entry passes or the user's sessions are ended"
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
                    "the registry did not end a sign-in's entry after every retry; it stays \
                     until the registry's lifetime of an entry passes or the user's \
                     sessions are ended"
                );
                break;
            }
            tracing::warn!(error = %e, "the registry did not end a sign-in's entry; retrying");
            tokio::time::sleep(pause).await;
            pause = pause.saturating_mul(2);
            retries += 1;
        }
    }
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The holder of what a login or a signup owes that has just signed `user`
    /// in on `session` and registered nothing yet: the session, the entry it
    /// is to register and any the session had. `None` behind a layer, whose
    /// finish ends them. Boxed, so that a login behind a layer carries no room
    /// for it.
    ///
    /// Entries that an earlier sign-in on the session was given up with end
    /// first: one still registered would be counted against the user's other
    /// sessions under a limit.
    pub(super) async fn owe_login(
        &self,
        session: &AuthSession,
        user: &UserId,
    ) -> Option<Box<PendingEntries>> {
        if session.settled_by().await != SettledBy::Service {
            return None;
        }
        let key = session.session_key().await;
        let before = match session.held_for(user).await {
            Some(held) if held != key => {
                let inner = session.handle().0.read().await;
                ended_record(&inner.data, held, SessionEndReason::RotationFailed)
            }
            _ => None,
        };
        let mut owed = Box::new(PendingEntries::new(self.inner.registry.clone()));
        owed.owe(*user, key);
        owed.owe_session(session, before, self.session_end_audit())
            .await;
        if let Some(registry) = &self.inner.registry {
            for entry in session.entries(|known| known.in_doubt()).await {
                let during = "signing in after a sign-in that was given up";
                self.end_entry(registry.as_ref(), session, entry, during)
                    .await;
            }
        }
        Some(owed)
    }
}

#[cfg(test)]
mod tests;
