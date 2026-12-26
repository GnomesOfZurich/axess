//! A provider change between its swap and its audit row.

use super::audited::{ChangeRow, RowOutcome, SHED};
use super::install::{Previous, Swapped};
use super::{ProviderChangeKind, ProviderKey, ProviderReloadError};
use crate::authn::factor::FactorKind;
use crate::authn::service::{AuthnService, RequestAuthnService};
use crate::authn::store::{AuditOutcome, FactorStore, IdentityStore};
use tokio::sync::OwnedMutexGuard;

const TARGET: &str = "axess::authn::provider_reload";

/// The right to change a provider, one change of a service at a time.
pub(super) struct Turn(OwnedMutexGuard<()>);

/// A change that is in force and has no audit row yet. It holds the turn, and
/// dropping it puts back what the slot held: a caller that gives up while
/// the row is written, as a request does whose client disconnects, leaves no
/// change that nobody can account for.
///
/// An undo writes a failure row of its own, once the row of the change was
/// asked for: the store may have written that one without confirming it.
pub(super) struct Unrecorded<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    service: AuthnService<I, F>,
    /// The label of the provider's key, for the log line of an undo.
    provider: String,
    kind: ProviderChangeKind,
    previous: Option<Previous>,
    turn: Option<Turn>,
    /// What the row that was asked for names, and whose request asks.
    asked: Option<(RequestAuthnService<I, F>, ChangeRow)>,
}

impl<I, F> Unrecorded<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The factor the row of a removal names.
    pub(super) fn removed_factor(&self) -> Option<FactorKind> {
        self.previous.as_ref().map(Previous::removed_factor)
    }

    /// Let the change stand once `request` has written its row, and undo it
    /// otherwise: when the store fails, when it does not answer within the
    /// validation deadline, when it sheds the row of a change an administrator
    /// made, or when the caller goes away first. No other change is made until
    /// then. The caller logs the reason it is given.
    pub(super) async fn recorded(
        mut self,
        request: RequestAuthnService<I, F>,
        row: ChangeRow,
    ) -> Result<ProviderChangeKind, String> {
        let now = request.inner.clock.now();
        self.asked = Some((request.clone(), row.clone()));
        let written = request
            .record_provider_change(&row, RowOutcome::Made, now)
            .await
            .and_then(|outcome| match outcome {
                AuditOutcome::Shed if row.needs_a_row() => Err(SHED.to_owned()),
                AuditOutcome::Shed | AuditOutcome::Recorded => Ok(()),
            });
        match written {
            Ok(()) => {
                // Counted while the turn is held, as the swap that it is.
                let replaced = self.previous.take();
                #[cfg(feature = "fido2")]
                if let Some(replaced) = &replaced {
                    self.service.note_id_change(replaced);
                }
                drop(replaced);
                Ok(self.kind)
            }
            Err(reason) => {
                self.put_back();
                Err(reason)
            }
        }
    }

    /// Put back what the slot held, unless the change was settled, and write a
    /// row that says so in a task of its own: the caller may be gone or have
    /// waited its time. The row's time is taken with the turn still held, so
    /// no later change has an earlier one.
    fn put_back(&mut self) -> bool {
        let Some(previous) = self.previous.take() else {
            return false;
        };
        self.service.undo(previous);
        let at = self.service.inner.clock.now();
        self.turn = None;
        let runtime = tokio::runtime::Handle::try_current();
        if let (Some((request, row)), Ok(runtime)) = (self.asked.take(), runtime) {
            runtime.spawn(async move {
                let undone = request.record_provider_change(&row, RowOutcome::Undone, at);
                if let Err(reason) = undone.await {
                    tracing::error!(
                        target: TARGET,
                        provider = %crate::authn::service::log_text::logged_request_text(&row.key.label()),
                        error = %reason,
                        "the undo of a provider change could not be recorded",
                    );
                }
            });
        }
        true
    }
}

impl<I, F> Drop for Unrecorded<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    fn drop(&mut self) {
        if self.put_back() {
            // Nobody is left to answer.
            tracing::warn!(
                target: TARGET,
                provider = %crate::authn::service::log_text::logged_request_text(&self.provider),
                "a provider change was undone: its caller went away before the audit row was written"
            );
        }
        // The turn passes on once the slot holds what it is to hold.
        if let Some(Turn(held)) = self.turn.take() {
            drop(held);
        }
    }
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Wait for the change before this one to be recorded or undone.
    pub(super) async fn turn(&self) -> Turn {
        let turn = self.inner.provider_reload.turn.clone();
        Turn(turn.lock_owned().await)
    }

    /// What a swap made under `turn` did, held until its row is written.
    pub(super) fn unrecorded(
        &self,
        turn: Turn,
        key: &ProviderKey,
        swapped: Result<Swapped, ProviderReloadError>,
    ) -> Result<Unrecorded<I, F>, ProviderReloadError> {
        swapped.map(|swapped| Unrecorded {
            service: self.clone(),
            provider: key.label(),
            kind: swapped.kind,
            previous: Some(swapped.previous),
            turn: Some(turn),
            asked: None,
        })
    }
}
