//! The finish of a request whose future is dropped.

use super::Finish;
use crate::session::store::SessionStore;
use tracing::Instrument;

/// Runs the owed [`Finish`] in a task of its own when the request future is
/// dropped before the handler returned.
///
/// The task goes to the runtime the drop happens in, else to the one the
/// sessions were built in (held with the handles' shared state, and read
/// only here), so a future dropped off every runtime context (a server's
/// executor that drops it on a plain thread) is finished while that runtime
/// lives. With neither, nothing can run it: the request's writes are not
/// saved, and a registry entry it made stays until the registry's lifetime
/// of an entry passes.
pub(super) struct FinishGuard<S>
where
    S: SessionStore + Clone + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
{
    pub(super) finish: Option<Finish<S>>,
}

impl<S> FinishGuard<S>
where
    S: SessionStore + Clone + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
{
    pub(super) fn new(finish: Finish<S>) -> Self {
        Self {
            finish: Some(finish),
        }
    }
}

impl<S> Drop for FinishGuard<S>
where
    S: SessionStore + Clone + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
{
    fn drop(&mut self) {
        let Some(finish) = self.finish.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| finish.shared.runtime.clone())
        {
            Some(runtime) => {
                runtime.spawn(Box::pin(finish.run()).in_current_span());
            }
            None => tracing::error!(
                "a request was dropped outside every runtime; its session was not finalized: its \
                 writes are not saved, and a registry entry it made stays until the registry's \
                 lifetime of an entry passes"
            ),
        }
    }
}
