//! The session ends the OAuth logins of one service still owe, counted while
//! they run so a graceful shutdown can wait for them.
//!
//! A login that displaces a `sid` mapping, or ages one out, owes the session
//! behind it an end, and ends it on a task of its own so that a cancelled
//! caller does not abort the invalidations it started (see the login's
//! `pending_ends`). A runtime that stops drops such a task unrun, and the
//! end with it. [`AuthnService::drain_owed_ends`] is the wait between the
//! server's stop and the runtime's.
//!
//! An end the process dies before doing is not lost when the `sid` store
//! outlives the process: the store keeps the session owed an end until the
//! end is done, and a login after the restart ends it (see
//! [`SidStore::owed_ends_before`](crate::federation::sid_store::SidStore::owed_ends_before)).

use crate::authn::service::AuthnService;
use crate::authn::store::{FactorStore, IdentityStore};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// The tasks that end what OAuth logins owe, counted while they run. Clones
/// share one count.
#[derive(Clone, Default)]
pub(crate) struct OwedEnds {
    state: Arc<State>,
}

#[derive(Default)]
struct State {
    running: AtomicUsize,
    idle: Notify,
}

/// One place in the count, of a running task or of an end that waits for the
/// finish of its request, given back when the task ends or is dropped unrun.
pub(crate) struct Running(Arc<State>);

impl Drop for Running {
    fn drop(&mut self) {
        if self.0.running.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

impl OwedEnds {
    /// Run `task` on the current runtime, counted until it ends.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime, as `tokio::spawn` does.
    pub(crate) fn spawn<F>(&self, task: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.spawn_on(&tokio::runtime::Handle::current(), task)
    }

    /// A place in the count for an end that is owed and not yet begun.
    pub(crate) fn hold(&self) -> Running {
        self.state.running.fetch_add(1, Ordering::SeqCst);
        Running(Arc::clone(&self.state))
    }

    /// Run `task` on `runtime`, counted until it ends or is dropped unrun.
    pub(crate) fn spawn_on<F>(
        &self,
        runtime: &tokio::runtime::Handle,
        task: F,
    ) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let running = self.hold();
        runtime.spawn(async move {
            let output = task.await;
            drop(running);
            output
        })
    }

    /// How many are running.
    pub(crate) fn running(&self) -> usize {
        self.state.running.load(Ordering::SeqCst)
    }

    /// Return once none is running.
    async fn idle(&self) {
        loop {
            let mut idle = std::pin::pin!(self.state.idle.notified());
            idle.as_mut().enable();
            if self.running() == 0 {
                return;
            }
            idle.await;
        }
    }
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Wait, up to `timeout`, for the session ends the OAuth logins of this
    /// service still owe.
    ///
    /// A login that displaces another session's `sid` mapping, or ages a
    /// mapping out of the in-process map, ends the session behind it on a
    /// task of its own, which a stopping runtime drops unrun. Call this in a
    /// graceful shutdown, after the server has stopped taking requests and
    /// before the runtime is dropped, so those ends are done (see
    /// `OPERATIONS.md`, "Graceful shutdown").
    ///
    /// Returns how many of the ends were still running, or waiting for the
    /// finish of their request, when `timeout` passed: `0` when every one had
    /// finished. An end left
    /// unfinished is not forgotten when the `sid` store outlives the process
    /// (`ValkeySidStore`): the store keeps the session owed, and a login
    /// after the restart ends it. With the in-process map it is lost with
    /// the process.
    pub async fn drain_owed_ends(&self, timeout: Duration) -> usize {
        let owed = &self.inner.owed_ends;
        if tokio::time::timeout(timeout, owed.idle()).await.is_err() {
            tracing::warn!(
                running = owed.running(),
                "draining the session ends OAuth logins owe timed out"
            );
        }
        owed.running()
    }
}

#[cfg(test)]
mod tests;
