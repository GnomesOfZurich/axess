//! The connection opened again by the watchers that wait for one: after a
//! setup that failed or a loss, at an interval that grows with each failure,
//! and by one watcher at a time.

use fred::prelude::*;
use std::sync::Arc;

use super::{
    SharedSubscriber, answers_ping, connection_name, name_connection, subscribe_and_probe,
};

/// Spacing of reconnection attempts after failures: it doubles from the
/// first interval up to the last.
pub(super) const BACKOFF_FIRST_SECS: u64 = 1;
pub(super) const BACKOFF_MAX_SECS: u64 = 30;

/// Failure backoff, measured on the monotonic clock: the spacing is an
/// amount of time to wait, and the wall clock (the registry's injected
/// clock) can be stepped or frozen without the next attempt ever being due.
#[derive(Default, Debug, Clone, Copy)]
pub(super) struct Backoff {
    failures: u32,
    retry_at: Option<tokio::time::Instant>,
}

impl Backoff {
    /// Record a failed attempt now and set the earliest next attempt.
    pub(super) fn failed(&mut self) {
        self.failures = self.failures.saturating_add(1);
        let shift = self.failures.saturating_sub(1).min(16);
        let secs = (BACKOFF_FIRST_SECS << shift).min(BACKOFF_MAX_SECS);
        self.retry_at = Some(tokio::time::Instant::now() + std::time::Duration::from_secs(secs));
    }

    /// Whether an attempt may be made now.
    pub(super) fn ready(&self) -> bool {
        self.retry_at
            .is_none_or(|until| tokio::time::Instant::now() >= until)
    }

    /// How long to wait before the next attempt: until it may be made, and
    /// the first interval at least, which is what a client that reconnects by
    /// itself has for it.
    fn pause(&self) -> std::time::Duration {
        self.retry_at
            .map(|at| at.saturating_duration_since(tokio::time::Instant::now()))
            .unwrap_or_default()
            .max(FIRST)
    }
}

/// The shortest pause between two attempts.
const FIRST: std::time::Duration = std::time::Duration::from_secs(BACKOFF_FIRST_SECS);

impl SharedSubscriber {
    /// Open the connection again whenever it is lost or could not be set up,
    /// for as long as this is polled: every watcher polls it beside its wait.
    /// The attempts are the subscriber's, not the watcher's: they share one
    /// [`Backoff`], and while one watcher makes an attempt the others leave it
    /// to that one.
    pub(in super::super) async fn keep_open(
        self: &Arc<Self>,
        base: &Client,
        prefix: &str,
    ) -> std::convert::Infallible {
        loop {
            // Asked for before the record is read: a loss between the two is
            // then not missed.
            let went_down = self.went_down.notified();
            if !self.lock().lost {
                went_down.await;
            }
            let pause = self.lock().backoff.pause();
            tokio::time::sleep(pause).await;
            self.reopen(base, prefix).await;
        }
    }

    /// One attempt at a connection that is subscribed, if it is due and no
    /// other watcher is at it.
    ///
    /// The client may have reconnected by itself since the loss: the pause
    /// before each attempt is its time for that. It does not say so every
    /// time (a node that left a cluster is an error and no reconnect), and an
    /// answer to a `PING` says that the connection is alive, not that it is
    /// subscribed. So the channels of a connection that answers are asked for
    /// again, and a message published to one has to be heard; then the loss
    /// is over. A connection that does not answer, or hears nothing, is
    /// replaced.
    async fn reopen(self: &Arc<Self>, base: &Client, prefix: &str) {
        let Ok(connecting) = self.connecting.try_lock() else {
            return;
        };
        let losses = {
            let state = self.lock();
            if !state.lost || !state.backoff.ready() {
                return;
            }
            state.losses
        };
        if let Some((client, _)) = self.current_connection()
            && answers_ping(&client).await
        {
            // It may be another connection than the one that was named.
            name_connection(&client, &connection_name(prefix)).await;
            if subscribe_and_probe(&client, base, prefix).await {
                self.finish_reconnect(losses);
                return;
            }
        }
        self.replace(base, prefix).await;
        drop(connecting);
    }
}

#[cfg(test)]
mod tests;
