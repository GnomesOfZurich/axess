//! One call on the archive sink. It ends whatever the sink does: a call that
//! hangs is dropped at the limit, and a panic is its answer like any other.

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::task::Poll;
use std::time::Duration;

use super::{ArchiveBatchId, AuditArchiver, AuditRetentionLoop, AuditRetentionSource};
use crate::authn::event::AuthEvent;

/// How long one call on the archiver may take unless
/// [`AuditRetentionLoop::with_archive_timeout`] says otherwise.
pub(super) const DEFAULT_ARCHIVE_TIMEOUT: Duration = Duration::from_secs(300);

/// Errors surfaced by [`AuditRetentionLoop::tick`].
#[derive(Debug, thiserror::Error)]
pub enum RetentionError<S, A>
where
    S: std::error::Error + Send + Sync + 'static,
    A: std::error::Error + Send + Sync + 'static,
{
    /// Adopter's [`AuditRetentionSource`] returned an error.
    #[error("retention source: {0}")]
    Source(#[source] S),

    /// [`AuditArchiver::archive_batch`] returned an error.
    #[error("archiver: {0}")]
    Archiver(#[source] A),

    /// [`AuditArchiver::archive_batch`] gave no answer within the limit of
    /// [`AuditRetentionLoop::with_archive_timeout`], named here.
    #[error("archiver: no answer within {0:?}")]
    ArchiverTimedOut(Duration),

    /// [`AuditArchiver::archive_batch`] panicked.
    #[error("archiver: it panicked")]
    ArchiverPanicked,
}

impl<S, A> AuditRetentionLoop<S, A>
where
    S: AuditRetentionSource,
    A: AuditArchiver,
{
    /// Fluent: override how long one call on the archiver may take. A call
    /// that has not answered by then is dropped and counts as a refusal, so a
    /// sink that hangs keeps neither the purge nor the next tick waiting.
    /// What it was given may still arrive, and is offered again under the
    /// same batch id. Defaults to 5 minutes.
    pub fn with_archive_timeout(mut self, d: Duration) -> Self {
        self.archive_timeout = d;
        self
    }

    /// Offer `events`, whose rows are `ids`, to the sink as one batch.
    pub(super) async fn offer(
        &self,
        ids: &[S::EventId],
        events: &[AuthEvent],
    ) -> Result<(), RetentionError<S::Error, A::Error>> {
        let batch = ArchiveBatchId::from_ids(ids.iter().map(ToString::to_string));
        // Called inside the future, so a panic before the sink's first await
        // is caught as well.
        let call = caught(async { self.archiver.archive_batch(&batch, events).await });
        match tokio::time::timeout(self.archive_timeout, call).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(e))) => Err(RetentionError::Archiver(e)),
            Ok(Err(_)) => Err(RetentionError::ArchiverPanicked),
            Err(_) => Err(RetentionError::ArchiverTimedOut(self.archive_timeout)),
        }
    }
}

/// The answer of `call`, or the payload of the panic that ended it. The panic
/// hook has reported it by then.
pub(super) async fn caught<T>(call: impl Future<Output = T>) -> std::thread::Result<T> {
    let mut call = std::pin::pin!(call);
    std::future::poll_fn(
        |cx| match catch_unwind(AssertUnwindSafe(|| call.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(answer)) => Poll::Ready(Ok(answer)),
            Err(panic) => Poll::Ready(Err(panic)),
        },
    )
    .await
}
