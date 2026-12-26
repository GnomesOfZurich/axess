//! Work that outlives its caller: a call that must run to its end whatever
//! the caller does, the answer of a store waited for no longer than a caller
//! can wait, and a write that goes on after its caller has been answered.

use crate::authn::error::AuthnError;
use std::time::Duration;
use tokio::task::JoinError;
use tracing::Instrument as _;

/// How long a call waits for the answer of a store it passes on the way: one
/// that never answers must not keep the caller, nor the sessions the call is
/// to end.
const STORE_ANSWER: Duration = Duration::from_secs(10);

/// How long a write goes on once its caller was answered without it: longer
/// than a lock or a failover holds a statement up, and short enough that a
/// store that never answers does not gather tasks and connections.
const LATE_WRITE: Duration = Duration::from_secs(5 * 60);

/// Run `work` in a task of its own and wait for it: a caller that goes away (a
/// client that hangs up, a timeout) does not stop it between two of its steps.
/// `step` names it, in the log and in the error of a task that did not finish.
pub(super) async fn run_to_end<T, E>(
    step: &'static str,
    work: impl Future<Output = T> + Send + 'static,
) -> Result<T, AuthnError<E>>
where
    T: Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    let done = tokio::spawn(work.in_current_span()).await;
    done.map_err(|e| unfinished(step, &e))
}

/// The error of the task of `step` that did not finish, once it is logged.
fn unfinished<E>(step: &'static str, cause: &JoinError) -> AuthnError<E>
where
    E: std::error::Error + Send + Sync + 'static,
{
    tracing::error!(step, error = %cause, "a task that must run to its end did not finish");
    AuthnError::Internal(format!("{step} did not finish: {cause}"))
}

/// Wait for the answer of a store, `store` in the error, and no longer than
/// [`STORE_ANSWER`]. A call given up may have been carried out, or still be.
pub(super) async fn answer_in_time<T, E>(
    store: &'static str,
    call: impl Future<Output = T>,
) -> Result<T, AuthnError<E>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    tokio::time::timeout(STORE_ANSWER, call).await.map_err(|_| {
        tracing::error!(store, after = ?STORE_ANSWER, "a store did not answer in time");
        AuthnError::ExternalService(format!("{store} did not answer in {STORE_ANSWER:?}"))
    })
}

/// Have a store carry out `write`, and wait for its answer as
/// [`answer_in_time`] does. A write already sent can land after that, so it is
/// not given up with the wait: it goes on by itself for [`LATE_WRITE`] more,
/// and `late` is run with its answer, to do what the caller, who was told that
/// the store did not answer, does no more. A write without an answer by then
/// is given up and logged.
///
/// The caller runs to its end itself ([`run_to_end`]): dropped while it waits,
/// it would leave the write with nobody to act on its answer.
pub(super) async fn write_in_time<T, E, Late>(
    store: &'static str,
    write: impl Future<Output = T> + Send + 'static,
    late: impl FnOnce(T) -> Late + Send + 'static,
) -> Result<T, AuthnError<E>>
where
    T: Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
    Late: Future<Output = ()> + Send,
{
    let mut writing = tokio::spawn(write.in_current_span());
    let unanswered = match answer_in_time(store, &mut writing).await {
        Ok(answer) => return answer.map_err(|e| unfinished(store, &e)),
        Err(unanswered) => unanswered,
    };
    let going_on = async move {
        match tokio::time::timeout(LATE_WRITE, &mut writing).await {
            Ok(Ok(answer)) => {
                tracing::warn!(store, "a write was answered after its caller had been");
                late(answer).await;
            }
            Ok(Err(e)) => {
                tracing::error!(store, error = %e, "a write whose caller was answered did not finish");
            }
            Err(_) => {
                writing.abort();
                tracing::error!(
                    store,
                    after = ?(STORE_ANSWER + LATE_WRITE),
                    "a write was given up without an answer; the store may have carried it out, \
                     and no audit row says so"
                );
            }
        }
    };
    tokio::spawn(going_on.in_current_span());
    Err(unanswered)
}

#[cfg(test)]
mod tests;
