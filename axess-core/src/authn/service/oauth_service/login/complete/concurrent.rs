//! Bounded-concurrency fan-out for the registry calls one login makes.
//!
//! A login can owe the session registry dozens of calls: a liveness check for
//! each candidate of the subject sweep, one per mapping the capacity eviction
//! dropped, an invalidation per displaced session. Awaited one after another
//! each waits on a network round trip of its own, and the login's latency is
//! their sum. They are independent, so they run in waves of at most
//! [`REGISTRY_CONCURRENCY`] at a time: the cost is the number of waves, and a
//! slow registry is never asked for more than a wave at once.

use std::collections::HashMap;
use std::future::Future;

/// Registry calls in flight at once within one login.
pub(super) const REGISTRY_CONCURRENCY: usize = 16;

/// Run `op` for every item, at most [`REGISTRY_CONCURRENCY`] at a time, and
/// return each item with its output. The order is completion order within a
/// wave. An item whose call panicked (or was cancelled) comes back with
/// `None`, which each caller takes as it takes a failed call, so the item it
/// names is never dropped unanswered.
pub(super) async fn bounded<T, O, F, Fut>(items: Vec<T>, op: F) -> Vec<(T, Option<O>)>
where
    T: Clone + Send + 'static,
    O: Send + 'static,
    F: Fn(T) -> Fut,
    Fut: Future<Output = O> + Send + 'static,
{
    let mut out = Vec::with_capacity(items.len());
    for wave in items.chunks(REGISTRY_CONCURRENCY) {
        let mut set = tokio::task::JoinSet::new();
        let mut items_of_tasks = HashMap::with_capacity(wave.len());
        for item in wave {
            let task = set.spawn(op(item.clone()));
            items_of_tasks.insert(task.id(), item.clone());
        }
        while let Some(done) = set.join_next_with_id().await {
            let (id, output) = match done {
                Ok((id, output)) => (id, Some(output)),
                Err(e) => {
                    tracing::error!(error = %e, "registry call task failed");
                    (e.id(), None)
                }
            };
            if let Some(item) = items_of_tasks.remove(&id) {
                out.push((item, output));
            }
        }
    }
    out
}
