//! The workload level's check: the steps `stack.workloads(..)` holds, and
//! the answer they give one request, kept for it so that every reader of
//! the request's principal takes the same answer and each credential is
//! presented to the steps once.

use std::sync::Arc;

use axum::extract::Request;
use axum::http::request::Parts;
use tower::util::MapRequestLayer;

use super::extractor::PrincipalRejection;
use super::steps::{PrincipalSteps, WorkloadAnswer};

/// The check's per-request carrier, which the layer leaves on every
/// request of the workload level: the steps, and the cell their answer is
/// kept in once a reader has asked. It sits in the request's extensions
/// itself, with no allocation of its own; a copy of the extensions carries
/// the answer as it stood.
#[derive(Clone)]
pub(crate) struct WorkloadCheck {
    steps: Arc<PrincipalSteps>,
    answer: tokio::sync::OnceCell<WorkloadAnswer>,
}

/// The layer of the workload check over `steps`: it leaves a carrier on
/// each request, and runs no step; the first reader of the principal does.
pub(crate) fn workload_check_layer(
    steps: PrincipalSteps,
) -> MapRequestLayer<impl Fn(Request) -> Request + Clone + Send + Sync + 'static> {
    let steps = Arc::new(steps);
    MapRequestLayer::new(move |mut request: Request| {
        request.extensions_mut().insert(WorkloadCheck {
            steps: Arc::clone(&steps),
            answer: tokio::sync::OnceCell::new(),
        });
        request
    })
}

/// The answer the workload steps give the request whose head is `parts`,
/// run by the first reader and kept for the later ones.
///
/// A request that carries no check (a layer rebuilt it without its
/// extensions) is refused as the defensive branch, with an error logged.
pub(crate) async fn checked_workload(parts: &Parts) -> WorkloadAnswer {
    let Some(check) = parts.extensions.get::<WorkloadCheck>() else {
        tracing::error!(
            target: "axess::principal",
            "a principal reader at the workload level found no workload check: a layer rebuilt \
             the request without its extensions; answering 500"
        );
        return Err(PrincipalRejection::SessionLayerMissing);
    };
    check
        .answer
        .get_or_init(|| check.steps.resolve(parts))
        .await
        .clone()
}
