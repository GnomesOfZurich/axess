//! What the layer says of a session write the store did not make.

use crate::metrics::MetricSinks;
use crate::session::storage::row_too_large;
use std::error::Error;

/// Log a write of a session that `error` stopped, `what` saying what became
/// of the session.
///
/// A store that cannot answer is an outage, logged at `warn`. A row the
/// store refuses for its size is a fault: every edit of the custom data was
/// measured against the store's row, so the row holds something the
/// library counts shorter than it is, or the store takes less than it says.
/// It is logged at `error` with both sizes and counted
/// ([`SessionMetrics::session_row_too_large`](crate::metrics::SessionMetrics::session_row_too_large)).
pub(super) fn note_lost_write(
    metrics: Option<&MetricSinks>,
    error: &(dyn Error + 'static),
    what: &'static str,
) {
    if note_row_too_large(metrics, error) {
        return;
    }
    tracing::warn!(error = %error, "{what}");
}

/// The half of [`note_lost_write`] that is about the row's size, for a
/// caller with a line of its own: whether `error` was such a refusal.
pub(super) fn note_row_too_large(
    metrics: Option<&MetricSinks>,
    error: &(dyn Error + 'static),
) -> bool {
    let Some((size, max)) = row_too_large(error) else {
        return false;
    };
    tracing::error!(
        size,
        max,
        "the session store refused a session for its size, which the limits of the session \
         layer should have kept from it; the session is not stored as the request left it"
    );
    if let Some(metrics) = metrics {
        metrics.session.session_row_too_large();
    }
    true
}

#[cfg(test)]
mod tests;
