//! The answer to a request that could not be judged: a store or a service
//! the library had to ask did not answer. It is no refusal of the caller, so
//! it reads as a busy service, and it lets nothing through.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// The `Retry-After` of the answer: the library knows no better figure, and
/// a `503` without one invites an immediate retry.
pub(crate) const RETRY_AFTER_SECS: u64 = 1;

/// `503 Service Unavailable` with a `Retry-After` and an empty body, for a
/// response whose body type is not the library's to fill.
pub(crate) fn empty<B: Default>() -> Response<B> {
    let mut response = Response::new(B::default());
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(RETRY_AFTER_SECS));
    response
}

/// `503 Service Unavailable` with a `Retry-After`, in the shape
/// [`AuthnError::Busy`](crate::authn::AuthnError::Busy) answers with. The
/// body names nothing of what did not answer.
pub(crate) fn response() -> Response {
    let body = serde_json::json!({ "error": "service busy, retry later" });
    let mut response = (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(RETRY_AFTER_SECS));
    response
}
