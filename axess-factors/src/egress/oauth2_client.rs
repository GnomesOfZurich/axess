//! The egress client as the HTTP client of openidconnect's and oauth2's own
//! requests (`oidc` feature): discovery, a key-set fetch, a token exchange,
//! a revocation, sent through [`EgressClient`] and held to its policy.

use std::future::Future;
use std::pin::Pin;

use openidconnect::{AsyncHttpClient, HttpRequest, HttpResponse, http};

use super::{EgressClient, EgressRefusal};
use crate::http_body::{BodyError, read_limited};

/// The most of an answer a request sent through [`EgressClient`]'s
/// implementation of openidconnect's HTTP client trait reads: one mebibyte,
/// the bound of a discovery document and of a key set. A longer answer is
/// cut off and refused ([`EgressRequestError::AnswerTooLarge`]).
pub const MAX_CLIENT_ANSWER_BYTES: usize = 1024 * 1024;

/// A request openidconnect or oauth2 sent through [`EgressClient`] got no
/// answer it could use. No variant names the request's URL: the URL of a
/// tenant's provider stays out of the logs the error reaches.
#[derive(Debug, thiserror::Error)]
pub enum EgressRequestError {
    /// The client's policy refused the request's URL: nothing was sent.
    #[error(transparent)]
    Refused(#[from] EgressRefusal),
    /// The request was not one the HTTP client could send.
    #[error("request could not be prepared: {0}")]
    Prepare(#[source] reqwest::Error),
    /// The request failed in transit: the connection, the TLS handshake,
    /// a timeout.
    #[error("request failed: {0}")]
    Transport(#[source] reqwest::Error),
    /// The answer was longer than [`MAX_CLIENT_ANSWER_BYTES`].
    #[error("answer exceeds {max} bytes")]
    AnswerTooLarge {
        /// The bound it passed.
        max: usize,
    },
    /// The answer's body could not be read to its end.
    #[error("answer could not be read: {0}")]
    Read(String),
    /// The answer could not be handed on as an HTTP response.
    #[error("answer could not be handed on: {0}")]
    Response(#[source] http::Error),
}

impl<'c> AsyncHttpClient<'c> for EgressClient {
    type Error = EgressRequestError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>>;

    /// Send `request` under the client's policy: its URL is checked first
    /// ([`EgressPolicy::check_url`](super::EgressPolicy::check_url)), it is
    /// bounded by [`credential_request_timeout`](EgressClient::credential_request_timeout)
    /// as any request may carry credentials, a redirect is handed back as
    /// the answer, not followed, and at most [`MAX_CLIENT_ANSWER_BYTES`] of
    /// the answer are read.
    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            self.policy()
                .check_url(&request.uri().to_string(), "request URL")?;
            let mut request = reqwest::Request::try_from(request)
                .map_err(|e| EgressRequestError::Prepare(e.without_url()))?;
            *request.timeout_mut() = Some(self.credential_request_timeout());
            let mut answer = self
                .inner()
                .execute(request)
                .await
                // `without_url`: reqwest's message names the URL it was sent to.
                .map_err(|e| EgressRequestError::Transport(e.without_url()))?;
            let mut response = http::Response::builder()
                .status(answer.status())
                .version(answer.version());
            if let Some(headers) = response.headers_mut() {
                headers.extend(answer.headers().clone());
            }
            let mut body = read_limited(&mut answer, MAX_CLIENT_ANSWER_BYTES)
                .await
                .map_err(|e| match e {
                    BodyError::TooLarge { .. } => EgressRequestError::AnswerTooLarge {
                        max: MAX_CLIENT_ANSWER_BYTES,
                    },
                    BodyError::Read(e) => EgressRequestError::Read(e),
                })?;
            response
                .body(std::mem::take(&mut *body))
                .map_err(EgressRequestError::Response)
        })
    }
}
