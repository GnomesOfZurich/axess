//! Optional axum and tower middleware outside the authentication flow:
//! request ids, W3C trace context, rate limiting, CSRF, shared-secret
//! callers and WebSockets. Each one works alone.

#[cfg(feature = "request-id")]
pub mod request_id;

#[cfg(feature = "trace-context")]
pub mod trace_context;

#[cfg(feature = "service-secret")]
pub mod service_secret;

pub mod ratelimit;

pub mod csrf;

#[cfg(feature = "ws")]
pub mod ws;
