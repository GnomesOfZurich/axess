//! Why a service-secret check refused a request, and the log line it leaves.
//!
//! Every refusal is one event on the `axess::service_secret` target with a
//! `reason` field. Most are `debug`, because a wrong credential is routine;
//! a replayed signature, a full replay cache and a shared replay store that
//! cannot answer are `warn`, because the first is evidence of a captured
//! request and the others are the layer refusing good traffic. An event
//! never carries the secret, the signature tag or the timestamp, only the
//! reason, the caller's configured name where one was identified, and the
//! client address the edge resolved.

use super::CallerName;
use axum::http::StatusCode;
use axum::{body::Body, extract::Request};
use std::net::IpAddr;

/// The tracing target of every event in this module.
pub(super) const TARGET: &str = "axess::service_secret";

/// The reason a request did not authenticate.
#[derive(Debug)]
pub(super) enum Rejection {
    /// No credential was presented.
    NoCredential,
    /// A bearer or header secret matched no configured secret.
    BadSecret,
    /// The signature header was absent, unparseable, or carried no tag of
    /// the scheme this route reads (v3 with an audience, and v2 and
    /// v1 while their windows are open).
    Malformed,
    /// The timestamp is outside the tolerance.
    StaleStamp,
    /// The body is over the limit.
    TooLarge,
    /// The signature matched no configured secret.
    BadSignature,
    /// The signature was valid and had been seen before.
    Replay(CallerName),
    /// The replay cache is full of live entries.
    CacheFull,
    /// The replay store the replicas share could not answer.
    #[cfg(feature = "jwt")]
    StoreUnavailable,
}

impl Rejection {
    /// The status the request is refused with.
    pub(super) fn status(&self) -> StatusCode {
        match self {
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::CacheFull => StatusCode::SERVICE_UNAVAILABLE,
            #[cfg(feature = "jwt")]
            Self::StoreUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::UNAUTHORIZED,
        }
    }

    /// Whether this refusal is logged at `warn` rather than `debug`.
    pub(super) fn warns(&self) -> bool {
        // A replay, and every refusal of good traffic: the `503`s.
        matches!(self, Self::Replay(_)) || self.status() == StatusCode::SERVICE_UNAVAILABLE
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::NoCredential => "no_credential",
            Self::BadSecret => "bad_secret",
            Self::Malformed => "malformed",
            Self::StaleStamp => "stale_stamp",
            Self::TooLarge => "too_large",
            Self::BadSignature => "bad_signature",
            Self::Replay(_) => "replay",
            Self::CacheFull => "cache_full",
            #[cfg(feature = "jwt")]
            Self::StoreUnavailable => "store_unavailable",
        }
    }

    /// Emit the event. `warn_due` is false when the caller has already
    /// emitted a warning in this second, which demotes the event to `debug`.
    pub(super) fn log(&self, peer: Option<IpAddr>, warn_due: bool) {
        let reason = self.reason();
        let peer = peer.map(|ip| ip.to_string());
        let peer = peer.as_deref().unwrap_or("unknown");
        match self {
            Self::Replay(caller) if warn_due => tracing::warn!(
                target: TARGET,
                reason,
                caller = caller.name(),
                peer,
                "service request refused",
            ),
            _ if warn_due && self.warns() => tracing::warn!(
                target: TARGET,
                reason,
                peer,
                "service request refused",
            ),
            _ => tracing::debug!(
                target: TARGET,
                reason,
                peer,
                "service request refused",
            ),
        }
    }
}

/// The client address the edge resolved, which every request the stack
/// serves carries; `None` only for one a layer rebuilt without its
/// extensions.
pub(super) fn peer_of(req: &Request<Body>) -> Option<IpAddr> {
    crate::client_address::Resolved::of(req.extensions()).map(|address| address.ip)
}
