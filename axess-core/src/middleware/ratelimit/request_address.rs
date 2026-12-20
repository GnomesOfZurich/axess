//! The address a request is limited by: the client address the edge
//! resolved, or the connection's peer, each keyed under the IPv6 grouping
//! the edge was built with, so the limiter names a client as the login
//! throttle and the device fingerprint do.

use std::net::IpAddr;

use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::IntoResponse;

use super::keys::Target;
use super::limiter::Refused;
use crate::client_address::{Ipv6Grouping, Resolved};
use crate::stack::Peer;

/// The client address the edge resolved, or the 500 a request built
/// outside the stack gets.
pub(super) fn resolved_address(parts: &Parts) -> Result<Resolved, Refused> {
    match Resolved::of(&parts.extensions) {
        Some(resolved) => Ok(resolved),
        None => {
            tracing::error!(
                target: "axess::ratelimit",
                "a request reached a rate limiter without the address the edge resolves; it was \
                 not served through the stack's edge, or a layer rebuilt it without its \
                 extensions; answering 500"
            );
            Err(Box::new(StatusCode::INTERNAL_SERVER_ERROR.into_response()))
        }
    }
}

/// The IP address of the connection's peer, or the 500 a request built
/// outside the stack gets.
pub(super) fn raw_peer<P: Peer>(parts: &Parts) -> Result<IpAddr, Refused> {
    match parts
        .extensions
        .get::<ConnectInfo<P>>()
        .and_then(|info| info.0.ip())
    {
        Some(ip) => Ok(ip),
        None => {
            tracing::error!(
                target: "axess::ratelimit",
                "a request reached a peer-keyed rate limiter without its connection's peer; it \
                 was not served through the stack; answering 500"
            );
            Err(Box::new(StatusCode::INTERNAL_SERVER_ERROR.into_response()))
        }
    }
}

/// The bucket of a caller the key cannot name: its client address, under
/// the `anon:` kind.
pub(super) fn per_peer(parts: &Parts) -> Result<Target, Refused> {
    address_target(parts, "anon:")
}

/// The bucket of the client address the edge resolved, of the kind `kind`,
/// under the edge's grouping.
pub(super) fn address_target(parts: &Parts, kind: &str) -> Result<Target, Refused> {
    let resolved = resolved_address(parts)?;
    Ok(Target::address(resolved.ip, resolved.grouping, kind))
}

/// The bucket of the connection's peer, under the edge's grouping: the
/// address layer stands outside every limiter, so a served request carries
/// it.
pub(super) fn peer_target<P: Peer>(parts: &Parts) -> Result<Target, Refused> {
    let grouping = Resolved::of(&parts.extensions)
        .map_or_else(Ipv6Grouping::default, |resolved| resolved.grouping);
    Ok(Target::address(raw_peer::<P>(parts)?, grouping, "ip:"))
}
