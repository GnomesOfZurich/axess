//! The limits of the sealed levels: each keys on the caller its level's
//! check proves, and attaches at that level alone.
//!
//! - [`RateLimiter::by_service_caller`], under `stack.service_secrets(..)`:
//!   the name the caller's secret was configured under. The check refuses
//!   every request without a valid secret before the limiter runs, so the
//!   limiter always has its key.
//! - [`RateLimiter::by_bearer_workload`], under `stack.bearer_tokens(..)`:
//!   the token's issuer and subject. The check answers a token it refuses
//!   before the limiter runs; a request with no token passes it.
//! - [`RateLimiter::by_workload`], under `stack.workloads(..)`: the resolved
//!   workload's tenant and id, read through the level's check, so the
//!   limiter and every reader after it present the request's credentials
//!   to the steps once.
//!
//! A request with no token, and one whose credentials resolve no workload,
//! is the client's request: it is limited per client address, and one
//! warning is logged per route.

use axum::http::request::Parts;

use super::RateLimitConfig;
use super::keys::{self, Target};
use super::limiter::{RateLimiter, Refused, Shared, limit_key, route_of};
use super::request_address::per_peer;

#[cfg(feature = "service-secret")]
impl RateLimiter<limit_key::ServiceSecretCaller> {
    /// Keyed on the internal caller a service secret names: one budget per
    /// configured caller. Attaches under `stack.service_secrets(..)` alone,
    /// whose check refuses every request without a valid secret before the
    /// limiter counts it (feature `service-secret`).
    #[cfg_attr(docsrs, doc(cfg(feature = "service-secret")))]
    pub fn by_service_caller(config: RateLimitConfig) -> Self {
        Self::with_key(config, ())
    }
}

#[cfg(feature = "bearer")]
impl RateLimiter<limit_key::BearerWorkload> {
    /// Keyed on the bearer token's issuer and subject: one budget per
    /// workload of each issuer. Attaches under `stack.bearer_tokens(..)`
    /// alone, whose check answers a token it refuses before the limiter
    /// counts it. A request that carries no token is limited per client
    /// address, and a warning is logged once per route (feature `bearer`).
    #[cfg_attr(docsrs, doc(cfg(feature = "bearer")))]
    pub fn by_bearer_workload(config: RateLimitConfig) -> Self {
        Self::with_key(config, ())
    }
}

impl RateLimiter<limit_key::WorkloadPrincipal> {
    /// Keyed on the resolved workload's tenant and id: one budget per
    /// workload. Attaches under `stack.workloads(..)` alone.
    ///
    /// The limiter resolves the workload before it counts, so the steps run
    /// for every request it covers, a refused one included; put a
    /// [`by_client_address`](RateLimiter::by_client_address) limiter on the
    /// router `stack.workloads(..)` returns, which cuts a flood from one
    /// address before any step runs. The steps' answer is kept for the
    /// request, so the readers after the limiter present nothing again. A
    /// request whose credentials resolve no workload is limited per client
    /// address, and a warning is logged once per route.
    pub fn by_workload(config: RateLimitConfig) -> Self {
        Self::with_key(config, ())
    }
}

/// The bucket of a service caller: the name the service-secret check left
/// on the request, or the `500` of a request it never saw.
#[cfg(feature = "service-secret")]
pub(super) fn service_caller_target(parts: &Parts) -> Result<Target, Refused> {
    match crate::middleware::service_secret::caller_name(parts) {
        Some(name) => Ok(keys::service_caller_target(name)),
        None => {
            tracing::error!(
                target: "axess::ratelimit",
                "a request reached a service-caller limiter without the service-secret check's \
                 caller: a layer rebuilt it without its extensions; answering 500"
            );
            Err(Box::new(axum::response::IntoResponse::into_response(
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            )))
        }
    }
}

/// The bucket of a bearer workload: its issuer and subject, or, for a
/// request with no token, its client address.
#[cfg(feature = "bearer")]
pub(super) fn bearer_target<K>(shared: &Shared<K>, parts: &Parts) -> Result<Target, Refused> {
    let target = crate::stack::bearer_caller(parts, keys::bearer_target)
        .map_err(|status| Box::new(axum::response::IntoResponse::into_response(status)))?;
    match target {
        Some(target) => Ok(target),
        None => unnamed(
            shared,
            parts,
            "a bearer-workload limiter met a request with no token",
        ),
    }
}

/// The bucket of a workload: its tenant and id, read through the workload
/// check, or, for a request whose credentials resolve none, its client
/// address.
pub(super) async fn workload_target<K>(
    shared: &Shared<K>,
    parts: &Parts,
) -> Result<Target, Refused> {
    use crate::principal::{Principal, PrincipalRejection};
    match crate::principal::checked_workload(parts).await {
        Ok(Some(Principal::Workload(workload))) => Ok(keys::workload_target(
            &workload.tenant_id,
            workload.workload_id.as_str(),
        )),
        Err(PrincipalRejection::SessionLayerMissing) => Err(Box::new(
            axum::response::IntoResponse::into_response(PrincipalRejection::SessionLayerMissing),
        )),
        // Whose the request is could not be found out, which its step has
        // logged: the reader after the limiter answers 503.
        Err(PrincipalRejection::Unavailable) => per_peer(parts),
        Ok(_) | Err(_) => unnamed(
            shared,
            parts,
            "a workload limiter met a request whose credentials resolve no workload",
        ),
    }
}

/// The bucket of a request whose caller the level's check did not name:
/// its client address, with one warning per route.
fn unnamed<K>(shared: &Shared<K>, parts: &Parts, what: &str) -> Result<Target, Refused> {
    let route = route_of(parts);
    if shared.record.no_caller.first(route) {
        tracing::warn!(
            target: "axess::ratelimit",
            route,
            "{what}; limited per client address"
        );
    }
    per_peer(parts)
}
