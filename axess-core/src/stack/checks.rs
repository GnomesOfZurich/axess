//! The sealed sub-routers: routes that a machine calls, under a check that
//! proves the caller.
//!
//! [`AuthStack::service_secrets`], [`AuthStack::bearer_tokens`] (feature
//! `bearer`) and [`AuthStack::workloads`] each take the routes of a level
//! of their own, apply the check around them with `Router::layer`, so the
//! fallback is covered too, and give back a router of the sessionless
//! level, which goes beside the application's other sessionless routes
//! before [`AuthStack::edge`]. Because the fallback is covered, the order
//! of that merge decides which check meets a path no route matches, as the
//! module docs of `stack` set out under "Machine callers". Machine routes
//! meet no session and no CSRF check, and each level's extractors read only
//! what its check proved.

use axum::Router;

use super::{AuthStack, EdgeProfile, Sessionless, Stacked, StepsFit, level};
use crate::principal::WorkloadSteps;

impl<A, E> AuthStack<A, E>
where
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    /// The routes of internal machine callers that present a shared secret
    /// (feature `service-secret`), under `check`.
    ///
    /// The check answers every request without a valid secret before any
    /// route runs: `404` while no secret is configured, `401` otherwise.
    /// Under it a handler reads which caller it was with
    /// [`ServiceSecretCaller`](crate::middleware::service_secret::ServiceSecretCaller),
    /// and a limiter keyed on that caller attaches
    /// ([`RateLimiter::by_service_caller`](crate::RateLimiter::by_service_caller)).
    #[cfg(feature = "service-secret")]
    #[cfg_attr(docsrs, doc(cfg(feature = "service-secret")))]
    pub fn service_secrets(
        &self,
        check: crate::middleware::service_secret::ServiceSecretCheck,
        routes: Router<Stacked<level::ServiceSecret, A, E>>,
    ) -> Router<Stacked<Sessionless, A, E>> {
        routes
            .layer(check.into_layer())
            .with_state(Stacked::<level::ServiceSecret, A, E>::new(self.app.clone()))
    }

    /// The routes of workloads that present a bearer token (feature
    /// `bearer`), under `check`.
    ///
    /// The check answers a token it does not accept `401` before any route
    /// runs, and passes a request that carries no token on, for the routes
    /// that read `Option<BearerWorkload>`. Under it a handler reads the
    /// token's workload with `BearerWorkload`, which answers `401` for a
    /// request with no token, and a limiter keyed on the token's issuer and
    /// subject attaches
    /// ([`RateLimiter::by_bearer_workload`](crate::RateLimiter::by_bearer_workload)).
    #[cfg(feature = "bearer")]
    #[cfg_attr(docsrs, doc(cfg(feature = "bearer")))]
    pub fn bearer_tokens(
        &self,
        check: axess_factors::bearer::BearerTokenCheck,
        routes: Router<Stacked<level::Bearer, A, E>>,
    ) -> Router<Stacked<Sessionless, A, E>> {
        routes
            .layer(super::bearer::CheckLayer::new(check))
            .with_state(Stacked::<level::Bearer, A, E>::new(self.app.clone()))
    }

    /// The routes of workloads whose principal `steps` resolve: a JWT-SVID,
    /// a token of another issuer, a certificate chain (the last only under
    /// an edge with a certificate source).
    ///
    /// Under them a handler reads the principal with `AuthWorkloadPrincipal`
    /// or `AuthPrincipal`, and a limiter keyed on the workload attaches
    /// ([`RateLimiter::by_workload`](crate::RateLimiter::by_workload)). The
    /// steps run when a reader first asks, and once per request: every
    /// later reader takes the answer they gave. A request whose credentials
    /// resolve no workload passes the check, and each reader refuses it.
    pub fn workloads<K>(
        &self,
        steps: WorkloadSteps<K>,
        routes: Router<Stacked<level::Workload, A, E>>,
    ) -> Router<Stacked<Sessionless, A, E>>
    where
        E: StepsFit<K>,
    {
        routes
            .layer(crate::principal::workload_check_layer(steps.into_steps(
                #[cfg(feature = "mtls")]
                crate::principal::read_chain::<E::Peer>,
            )))
            .with_state(Stacked::<level::Workload, A, E>::new(self.app.clone()))
    }
}
