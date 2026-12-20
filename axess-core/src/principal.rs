//! Principal abstraction: one identity type covering humans and workloads.
//! See [`docs/workload-identity/README.md`](https://github.com/GnomesOfZurich/axess/blob/main/docs/workload-identity/README.md).
//!
//! Type definitions, the [`PrincipalResolver`] trait, [`CliResolver`],
//! and
#![cfg_attr(feature = "testing", doc = "[`MockResolver`]")]
#![cfg_attr(not(feature = "testing"), doc = "`MockResolver`")]
//! live in the [`axess_identity`] crate, which has no axum, tokio or Cedar
//! dependency: code that only needs the principal data (event envelopes,
//! log spans, audit attribution) can depend on it alone.
//!
//! This module re-exports them and adds what needs the session or Cedar:
//!
//! - `SessionResolver`: the [`HumanPrincipal`] of an authenticated
//!   `AuthSession`.
//! - [`SessionPrincipals`] and [`WorkloadSteps`]: the session step and the
//!   workload steps the Axum extractors resolve through, handed by value to
//!   the stack that holds them: a session assembly's `sessions(..)`, or
//!   `workloads(..)` for routes only workloads call.
//! - `crate::principal::cedar::ToCedarEntity` (feature `authz`): a
//!   principal as a `cedar_policy::Entity`, for Cedar authorization.

#[cfg(feature = "authz")]
pub mod cedar;
pub mod extractor;
pub mod session_resolver;
mod steps;
mod workload_check;

#[cfg(any(test, feature = "testing"))]
pub use axess_identity::testing::MockResolver;
pub use axess_identity::{
    CliResolver, CliResolverBuilder, HumanPrincipal, IdentityError, Issuer, Principal,
    PrincipalResolver, TrustDomain, WorkloadId, WorkloadIdComponents, WorkloadPrincipal,
};

pub use extractor::{AuthHumanPrincipal, AuthPrincipal, AuthWorkloadPrincipal, PrincipalRejection};
pub use session_resolver::SessionResolver;
#[cfg(feature = "mtls")]
pub(crate) use steps::read_chain;
pub use steps::{HeadersOnly, NeedsCertificates, Presented, SessionPrincipals, WorkloadSteps};
pub(crate) use steps::{PrincipalSteps, WorkloadAnswer};
pub(crate) use workload_check::{checked_workload, workload_check_layer};

#[cfg(feature = "authz")]
pub use cedar::{
    HUMAN_ENTITY_TYPE, PRINCIPAL_NAMESPACE, ToCedarEntity, WORKLOAD_ENTITY_TYPE,
    json_to_restricted_expression,
};
