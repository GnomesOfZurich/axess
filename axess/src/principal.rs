//! Who makes a request: [`Principal`], a human or a workload, the
//! extractors a handler takes it by, and the resolvers it comes from.
//! Re-exports [`axess_core::principal`]; the steps that resolve it
//! ([`SessionPrincipals`](crate::SessionPrincipals),
//! [`WorkloadSteps`](crate::WorkloadSteps)) are at the root.

pub use axess_core::principal::{
    AuthHumanPrincipal, AuthPrincipal, AuthWorkloadPrincipal, CliResolver, CliResolverBuilder,
    HumanPrincipal, IdentityError, Issuer, Principal, PrincipalRejection, PrincipalResolver,
    SessionResolver, TrustDomain, WorkloadId, WorkloadIdComponents, WorkloadPrincipal,
};
/// A principal as a Cedar entity.
#[cfg(feature = "authz")]
#[cfg_attr(docsrs, doc(cfg(feature = "authz")))]
pub use axess_core::principal::{
    HUMAN_ENTITY_TYPE, PRINCIPAL_NAMESPACE, ToCedarEntity, WORKLOAD_ENTITY_TYPE,
    json_to_restricted_expression,
};
