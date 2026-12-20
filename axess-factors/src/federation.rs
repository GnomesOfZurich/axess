//! Workload-identity federation (`jwt` feature).
//!
//! [`WorkloadResolver`](crate::federation::workload::WorkloadResolver)
//! verifies a workload's bearer JWT (GitHub Actions OIDC, Kubernetes
//! service-account tokens, a hosted IdP, axess's `LocalIdP`) with a
//! [`JwtVerifier`](crate::jwt::verifier::JwtVerifier), then passes the
//! verified claims to your mapping closure, which yields a
//! [`Principal::Workload`](axess_identity::Principal::Workload) with a
//! SPIFFE-shaped [`WorkloadId`](axess_identity::WorkloadId).
//!
//! There are no per-issuer adapters: which claim names the workload, how it
//! maps to a service and tenant, and which claims become attributes are
//! yours to write.
//!
//! You supply the [`TenantId`](axess_identity::TenantId) when you build the
//! resolver, as for
#![cfg_attr(feature = "mtls", doc = "[`MtlsResolver`](crate::mtls::MtlsResolver)")]
#![cfg_attr(not(feature = "mtls"), doc = "`MtlsResolver`")]
//! (`mtls` feature); middleware that needs the token to choose a tenant
//! reads it first.
//!
//! # Examples
//!
//! `examples/workload-identity` (the `axess-example-workload-identity`
//! crate) has claim mappings for GitHub Actions and Kubernetes
//! service-account tokens.
//!
//! # SPIFFE-spec adapter
//!
#![cfg_attr(
    feature = "jwt-svid",
    doc = "[`JwtSvidResolver`](crate::jwt::svid::JwtSvidResolver)"
)]
#![cfg_attr(not(feature = "jwt-svid"), doc = "`JwtSvidResolver`")]
//! is the one exception to the generic pattern. It
//! implements the SPIFFE JWT-SVID *spec* (mandatory `spiffe://` URI in
//! `sub`, trust-domain extracted from the URI), not only a claim shape, so
//! it has its own module, gated on the `jwt-svid` feature.
//!
//! # Cloud token exchanges
//!
//! AWS STS, GCP workload identity federation and Azure federated
//! credentials exchange a token axess presents for cloud credentials, so
//! axess is the client there, not the verifier. They are in
//! `workload::outbound::cloud_sts`, behind the axess-core features `aws-sts`,
//! `gcp-wif` and `azure-fic`.

#[cfg(feature = "jwt")]
pub mod workload;
