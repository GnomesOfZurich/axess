//! Workload identity: the outbound primitives, and the inbound resolvers
//! re-exported.
//!
//! Outbound, axess presents its own identity to a third party: OAuth
//! `client_credentials` and `private_key_jwt`, client-side mTLS, signed JWT
//! assertions and cloud STS exchanges, under [`crate::workload::outbound`].
//!
//! Inbound, axess verifies a claim from another workload:
//!
//! - a SPIFFE JWT-SVID: `axess_factors::jwt::svid` (feature `jwt-svid`;
//!   `sub` must be a `spiffe://` URI);
//! - a SPIFFE X509-SVID over mTLS: `axess_factors::mtls`;
//! - any other JWT-bearer issuer (GitHub Actions, Kubernetes service
//!   accounts, GitLab CI, Okta, Azure AD, Auth0, axess `LocalIdp`):
//!   `WorkloadResolver` and `WorkloadMapping`, re-exported here (feature
//!   `jwt`), with a claim parser and a mapping closure of the adopter's.
//!   The `axess-example-workload-identity` crate has recipes.
//!
//! The fetch side of SPIFFE, a workload asking a local SPIRE agent for its
//! own SVIDs and for the bundles to verify its peers with, is
//! `spire` (gated on the feature of that name).
//!
//! See
#![cfg_attr(
    any(feature = "delegated-stored", feature = "delegated-exchange"),
    doc = "[`crate::delegated`]"
)]
#![cfg_attr(
    not(any(feature = "delegated-stored", feature = "delegated-exchange")),
    doc = "`crate::delegated`"
)]
//! for axess acting on a user's behalf at a third party.

pub mod outbound;

// SPIFFE Workload API client: SVIDs and trust bundles fetched from a local
// SPIRE agent and kept current. Gated on `spire`. The module's own
// documentation is the whole of it: a doc comment here would have rustdoc
// resolve that documentation's links from this module instead.
#[cfg(feature = "spire")]
#[cfg_attr(docsrs, doc(cfg(feature = "spire")))]
pub mod spire;

/// The JWT-bearer workload-identity resolver of `axess-factors`, for any
/// workload identity that is not SPIFFE (`axess::workload::WorkloadResolver`
/// on the facade).
#[cfg(feature = "jwt")]
pub use axess_factors::federation::workload::{WorkloadMapping, WorkloadResolver};
