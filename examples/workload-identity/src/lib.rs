//! Recipes for axess's generic
//! [`WorkloadResolver`](axess::federation::workload::WorkloadResolver).
//!
//! axess ships no per-issuer adapters, for GitHub, Kubernetes, GitLab or
//! any other IdP: each IdP's claim shape is small, and an application
//! copies the recipe for its IdP and wires it to the generic resolver.
//!
//! - [`github_actions`]: GitHub Actions OIDC tokens
//!   (`https://token.actions.githubusercontent.com`). The workload id is
//!   built from the numeric `repository_id` and `repository_owner_id`;
//!   the names and `actor`, `workflow`, `ref`, `sha` and `event_name` travel
//!   as Cedar attributes.
//! - [`kubernetes`]: projected service-account tokens. The workload id is
//!   built from the `kubernetes.io` service-account name and namespace.
//! - [`gitlab`]: GitLab CI ID tokens. The workload id is built from the
//!   numeric `project_id` and `namespace_id`, with `ref_protected` and
//!   `environment` allowlists.
//! - [`shared_secret`]: the last resort, for a caller no IdP vouches for:
//!   requests signed with a shared secret (feature `service-secret`). Weaker
//!   than the JWT recipes; its module docs say how much.
//!
//! [`openshift`] and [`eks`] hold the issuer and audience of each platform's
//! bound service-account token for the [`kubernetes`] recipe.
//!
//! Each JWT recipe's wiring puts its verifier under the strict profile
//! (`axess::profile`) with `ProfileValues::jwt_leeway_only`: the profile's
//! clock-skew tolerance, and no token-type check. These tokens are not access
//! tokens and carry no `at+jwt`, which `ProfileValues::access_token_verifier`
//! would require. The tests use the same wiring.
//!
//! The recipes are `pub` so that an application's integration tests can
//! depend on this crate. The intended use is to copy the source and adjust
//! the SPIFFE path layout to the trust-domain convention.

pub mod eks;
pub mod github_actions;
pub mod gitlab;
pub mod kubernetes;
pub mod openshift;
pub mod shared_secret;
