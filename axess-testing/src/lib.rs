#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Test fixtures for applications built on axess, kept out of every
//! production dependency graph.
//!
//! Take this crate as a **dev-dependency** only. It carries a mock HTTP server
//! (`wiremock`) and an RSA implementation with a published timing advisory
//! (`rsa`), neither of which belongs in a release build; the workspace's
//! dependency policy admits `wiremock` only as a dev-dependency.
//!
//! - [`cookie_fields`]: the `Cookie` fields a browser may send beside a
//!   server's own cookie, for every reader of them.
//! - [`durations`]: extreme durations (zero, the edges of the signed spans'
//!   ranges, the largest `Duration`), for table-driven tests of every TTL
//!   and interval.
//! - [`ipv6_forms`]: the IPv6 address forms that carry an IPv4 address or
//!   share a `/64`, for address screens and throttles.
//! - [`jwk_uses`]: what a key may be used for by its `use` and `key_ops`, for
//!   every path that verifies a signature with a published key.
//! - [`mock_tracing`]: capture `tracing` events, or the lines a formatter
//!   prints, and assert on them.
//! - [`oauth_wiremock`]: an OIDC discovery document, a JWKS endpoint and an
//!   RSA key pair for a `wiremock` identity provider.
//! - [`readiness`]: an inner `tower` service that is pending or fails when
//!   asked whether it is ready, for a test that a middleware passes that on.
//! - [`stall`]: a gate and a never-completing future, for tests that cancel
//!   a request at a chosen await point.
//! - [`stopwatch`]: the real duration of real work, the one reading of the
//!   machine's clock a test makes.
//! - [`uri_name_forms`]: the forms a certificate's URI name can be written in,
//!   of which DER has one, for tests of a reader of certificates.

pub mod cookie_fields;
pub mod durations;
pub mod ipv6_forms;
pub mod jwk_uses;
pub mod mock_tracing;
pub mod oauth_wiremock;
pub mod readiness;
pub mod signing_leaf_forms;
pub mod stall;
pub mod stopwatch;
pub mod uri_name_forms;
