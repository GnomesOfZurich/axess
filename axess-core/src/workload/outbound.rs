//! Outbound workload identity. axess as the *initiator* of an
//! authentication interaction, presenting its own credentials to a 3rd
//! party. Where the inbound resolvers under
#![cfg_attr(feature = "jwt-svid", doc = "[`axess_factors::jwt::svid`],")]
#![cfg_attr(not(feature = "jwt-svid"), doc = "`axess_factors::jwt::svid`,")]
#![cfg_attr(feature = "mtls", doc = "[`axess_factors::mtls`],")]
#![cfg_attr(not(feature = "mtls"), doc = "`axess_factors::mtls`,")]
//! and
#![cfg_attr(
    any(
        feature = "jwt",
        feature = "local-idp",
        feature = "oauth",
        feature = "outbound-oauth",
        feature = "device-keys"
    ),
    doc = "[`axess_factors::federation`]"
)]
#![cfg_attr(
    not(any(
        feature = "jwt",
        feature = "local-idp",
        feature = "oauth",
        feature = "outbound-oauth",
        feature = "device-keys"
    )),
    doc = "`axess_factors::federation`"
)]
//! verify incoming workload
//! credentials, this module mints and presents axess's own.
//!
//! - `oauth_client::OutboundOAuthClient`: OAuth `client_credentials`
//!   with optional `private_key_jwt` (RFC 7523) client assertion. Gated
//!   on `outbound-oauth`.
//! - `mtls_client::OutboundMtlsClient`: present axess's own X509
//!   client cert on outbound TLS handshakes. Constructs a
//!   `rustls::ClientConfig` ready for reqwest / hyper / tokio-rustls.
//!   Gated on `outbound-mtls`.
//! - `cloud_sts`: exchange a federated workload-identity token for
//!   cloud-provider temporary credentials (AWS STS, GCP WIF, Azure
//!   FIC). Per-cloud flags `aws-sts`, `gcp-wif`, `azure-fic`; umbrella
//!   `cloud-sts` enables all three.
//!
//! With the `spire` feature, the certificate `mtls_client` presents and the
//! token the cloud exchanges take can come from a local SPIRE agent and be
//! rotated by it: see `crate::workload::spire`.
//!
//! Adopters with market-data vendors, broker REST APIs (PSD2 / FAPI
//! 2.0), webhook receivers, or any 3rd-party API that wants axess to
//! authenticate as itself reach for these primitives. For "act on a
//! user's behalf at a 3rd party" (mailbox / calendar / CRM delegation),
//! see
#![cfg_attr(
    any(feature = "delegated-stored", feature = "delegated-exchange"),
    doc = "[`crate::delegated`]."
)]
#![cfg_attr(
    not(any(feature = "delegated-stored", feature = "delegated-exchange")),
    doc = "`crate::delegated`."
)]

#[cfg(any(feature = "aws-sts", feature = "gcp-wif", feature = "azure-fic"))]
pub mod cloud_sts;
#[cfg(feature = "outbound-mtls")]
pub mod mtls_client;
#[cfg(feature = "outbound-oauth")]
pub mod oauth_client;
