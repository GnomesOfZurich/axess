//! Identity types for the axess workspace: typed ids and the principal.
//!
//! - **Typed ids** ([`id`], re-exported at the root): [`TenantId`],
//!   [`UserId`], [`DeviceId`], [`SessionId`] and [`EventId`] are `Copy`
//!   newtypes over a `Uuid`. Declare your own (`AccountId`, `OrderId`)
//!   with [`define_id!`]. [`SessionKey`] is the digest of a [`SessionId`]
//!   that a session is stored, registered, recorded and logged under, so
//!   none of those places holds the value the cookie carries.
//! - **Principal**: a [`Principal`] is a [`HumanPrincipal`] (a user behind
//!   a session) or a [`WorkloadPrincipal`] (a service, job or CI runner).
//!   Both carry a [`TenantId`].
//!
//! # Workload ids
//!
//! A [`WorkloadId`] has the
//! [SPIFFE ID](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md)
//! shape `spiffe://<trust-domain>/<path>` whatever vouched for it. The
//! [`Issuer`] says what did: the command line, a JWT-SVID, an X.509-SVID
//! over mTLS, a bearer JWT, or a label of your own.
//!
//! # Dependencies
//!
//! The crate depends on `axess-rng`, `uuid`, `thiserror`, `sha2` and
//! `serde_json`, with no tokio, axum or Cedar. A crate that needs only the
//! principal data (event stamping, log spans, audit) can depend on it
//! instead of axess-core. axess-core adds `SessionResolver`, which reads a
//! [`HumanPrincipal`] from a session, and the `ToCedarEntity` trait.
//!
//! # Text for a log line
//!
//! [`log_text`] decides which outside text must not go raw into a log line
//! or an error ([`log_text::escapes`]: control characters, line and
//! paragraph separators, bidirectional controls, zero-width characters,
//! the byte order mark and the Hangul fillers) and escapes and cuts it
//! ([`log_text::log_safe`]). Every axess crate uses it.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

// The `testing` feature compiles the label-driven id builders and the mock
// resolver. A release build that links it ships those in a production
// binary, and cargo feature unification lets any one dependent switch it on
// for the whole build, so the build refuses by name.
// `allow-testing-in-release` is the named opt-out for a build that means
// it. Every crate with a `testing` feature carries this gate
// (scripts/check-testing-gates.sh).
#[cfg(all(
    feature = "testing",
    not(debug_assertions),
    not(feature = "allow-testing-in-release")
))]
compile_error!(
    "the `testing` feature of axess-identity is enabled in a release build; it ships test \
     doubles in a production binary. Remove the feature from the release build, or enable \
     `allow-testing-in-release` to keep it on purpose."
);

use std::collections::BTreeMap;

pub mod human;
pub mod id;
pub mod log_text;
pub mod resolver;
pub mod session_key;
#[cfg(any(test, feature = "testing"))]
#[cfg_attr(docsrs, doc(cfg(feature = "testing")))]
pub mod testing;
pub mod workload;

pub use human::HumanPrincipal;
pub use id::*;
pub use resolver::{CliResolver, CliResolverBuilder, PrincipalResolver};
pub use session_key::{SESSION_KEY_DOMAIN, SessionKey, SessionKeyError, SessionKeyPrefix};
pub use workload::{TrustDomain, WorkloadId, WorkloadIdComponents, WorkloadPrincipal};

/// An authenticated principal: either a human user or a workload.
///
/// A [`PrincipalResolver`] builds one after authentication succeeds.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "kind", rename_all = "snake_case"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Principal {
    /// A human user behind an authenticated session.
    Human(HumanPrincipal),
    /// A workload: service, batch job, agent, CI runner, etc.
    Workload(WorkloadPrincipal),
}

impl Principal {
    /// The tenant this principal belongs to. A principal has exactly one;
    /// work in another tenant needs another principal.
    pub fn tenant_id(&self) -> &TenantId {
        match self {
            Self::Human(h) => &h.tenant_id,
            Self::Workload(w) => &w.tenant_id,
        }
    }

    /// Key-value attributes the resolver attached, such as mapped JWT
    /// claims. Empty unless the resolver sets them.
    pub fn attributes(&self) -> &BTreeMap<String, serde_json::Value> {
        match self {
            Self::Human(h) => &h.attributes,
            Self::Workload(w) => &w.attributes,
        }
    }
}

/// What vouched for a principal's identity.
///
/// A custom issuer is built only through [`Issuer::custom`], which refuses
/// a built-in label; the variant cannot be written out by hand:
///
/// ```compile_fail,E0308
/// use axess_identity::Issuer;
/// // issuer_custom_variant_not_constructible_outside_crate
/// let _ = Issuer::Custom("oauth".to_string());
/// ```
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "IssuerRepr", try_from = "IssuerRepr"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Issuer {
    /// Identity supplied via CLI args or environment variables.
    /// Trust comes from the operator who started the process.
    Cli,
    /// Identity verified from a SPIFFE JWT-SVID. Trust comes from the
    /// SPIFFE-aware IdP whose JWKS signed the token; the resolver
    /// pinned the trust domain at construction.
    JwtSvid,
    /// Identity verified from a SPIFFE X.509-SVID presented over mTLS.
    /// Trust comes from the TLS layer's chain validation; the resolver
    /// pinned the trust domain and reads the SPIFFE ID from the leaf
    /// certificate's URI SAN.
    Mtls,
    /// Identity verified from a bearer JWT by axess-factors'
    /// [`WorkloadResolver`](https://docs.rs/axess-factors/latest/axess_factors/federation/struct.WorkloadResolver.html),
    /// whose claim-mapping closure turns the verified claims into a
    /// [`WorkloadId`] and tenant slug. Fits any JWT issuer: Kubernetes
    /// service accounts, CI OIDC tokens, a hosted IdP, axess's `LocalIdP`.
    OAuth,
    /// An issuer with your own label, where `"oauth"` is not specific
    /// enough for audit rows or policies. Built by [`Issuer::custom`].
    ///
    /// [`OAuth`]: Self::OAuth
    Custom(CustomLabel),
}

/// The label of an [`Issuer::Custom`]. Its field is private and the only
/// way to make one is [`Issuer::custom`], so every label in a program has
/// passed the format check and is not the wire string of a built-in issuer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomLabel(String);

impl CustomLabel {
    /// The label, as it appears in audit rows and policies.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Issuer {
    /// Every non-custom variant. A custom label equal to one of their wire
    /// strings would be indistinguishable from it in audit rows and policies.
    const BUILT_IN: [Self; 4] = [Self::Cli, Self::JwtSvid, Self::Mtls, Self::OAuth];

    /// Build an [`Issuer::Custom`] with a validated label.
    ///
    /// Examples: `"github_actions"`, `"kubernetes"`, `"local_idp"`.
    ///
    /// # Errors
    ///
    /// [`IdentityError::InvalidComponent`] when the label does not match
    /// `[a-z0-9_]{1,32}` or is a built-in issuer's string (`cli`,
    /// `jwt_svid`, `mtls`, `oauth`).
    pub fn custom(label: impl AsRef<str>) -> Result<Self, IdentityError> {
        let s = label.as_ref();
        if Self::BUILT_IN.iter().any(|built_in| built_in.as_str() == s) {
            return Err(IdentityError::InvalidComponent(format!(
                "Issuer::custom label {s:?} is reserved for a built-in issuer"
            )));
        }
        if s.is_empty() || s.len() > 32 {
            return Err(IdentityError::InvalidComponent(format!(
                "Issuer::custom label length must be 1..=32, got {}",
                s.len()
            )));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(IdentityError::InvalidComponent(format!(
                "Issuer::custom label must match [a-z0-9_], got {s:?}"
            )));
        }
        Ok(Self::Custom(CustomLabel(s.to_string())))
    }

    /// The stable lowercase string for this issuer, used in Cedar
    /// attributes and on the wire.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Cli => "cli",
            Self::JwtSvid => "jwt_svid",
            Self::Mtls => "mtls",
            Self::OAuth => "oauth",
            Self::Custom(label) => label.as_str(),
        }
    }
}

/// Serde wire shape of [`Issuer`]: internally tagged by `kind`, with the
/// custom label carried in a `label` field. (A tagged newtype over a bare
/// string cannot be serialized, so the public enum maps through this.)
/// Deserializing a custom issuer re-runs [`Issuer::custom`], so a stored
/// or wire value cannot carry a label the constructor would refuse.
#[cfg(feature = "serde")]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum IssuerRepr {
    Cli,
    JwtSvid,
    Mtls,
    #[serde(rename = "oauth")]
    OAuth,
    Custom {
        label: String,
    },
}

#[cfg(feature = "serde")]
impl From<Issuer> for IssuerRepr {
    fn from(issuer: Issuer) -> Self {
        match issuer {
            Issuer::Cli => Self::Cli,
            Issuer::JwtSvid => Self::JwtSvid,
            Issuer::Mtls => Self::Mtls,
            Issuer::OAuth => Self::OAuth,
            Issuer::Custom(label) => Self::Custom { label: label.0 },
        }
    }
}

#[cfg(feature = "serde")]
impl TryFrom<IssuerRepr> for Issuer {
    type Error = IdentityError;

    fn try_from(repr: IssuerRepr) -> Result<Self, Self::Error> {
        Ok(match repr {
            IssuerRepr::Cli => Self::Cli,
            IssuerRepr::JwtSvid => Self::JwtSvid,
            IssuerRepr::Mtls => Self::Mtls,
            IssuerRepr::OAuth => Self::OAuth,
            IssuerRepr::Custom { label } => Self::custom(label)?,
        })
    }
}

/// Errors from principal construction and identity parsing.
///
/// `Clone`, so a refusal kept for a request is handed to each reader of it.
#[derive(Debug, Clone, thiserror::Error)]
pub enum IdentityError {
    /// A SPIFFE-ID URI failed validation.
    #[error("invalid SPIFFE identifier: {0}")]
    InvalidSpiffeId(String),

    /// A trust domain string failed validation per the SPIFFE spec.
    #[error("invalid trust domain: {0}")]
    InvalidTrustDomain(String),

    /// An empty or malformed input where one of the WorkloadId
    /// components (service name, tenant slug) was required.
    #[error("invalid workload identifier component: {0}")]
    InvalidComponent(String),

    /// No authenticated identity is available, such as a guest session.
    #[error("no authenticated identity available")]
    NotAuthenticated,

    /// What the resolver had to ask did not answer (a registry, a database,
    /// an agent), so whether the credential stands is not known. The text is
    /// for the log. The caller is let through no more than an unauthenticated
    /// one, and is told to try again: a resolver answers it for a failure of
    /// its own and never for a credential it refuses. The principal steps
    /// escape and cut the text before they log it, so it may quote what a
    /// remote party wrote.
    #[error("the identity could not be resolved: {0}")]
    Unavailable(String),
}

#[cfg(test)]
mod tests;
