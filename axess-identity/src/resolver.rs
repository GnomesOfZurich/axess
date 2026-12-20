//! The [`PrincipalResolver`] trait and the resolvers in this crate.
//!
//! A resolver turns an identity source into a [`Principal`]. This crate has:
//!
//! - [`CliResolver`]: a workload identity from command-line or environment
//!   values, built with [`CliResolverBuilder`], which needs every field.
#![cfg_attr(
    feature = "testing",
    doc = "- [`MockResolver`](crate::testing::MockResolver): testing aid; lives
  in [`crate::testing`]."
)]
#![cfg_attr(
    not(feature = "testing"),
    doc = "- `MockResolver`: testing aid; lives
  in `crate::testing`."
)]
//!
//! axess-core has `SessionResolver` for a session, and axess-factors
//! resolves JWT-SVIDs, mTLS peers and bearer JWTs.

use std::collections::BTreeMap;

use crate::TenantId;

use crate::{IdentityError, Issuer, Principal, TrustDomain, WorkloadId, WorkloadPrincipal};

/// Produces a [`Principal`] from an identity source.
pub trait PrincipalResolver: Send + Sync {
    /// Resolve the principal. An implementation may read a session
    /// (axess-core's `SessionResolver`) or return a value built at
    /// construction (`CliResolver`,
    #[cfg_attr(
        feature = "testing",
        doc = " [`MockResolver`](crate::testing::MockResolver))."
    )]
    #[cfg_attr(not(feature = "testing"), doc = " `MockResolver`).")]
    fn resolve(&self)
    -> impl std::future::Future<Output = Result<Principal, IdentityError>> + Send;
}

/// CLI / environment-sourced workload-identity resolver.
///
/// The operator supplies the trust domain, service name, tenant slug and
/// [`TenantId`]. Every call to [`resolve`](Self::resolve) returns the same
/// `Principal::Workload`, built once.
#[derive(Debug, Clone)]
pub struct CliResolver {
    workload: WorkloadPrincipal,
}

impl CliResolver {
    /// Begin a builder for a [`CliResolver`]. All fields are required
    /// by [`build`](CliResolverBuilder::build).
    pub fn builder() -> CliResolverBuilder {
        CliResolverBuilder::default()
    }

    /// Borrow the resolved workload principal without re-running
    /// `resolve`. Useful for adopter code that needs the typed
    /// principal at sync call sites (e.g. building log spans).
    pub fn workload(&self) -> &WorkloadPrincipal {
        &self.workload
    }

    /// Borrow the resolved workload principal; the same value as
    /// [`workload`](Self::workload), which [`resolve`](Self::resolve)
    /// wraps in [`Principal::Workload`].
    pub fn as_workload_principal(&self) -> &WorkloadPrincipal {
        &self.workload
    }
}

impl PrincipalResolver for CliResolver {
    async fn resolve(&self) -> Result<Principal, IdentityError> {
        Ok(Principal::Workload(self.workload.clone()))
    }
}

/// Builder for [`CliResolver`]. Every field except `attributes` is
/// required; `build()` returns `Err` if any are missing.
#[derive(Debug, Default, Clone)]
pub struct CliResolverBuilder {
    trust_domain: Option<TrustDomain>,
    service_name: Option<String>,
    tenant_id: Option<TenantId>,
    tenant_slug: Option<String>,
    attributes: BTreeMap<String, serde_json::Value>,
}

impl CliResolverBuilder {
    /// Set the trust domain. Required.
    pub fn trust_domain(mut self, value: TrustDomain) -> Self {
        self.trust_domain = Some(value);
        self
    }

    /// Set the service name. Required.
    pub fn service_name(mut self, value: impl Into<String>) -> Self {
        self.service_name = Some(value.into());
        self
    }

    /// Set the typed tenant identifier. Required.
    pub fn tenant_id(mut self, value: TenantId) -> Self {
        self.tenant_id = Some(value);
        self
    }

    /// Set the human-readable tenant slug. Required.
    pub fn tenant_slug(mut self, value: impl Into<String>) -> Self {
        self.tenant_slug = Some(value.into());
        self
    }

    /// Set arbitrary key-value attributes. Optional; defaults to empty.
    pub fn attribute(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.attributes.insert(key.into(), value);
        self
    }

    /// Build the resolver. Validates that every required field is set
    /// and that the resulting [`WorkloadId`] is a valid SPIFFE URI.
    pub fn build(self) -> Result<CliResolver, IdentityError> {
        let trust_domain = self
            .trust_domain
            .ok_or_else(|| IdentityError::InvalidComponent("trust_domain not set".to_string()))?;
        let service_name = self
            .service_name
            .ok_or_else(|| IdentityError::InvalidComponent("service_name not set".to_string()))?;
        let tenant_id = self
            .tenant_id
            .ok_or_else(|| IdentityError::InvalidComponent("tenant_id not set".to_string()))?;
        let tenant_slug = self
            .tenant_slug
            .ok_or_else(|| IdentityError::InvalidComponent("tenant_slug not set".to_string()))?;
        let workload_id = WorkloadId::build(&trust_domain, &service_name, &tenant_slug)?;
        let workload = WorkloadPrincipal {
            workload_id,
            trust_domain,
            issuer: Issuer::Cli,
            tenant_id,
            tenant_slug,
            service_name,
            attributes: self.attributes,
        };
        Ok(CliResolver { workload })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tenant() -> TenantId {
        TenantId::from_bytes([9u8; 16])
    }

    #[cfg_attr(
        miri,
        ignore = "the tokio runtime starts an I/O driver, which Miri does not support"
    )]
    #[tokio::test]
    async fn cli_resolver_builds_workload_principal() {
        let trust = TrustDomain::new("example.org").unwrap();
        let resolver = CliResolver::builder()
            .trust_domain(trust.clone())
            .service_name("compute-worker")
            .tenant_id(sample_tenant())
            .tenant_slug("acme")
            .build()
            .unwrap();
        let principal = resolver.resolve().await.unwrap();
        match principal {
            Principal::Workload(w) => {
                assert_eq!(
                    w.workload_id.as_str(),
                    "spiffe://example.org/compute-worker/acme"
                );
                assert_eq!(w.trust_domain, trust);
                assert_eq!(w.issuer, Issuer::Cli);
                assert_eq!(w.tenant_id, sample_tenant());
                assert_eq!(w.tenant_slug, "acme");
                assert_eq!(w.service_name, "compute-worker");
                assert!(w.attributes.is_empty());
            }
            Principal::Human(_) => panic!("expected Workload principal"),
        }
    }

    #[cfg_attr(
        miri,
        ignore = "the tokio runtime starts an I/O driver, which Miri does not support"
    )]
    #[tokio::test]
    async fn cli_resolver_resolve_is_idempotent() {
        let trust = TrustDomain::new("example.org").unwrap();
        let resolver = CliResolver::builder()
            .trust_domain(trust)
            .service_name("feed-worker")
            .tenant_id(sample_tenant())
            .tenant_slug("acme")
            .build()
            .unwrap();
        let a = resolver.resolve().await.unwrap();
        let b = resolver.resolve().await.unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn cli_resolver_builder_rejects_missing_trust_domain() {
        let err = CliResolver::builder()
            .service_name("compute-worker")
            .tenant_id(sample_tenant())
            .tenant_slug("acme")
            .build()
            .unwrap_err();
        assert!(matches!(err, IdentityError::InvalidComponent(_)));
    }

    #[test]
    fn cli_resolver_builder_rejects_missing_service_name() {
        let trust = TrustDomain::new("example.org").unwrap();
        let err = CliResolver::builder()
            .trust_domain(trust)
            .tenant_id(sample_tenant())
            .tenant_slug("acme")
            .build()
            .unwrap_err();
        assert!(matches!(err, IdentityError::InvalidComponent(_)));
    }

    #[test]
    fn cli_resolver_builder_rejects_missing_tenant_id() {
        let trust = TrustDomain::new("example.org").unwrap();
        let err = CliResolver::builder()
            .trust_domain(trust)
            .service_name("compute-worker")
            .tenant_slug("acme")
            .build()
            .unwrap_err();
        assert!(matches!(err, IdentityError::InvalidComponent(_)));
    }

    #[test]
    fn cli_resolver_builder_rejects_missing_tenant_slug() {
        let trust = TrustDomain::new("example.org").unwrap();
        let err = CliResolver::builder()
            .trust_domain(trust)
            .service_name("compute-worker")
            .tenant_id(sample_tenant())
            .build()
            .unwrap_err();
        assert!(matches!(err, IdentityError::InvalidComponent(_)));
    }

    #[test]
    fn cli_resolver_builder_rejects_invalid_service_name() {
        let trust = TrustDomain::new("example.org").unwrap();
        let err = CliResolver::builder()
            .trust_domain(trust)
            .service_name("compute worker")
            .tenant_id(sample_tenant())
            .tenant_slug("acme")
            .build()
            .unwrap_err();
        assert!(matches!(err, IdentityError::InvalidComponent(_)));
    }

    #[cfg_attr(
        miri,
        ignore = "the tokio runtime starts an I/O driver, which Miri does not support"
    )]
    #[tokio::test]
    async fn cli_resolver_carries_attributes() {
        let trust = TrustDomain::new("example.org").unwrap();
        let resolver = CliResolver::builder()
            .trust_domain(trust)
            .service_name("compute-worker")
            .tenant_id(sample_tenant())
            .tenant_slug("acme")
            .attribute("worker_pid", serde_json::json!(12345))
            .attribute("hostname", serde_json::json!("worker-1.local"))
            .build()
            .unwrap();
        let workload = resolver.workload();
        assert_eq!(workload.attributes.len(), 2);
        assert_eq!(workload.attributes["worker_pid"], serde_json::json!(12345));
    }
}
