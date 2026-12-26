//! Generic workload-identity resolver.
//!
//! Verifies a bearer JWT against a configured
//! [`super::super::jwt::verifier::JwtVerifier`] and dispatches the
//! verified claims through a caller-supplied claim-mapping closure to
//! produce a [`WorkloadMapping`]. The resolver then wraps the mapped
//! identity in a [`axess_identity::Principal::Workload`] with the
//! caller-supplied [`axess_identity::Issuer`] and the pinned trust
//! domain.
//!
//! Use this for **every** JWT-bearer workload identity flow; GitHub
//! Actions OIDC, Kubernetes service-account projected tokens, GitLab CI
//! OIDC, CircleCI / Buildkite OIDC, Okta / Azure AD / Auth0, axess's
//! own `LocalIdP`, internal token formats, etc. Different IdPs put the
//! identity in different claims (`sub`, `azp`, `client_id`, a custom
//! `service`, …); rather than baking one convention into axess, the
//! adopter supplies a small claim type + mapping closure per issuer.
//! The resolver handles JWT verification + `Principal` construction; the
//! closure handles claim → identity-components (service name, tenant slug,
//! attributes).
//!
//! The resolver builds the [`WorkloadId`] itself, from its own expected trust
//! domain and the mapped service and tenant slug, and derives the
//! [`TenantId`] from the verified claims' slug through the lookup it was
//! given, refusing a slug the lookup does not know. The mapper cannot choose
//! the trust domain or the tenant. The separation between issuers is still
//! the verifier's `iss` and `aud` pins.
//!
//! # SPIFFE-spec adapter
//!
#![cfg_attr(
    feature = "jwt-svid",
    doc = "[`JwtSvidResolver`](crate::jwt::svid::JwtSvidResolver)"
)]
#![cfg_attr(not(feature = "jwt-svid"), doc = "`JwtSvidResolver`")]
//! (`jwt-svid` feature) is the one exception: it
//! implements the SPIFFE JWT-SVID *spec* (mandatory `spiffe://` URI format
//! in `sub`, trust-domain extracted from the URI, etc.), not only a claim
//! shape. Use it when the IdP advertises SPIFFE compliance.
//!
//! # Recipes for common issuers
//!
//! See the `axess-example-workload-identity` crate for ready-made
//! claim parsers + mappers for GitHub Actions, GitLab CI and Kubernetes
//! service-account tokens (with the Amazon EKS and OpenShift issuers on the
//! Kubernetes recipe). Adopters copy the recipe that matches their
//! IdP into their own code and wire it up against the resolver here.

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Arc;

use axess_identity::{
    IdentityError, Issuer, Principal, PrincipalResolver, TenantId, TrustDomain, WorkloadId,
    WorkloadPrincipal,
};
use serde::de::DeserializeOwned;

use crate::jwt::verifier::{
    JtiReplayStore, JwtVerifier, NoReplay, VerifiedClaims, verifier_is_pinned,
};

/// The adopter's registry: a tenant slug to its typed id, `None` when unknown.
type TenantLookup = Arc<dyn Fn(&str) -> Option<TenantId> + Send + Sync>;

/// Output of the caller-supplied claim-mapping closure.
///
/// The closure builds these from the verified JWT claims; the resolver
/// builds the [`WorkloadId`] from them under its own trust domain, looks the
/// tenant up from the slug, and wraps the result into a
/// [`Principal::Workload`].
#[derive(Debug, Clone)]
pub struct WorkloadMapping {
    /// Service name component (second SPIFFE path segment).
    pub service_name: String,
    /// Tenant slug component (third SPIFFE path segment). The resolver's
    /// tenant lookup turns it into the typed [`TenantId`]; a slug the lookup
    /// does not know refuses the token.
    pub tenant_slug: String,
    /// Provider-specific attributes preserved on the resulting
    /// [`WorkloadPrincipal::attributes`]; useful for Cedar policies
    /// conditioning on issuer-specific metadata (org, environment,
    /// scope set, …).
    pub attributes: BTreeMap<String, serde_json::Value>,
}

/// Generic workload-identity resolver.
///
/// Construction is per-request. The wrapped [`JwtVerifier`] is the
/// long-lived shared instance configured at process startup with the
/// IdP's JWKS handle, expected `iss`, and expected `aud`.
///
/// ```
/// use axess_factors::federation::workload::{WorkloadMapping, WorkloadResolver};
/// use axess_factors::jwt::verifier::{JwtVerifier, VerifiedClaims};
/// use axess_identity::{IdentityError, Issuer, Principal, PrincipalResolver, TrustDomain};
/// use std::collections::{BTreeMap, HashMap};
/// use std::sync::{Arc, RwLock};
///
/// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/doc_issuer/mod.rs"));
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let idp = ExampleIssuer::new()?;
/// # let jwks_handle = Arc::new(RwLock::new(idp.jwks()?));
/// # let clock = Arc::new(axess_clock::testing::MockClock::at_reference());
/// # let tenants = HashMap::from([("acme".to_owned(), axess_identity::testing::tenant("acme"))]);
/// # let token = idp.token(serde_json::json!({ "sub": "acme:billing" }))?;
/// // Startup wiring:
/// let verifier = Arc::new(
///     JwtVerifier::new(jwks_handle)
/// #         .with_clock(clock)
///         .with_issuer("https://idp.example.com")
///         .with_audience("example-api"),
/// );
/// let trust_domain = TrustDomain::new("idp.example.com")?;
///
/// // Per request: the tenant registry (a cached slug → TenantId map) is the
/// // lookup, and a claim mapper pulls the workload identity from `sub`.
/// let resolver = WorkloadResolver::new(
///     verifier.clone(),
///     trust_domain.clone(),
///     move |slug: &str| tenants.get(slug).copied(),
///     Issuer::OAuth, // or `Issuer::custom("github_actions")?`
///     token,
///     // This issuer writes `<tenant>:<service>` in `sub`.
///     |claims: &VerifiedClaims<serde_json::Value>| {
///         let (tenant_slug, service) = claims
///             .sub
///             .as_deref()
///             .and_then(|sub| sub.split_once(':'))
///             .ok_or_else(|| IdentityError::InvalidComponent("no service in sub".into()))?;
///         Ok(WorkloadMapping {
///             service_name: service.to_string(),
///             tenant_slug: tenant_slug.to_string(),
///             attributes: BTreeMap::new(),
///         })
///     },
/// );
/// let Principal::Workload(workload) = resolver.resolve().await? else {
///     return Err("not a workload".into());
/// };
/// assert_eq!(workload.workload_id.to_string(), "spiffe://idp.example.com/billing/acme");
/// # Ok(())
/// # }
/// ```
pub struct WorkloadResolver<C, F, R = NoReplay>
where
    C: DeserializeOwned + Send + Sync + 'static,
    F: Fn(&VerifiedClaims<C>) -> Result<WorkloadMapping, IdentityError> + Send + Sync,
    R: JtiReplayStore,
{
    verifier: Arc<JwtVerifier<R>>,
    expected_trust_domain: TrustDomain,
    tenant_lookup: TenantLookup,
    issuer: Issuer,
    token: String,
    claim_mapper: F,
    marker: PhantomData<fn() -> C>,
}

impl<C, F, R> WorkloadResolver<C, F, R>
where
    C: DeserializeOwned + Send + Sync + 'static,
    F: Fn(&VerifiedClaims<C>) -> Result<WorkloadMapping, IdentityError> + Send + Sync,
    R: JtiReplayStore,
{
    /// Construct a resolver. JWT-level validation (signature, `iss`,
    /// `aud`, `exp`, `nbf`, algorithm allowlist) is delegated to the
    /// wrapped [`JwtVerifier`], which must pin both an issuer and an
    /// audience: resolving through a verifier that pins either of them
    /// loosely answers `NotAuthenticated`, as
    #[cfg_attr(
        feature = "jwt-svid",
        doc = " [`JwtSvidResolver`](crate::jwt::svid::JwtSvidResolver)"
    )]
    #[cfg_attr(not(feature = "jwt-svid"), doc = " `JwtSvidResolver`")]
    /// (`jwt-svid` feature) does. The claim-mapping closure
    /// is invoked on successful verification. The `issuer` parameter is
    /// recorded verbatim on the resulting [`WorkloadPrincipal`] for audit
    /// attribution; use [`Issuer::OAuth`] for generic JWT-bearer flows
    /// or [`Issuer::Custom`] with a stable short label
    /// (e.g. `"github_actions"`, `"kubernetes"`) when audit logs need
    /// finer granularity.
    ///
    /// `tenant_lookup` maps the mapped `tenant_slug` to the typed
    /// [`TenantId`] (typically a cached `HashMap<String, TenantId>`); the
    /// resolver calls it on the slug of the *verified* claims and refuses
    /// the token with [`IdentityError::NotAuthenticated`] when it answers
    /// `None`. `expected_trust_domain` is the domain of the resulting
    /// [`WorkloadId`], which the resolver builds itself.
    pub fn new(
        verifier: Arc<JwtVerifier<R>>,
        expected_trust_domain: TrustDomain,
        tenant_lookup: impl Fn(&str) -> Option<TenantId> + Send + Sync + 'static,
        issuer: Issuer,
        token: impl Into<String>,
        claim_mapper: F,
    ) -> Self {
        Self {
            verifier,
            expected_trust_domain,
            tenant_lookup: Arc::new(tenant_lookup),
            issuer,
            token: token.into(),
            claim_mapper,
            marker: PhantomData,
        }
    }
}

impl<C, F, R> PrincipalResolver for WorkloadResolver<C, F, R>
where
    C: DeserializeOwned + Send + Sync + 'static,
    F: Fn(&VerifiedClaims<C>) -> Result<WorkloadMapping, IdentityError> + Send + Sync,
    R: JtiReplayStore + 'static,
{
    async fn resolve(&self) -> Result<Principal, IdentityError> {
        // A workload token is only meaningful for the audience it names, and
        // a shared issuer makes `aud` the only separation between services,
        // so a verifier that pins neither is refused before the token is read.
        if !verifier_is_pinned(&self.verifier, "WorkloadResolver") {
            return Err(IdentityError::NotAuthenticated);
        }
        let claims = self.verifier.verify::<C>(&self.token).await.map_err(|e| {
            tracing::debug!(error = %e, "WorkloadResolver: JWT verification failed");
            e.into_identity_error()
        })?;

        let mapped = (self.claim_mapper)(&claims)?;

        // The tenant is the registry's answer for the verified claims' own
        // slug, never a value the caller supplied before the token was read.
        let Some(tenant_id) = (self.tenant_lookup)(&mapped.tenant_slug) else {
            tracing::warn!("WorkloadResolver: tenant slug is not in the registry");
            return Err(IdentityError::NotAuthenticated);
        };

        // The id is built here, under the resolver's own trust domain, from
        // the mapped service and slug: the mapper cannot name another domain.
        let workload_id = WorkloadId::build(
            &self.expected_trust_domain,
            &mapped.service_name,
            &mapped.tenant_slug,
        )?;

        Ok(Principal::Workload(WorkloadPrincipal {
            workload_id,
            trust_domain: self.expected_trust_domain.clone(),
            issuer: self.issuer.clone(),
            tenant_id,
            tenant_slug: mapped.tenant_slug,
            service_name: mapped.service_name,
            attributes: mapped.attributes,
        }))
    }
}

#[cfg(test)]
mod tests;
