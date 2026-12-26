//! Amazon EKS service-account tokens, on the [`kubernetes`](crate::kubernetes) recipe.
//!
//! EKS is Kubernetes here: the token is the bound service-account token with
//! the same `kubernetes.io` claim block, so the mapper, the claim structs and
//! [`SaUidPins`](crate::kubernetes::SaUidPins) are the Kubernetes ones. What
//! differs is the issuer and the audience.
//!
//! - Issuer: every EKS cluster has its own public OIDC issuer,
//!   `https://oidc.eks.<region>.amazonaws.com/id/<cluster id>` (see
//!   [`issuer`]; `aws eks describe-cluster --name <c> --query
//!   cluster.identity.oidc.issuer` prints it). The keys are at
//!   `<issuer>/keys`. The cluster id makes the issuer unique, so unlike a
//!   default OpenShift cluster the issuer alone names the cluster.
//! - Audience: the IAM roles for service accounts webhook projects a token for
//!   [`IRSA_AUDIENCE`], the AWS STS audience. Keep that token for STS. To call
//!   your own service, project a second token with your own audience (a
//!   `projected` volume with a `serviceAccountToken` source and `audience:
//!   axess-platform`) and pin that on the verifier.
//!
//! ```
//! use std::sync::Arc;
//!
//! use axess::profile::SecurityProfile;
//! use axess_example_workload_identity::eks;
//! use axess_example_workload_identity::kubernetes::K8sCustomClaims;
//! use axess_factors::jwt::verifier::JwtVerifier;
//!
//! # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/doc_token/mod.rs"));
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let clock = Arc::new(axess_clock::testing::MockClock::at_reference());
//! # let cluster = ExampleIssuer::new(&eks::issuer("eu-west-1", "ABCDEF0123456789"));
//! # let account = serde_json::json!({ "name": "worker", "uid": "5f6e1c0a-1b2c-4d3e-8f4a-5b6c7d8e9f0a" });
//! # let claims = serde_json::json!({ "namespace": "payments", "serviceaccount": account });
//! # let token_for = |audience| cluster.token(audience, serde_json::json!({ "kubernetes.io": claims }));
//! # let cluster_jwks_handle = cluster.jwks();
//! # let (projected_token, irsa_token) = (token_for("axess-platform"), token_for(eks::IRSA_AUDIENCE));
//! // Under the strict profile's clock-skew tolerance. Not
//! // `access_token_verifier`: these tokens are not access tokens and carry
//! // no `at+jwt` type.
//! let verifier = Arc::new(
//!     SecurityProfile::Strict.values().jwt_leeway_only(
//!         JwtVerifier::new(cluster_jwks_handle)
//! #           .with_clock(clock)
//!             .with_issuer(eks::issuer("eu-west-1", "ABCDEF0123456789"))
//!             .with_audience("axess-platform"),
//!     ),
//! );
//! // then k8s_sa_mapper_pinned(pins) as in the kubernetes module
//!
//! assert!(verifier.verify::<K8sCustomClaims>(&projected_token).await.is_ok());
//! // The token the IRSA webhook projects is for AWS STS, not for this service.
//! assert!(verifier.verify::<K8sCustomClaims>(&irsa_token).await.is_err());
//! # Ok(())
//! # }
//! ```

/// The audience of the token the IRSA webhook projects, meant for AWS STS.
pub const IRSA_AUDIENCE: &str = "sts.amazonaws.com";

/// The OIDC issuer URL of an EKS cluster in `region` with this cluster id.
pub fn issuer(region: &str, cluster_id: &str) -> String {
    format!("https://oidc.eks.{region}.amazonaws.com/id/{cluster_id}")
}
