//! OpenShift bound service-account tokens, on the [`kubernetes`](crate::kubernetes) recipe.
//!
//! OpenShift is Kubernetes here: the token is the same bound service-account
//! token with the same `kubernetes.io` claim block, so the mapper, the claim
//! structs and [`SaUidPins`](crate::kubernetes::SaUidPins) are the
//! Kubernetes ones. What differs is the issuer and the audience.
//!
//! - Issuer: an OpenShift 4 cluster signs with the issuer in its
//!   `Authentication` resource (`oc get authentication cluster -o
//!   jsonpath='{.spec.serviceAccountIssuer}'`). Unless an administrator set
//!   one, that is [`DEFAULT_ISSUER`], the same string for every default
//!   cluster, so the issuer separates no clusters: the JWKS you fetch
//!   (`oc get --raw /openid/v1/jwks`) and the audience do. A cluster
//!   with a custom or cloud-STS issuer (ROSA, workload identity on Azure Red
//!   Hat OpenShift) publishes its keys at that URL instead.
//! - Audience: a pod's default token is for [`DEFAULT_AUDIENCE`], the API
//!   server. Never verify that: any pod on the cluster holds such a token. Ask
//!   for your own audience in the pod spec (a `projected` volume with a
//!   `serviceAccountToken` source and `audience: axess-platform`) and pin it
//!   on the verifier.
//!
//! ```
//! use std::sync::Arc;
//!
//! use axess::profile::SecurityProfile;
//! use axess_example_workload_identity::openshift;
//! use axess_example_workload_identity::kubernetes::K8sCustomClaims;
//! use axess_factors::jwt::verifier::JwtVerifier;
//!
//! # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/doc_token/mod.rs"));
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let clock = Arc::new(axess_clock::testing::MockClock::at_reference());
//! # let cluster = ExampleIssuer::new(openshift::DEFAULT_ISSUER);
//! # let account = serde_json::json!({ "name": "worker", "uid": "5f6e1c0a-1b2c-4d3e-8f4a-5b6c7d8e9f0a" });
//! # let claims = serde_json::json!({ "namespace": "payments", "serviceaccount": account });
//! # let token_for = |audience| cluster.token(audience, serde_json::json!({ "kubernetes.io": claims }));
//! # let cluster_jwks_handle = cluster.jwks();
//! # let (projected_token, default_token) = (token_for("axess-platform"), token_for(openshift::DEFAULT_AUDIENCE));
//! // Under the strict profile's clock-skew tolerance. Not
//! // `access_token_verifier`: these tokens are not access tokens and carry
//! // no `at+jwt` type.
//! let verifier = Arc::new(
//!     SecurityProfile::Strict.values().jwt_leeway_only(
//!         JwtVerifier::new(cluster_jwks_handle)
//! #           .with_clock(clock)
//!             .with_issuer(openshift::DEFAULT_ISSUER)
//!             .with_audience("axess-platform"),
//!     ),
//! );
//! // then k8s_sa_mapper_pinned(pins) as in the kubernetes module
//!
//! assert!(verifier.verify::<K8sCustomClaims>(&projected_token).await.is_ok());
//! // A pod's default token is for the API server, not for this service.
//! assert!(verifier.verify::<K8sCustomClaims>(&default_token).await.is_err());
//! # Ok(())
//! # }
//! ```

/// The service-account issuer of a default OpenShift 4 cluster.
pub const DEFAULT_ISSUER: &str = "https://kubernetes.default.svc";

/// The audience of a pod's default token: the API server. Do not accept it.
pub const DEFAULT_AUDIENCE: &str = "https://kubernetes.default.svc";
