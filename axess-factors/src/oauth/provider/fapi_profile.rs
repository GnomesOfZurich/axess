//! Switching the FAPI 2.0 profile on: the sender constraint, the JWS policy
//! of the ID token and the client assertion, and the JARM response check.
//!
//! DPoP under the profile is the provider's one DPoP switch (see
//! [`dpop`](super::dpop)) turned on; the profile adds its own rules on top:
//! no client secret, PAR, the ID-token limits, JARM.
//!
//! [`OAuthProviderBuilder::with_fapi`](super::OAuthProviderBuilder::with_fapi)
//! records the profile and
//! [`OAuthProviderBuilder::build`](super::OAuthProviderBuilder::build) applies
//! it through the checks here. It either returns a provider whose token
//! requests are sender-constrained, whose client authenticates without a
//! secret and whose ID tokens are checked against the profile, or an error
//! naming what is missing; there is no half-enabled state.

use super::OAuthProviderConfig;
use super::fresh_keys::ID_TOKEN_MAX_RSA_BITS;
use crate::client_assertion::ClientAssertionSigner;
use crate::jwt::policy::JwsPolicy;
use crate::oauth::types::*;
use jsonwebtoken::Algorithm;
use openidconnect::core::CoreJwsSigningAlgorithm;

/// The `mtls_endpoint_aliases` of the discovery document (RFC 8705 §5): the
/// endpoints a client that authenticates with a certificate must use, since
/// the ordinary ones may not ask for it.
#[derive(Debug, Clone, Default)]
pub(crate) struct MtlsAliases {
    pub(super) token_endpoint: Option<String>,
    pub(super) userinfo_endpoint: Option<String>,
    pub(super) revocation_endpoint: Option<String>,
    pub(super) pushed_authorization_request_endpoint: Option<String>,
    pub(super) device_authorization_endpoint: Option<String>,
}

impl MtlsAliases {
    /// Read the aliases out of the raw discovery document.
    pub(super) fn from_document(raw: &serde_json::Value) -> Self {
        let get = |name: &str| {
            raw.get("mtls_endpoint_aliases")
                .and_then(|a| a.get(name))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        Self {
            token_endpoint: get("token_endpoint"),
            userinfo_endpoint: get("userinfo_endpoint"),
            revocation_endpoint: get("revocation_endpoint"),
            pushed_authorization_request_endpoint: get("pushed_authorization_request_endpoint"),
            device_authorization_endpoint: get("device_authorization_endpoint"),
        }
    }
}

/// The JOSE algorithm of an algorithm the ID-token verifier names, for those
/// a [`JwsPolicy`] can hold.
fn jose(algorithm: &CoreJwsSigningAlgorithm) -> Option<Algorithm> {
    use CoreJwsSigningAlgorithm as O;
    Some(match algorithm {
        O::RsaSsaPkcs1V15Sha256 => Algorithm::RS256,
        O::RsaSsaPkcs1V15Sha384 => Algorithm::RS384,
        O::RsaSsaPkcs1V15Sha512 => Algorithm::RS512,
        O::RsaSsaPssSha256 => Algorithm::PS256,
        O::RsaSsaPssSha384 => Algorithm::PS384,
        O::RsaSsaPssSha512 => Algorithm::PS512,
        O::EcdsaP256Sha256 => Algorithm::ES256,
        O::EcdsaP384Sha384 => Algorithm::ES384,
        O::EdDsa => Algorithm::EdDSA,
        _ => return None,
    })
}

/// The algorithm the ID-token verifier names for a JOSE algorithm a
/// [`JwsPolicy`] holds.
fn openid(algorithm: Algorithm) -> Option<CoreJwsSigningAlgorithm> {
    use CoreJwsSigningAlgorithm as O;
    Some(match algorithm {
        Algorithm::RS256 => O::RsaSsaPkcs1V15Sha256,
        Algorithm::RS384 => O::RsaSsaPkcs1V15Sha384,
        Algorithm::RS512 => O::RsaSsaPkcs1V15Sha512,
        Algorithm::PS256 => O::RsaSsaPssSha256,
        Algorithm::PS384 => O::RsaSsaPssSha384,
        Algorithm::PS512 => O::RsaSsaPssSha512,
        Algorithm::ES256 => O::EcdsaP256Sha256,
        Algorithm::ES384 => O::EcdsaP384Sha384,
        Algorithm::EdDSA => O::EdDsa,
        _ => return None,
    })
}

/// The JOSE names of `advertised`, for an error message: each as the
/// discovery document spells it.
fn names(advertised: &[CoreJwsSigningAlgorithm]) -> String {
    if advertised.is_empty() {
        return "none".to_string();
    }
    advertised
        .iter()
        .map(|a| match serde_json::to_value(a) {
            Ok(serde_json::Value::String(name)) => name,
            _ => format!("{a:?}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether `algorithm` is an RSA one: `RS256`, `RS384`, `RS512`, `PS256`,
/// `PS384` or `PS512`.
fn is_rsa(algorithm: &CoreJwsSigningAlgorithm) -> bool {
    use CoreJwsSigningAlgorithm as O;
    matches!(
        algorithm,
        O::RsaSsaPkcs1V15Sha256
            | O::RsaSsaPkcs1V15Sha384
            | O::RsaSsaPkcs1V15Sha512
            | O::RsaSsaPssSha256
            | O::RsaSsaPssSha384
            | O::RsaSsaPssSha512
    )
}

/// Whether the ID-token verifier checks `algorithm` with the client secret:
/// `HS256`, `HS384` and `HS512`.
fn keyed_by_the_client_secret(algorithm: &CoreJwsSigningAlgorithm) -> bool {
    use CoreJwsSigningAlgorithm as O;
    matches!(algorithm, O::HmacSha256 | O::HmacSha384 | O::HmacSha512)
}

/// What an ID token verifies under: the algorithms of `policy` that the IdP
/// advertises for ID tokens (`id_token_signing_alg_values_supported`), so a
/// token verifies only under an algorithm both name, never under the
/// advertised list alone; then, when `client_secret` is set, the `HS256`,
/// `HS384` and `HS512` it advertises, which the verifier keys by the client
/// secret.
///
/// # Errors
///
/// [`OAuthError::Config`] naming both lists when that leaves no algorithm:
/// every ID token would be refused at the first login. Also when an RSA
/// algorithm is left and the policy's RSA floor is above
/// [`ID_TOKEN_MAX_RSA_BITS`]: the verifier reads no key that large, so every
/// RSA-signed ID token would be refused.
pub(super) fn id_token_algorithms(
    policy: &JwsPolicy,
    advertised: &[CoreJwsSigningAlgorithm],
    client_secret: bool,
) -> Result<Vec<CoreJwsSigningAlgorithm>, OAuthError> {
    let mut algorithms: Vec<CoreJwsSigningAlgorithm> = policy
        .restrict_to(advertised.iter().filter_map(jose))
        .map(|narrowed| narrowed.algorithms().filter_map(openid).collect())
        .unwrap_or_default();
    if client_secret {
        algorithms.extend(
            advertised
                .iter()
                .filter(|a| keyed_by_the_client_secret(a))
                .cloned(),
        );
    }
    let rsa: Vec<CoreJwsSigningAlgorithm> =
        algorithms.iter().filter(|a| is_rsa(a)).cloned().collect();
    if policy.min_rsa_bits() > ID_TOKEN_MAX_RSA_BITS && !rsa.is_empty() {
        return Err(OAuthError::Config(format!(
            "the provider's JWS policy ({policy}) admits ID tokens signed with {}, and the \
             ID-token verifier reads no RSA key over {ID_TOKEN_MAX_RSA_BITS} bits: no such ID \
             token could verify. Lower the policy's RSA floor to {ID_TOKEN_MAX_RSA_BITS} bits or \
             leave the RSA algorithms out of it",
            names(&rsa)
        )));
    }
    if !algorithms.is_empty() {
        return Ok(algorithms);
    }
    let symmetric = if client_secret {
        ", nor any of HS256, HS384 and HS512"
    } else {
        ""
    };
    Err(OAuthError::Config(format!(
        "the IdP advertises the ID token algorithms {}, and the provider's JWS policy \
         ({policy}) accepts none of them{symmetric}: no ID token could verify",
        names(advertised)
    )))
}

/// An HTTP client that presents the client certificate on every TLS
/// handshake, built by the egress policy discovery ran under as a client
/// that carries credentials: no redirects, a 30 second timeout and a
/// connect timeout of at most thirty seconds, and under a screened policy
/// no connection to a reserved address and no proxy from the environment.
pub(super) fn mtls_client(
    policy: &crate::egress::EgressPolicy,
    cert_path: &str,
    key_path: &str,
) -> Result<reqwest::Client, OAuthError> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let invalid = |e: &dyn std::fmt::Display| {
        OAuthError::Config(format!("mTLS client certificate or key invalid: {e}"))
    };
    let cert_pem = std::fs::read(cert_path)
        .map_err(|e| OAuthError::Config(format!("mTLS client certificate unreadable: {e}")))?;
    let key_pem = zeroize::Zeroizing::new(
        std::fs::read(key_path)
            .map_err(|e| OAuthError::Config(format!("mTLS client key unreadable: {e}")))?,
    );
    let chain = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| invalid(&e))?;
    if chain.is_empty() {
        return Err(invalid(&"the certificate file holds no certificate"));
    }
    let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| invalid(&e))?;
    policy
        .build_credential_client(|settings| {
            settings
                .timeout(std::time::Duration::from_secs(30))
                .client_certificate(chain, key)
        })
        .map(crate::egress::EgressClient::into_inner)
        .map_err(|e| OAuthError::Config(format!("mTLS HTTP client build failed: {e}")))
}

/// The FAPI profile's demands on the client (FAPI 2.0 section 5.3.1.1): it
/// authenticates by an assertion or by its certificate (RFC 8705 section
/// 2.1), never by a shared secret, its authorization requests are pushed,
/// and an assertion is signed under the profile's JWS policy.
pub(super) fn check_client_and_par(
    config: &FapiConfig,
    signer: Option<&ClientAssertionSigner>,
    has_par_endpoint: bool,
) -> Result<(), OAuthError> {
    if !has_par_endpoint {
        return Err(OAuthError::Config(
            "FAPI 2.0 requires pushed_authorization_request_endpoint in provider metadata \
             or with_par_endpoint"
                .to_string(),
        ));
    }
    let mtls = matches!(config.sender_constraint, SenderConstraint::Mtls { .. });
    if signer.is_none() && !mtls {
        return Err(OAuthError::Config(
            "FAPI 2.0 does not allow a client secret: authenticate the client by \
             private_key_jwt (with_private_key_jwt or discover_with_private_key_jwt) \
             or by mTLS (SenderConstraint::Mtls)"
                .to_string(),
        ));
    }
    match signer {
        Some(signer) => check_assertion_signer(&config.jws_policy, signer),
        None => Ok(()),
    }
}

/// A client assertion under the FAPI profile (FAPI 2.0 section 5.4): signed
/// with an algorithm of `policy`, by an RSA key of at least its floor.
///
/// The size is [`ClientAssertionSigner::rsa_bits`]: exact for a key read
/// from PEM, in whole bytes for one given as an `EncodingKey`.
fn check_assertion_signer(
    policy: &JwsPolicy,
    signer: &ClientAssertionSigner,
) -> Result<(), OAuthError> {
    let algorithm = signer.algorithm();
    if !policy.allows(algorithm) {
        return Err(OAuthError::Config(format!(
            "the FAPI profile's JWS policy is {policy}: a client assertion signed with \
             {algorithm:?} is outside it"
        )));
    }
    match signer.rsa_bits() {
        Some(bits) if bits < policy.min_rsa_bits() => Err(OAuthError::Config(format!(
            "the client assertion's RSA key is {bits} bits, under the FAPI profile's \
             {}-bit minimum",
            policy.min_rsa_bits()
        ))),
        _ => Ok(()),
    }
}

impl OAuthProviderConfig {
    /// Point the token, userinfo, revocation, PAR and device authorization
    /// requests at the `mtls_endpoint_aliases` the server advertised, for the
    /// ones it did.
    ///
    /// Discovery already screened every alias of the document it read
    /// under the egress policy it ran under, and the policy here is that
    /// one, so the check below repeats discovery's on the value about to
    /// be installed: defence in depth, reached by no alias discovery let
    /// through.
    pub(super) fn use_mtls_aliases(&mut self) -> Result<(), OAuthError> {
        use openidconnect::{TokenUrl, UserInfoUrl};
        let aliases = self.mtls_aliases.clone();
        let invalid =
            |what: &str| OAuthError::Config(format!("mtls_endpoint_aliases {what} is not a URL"));
        let policy = self.egress.clone();
        let screened = |url: &str, what: &str| -> Result<(), OAuthError> {
            super::endpoint::require_secure(Some(url), what)?;
            policy
                .check_url(url, what)
                .map_err(|e| OAuthError::Config(e.to_string()))
        };
        if let Some(url) = &aliases.token_endpoint {
            screened(url, "mtls token_endpoint")?;
            let url = TokenUrl::new(url.clone()).map_err(|_| invalid("token_endpoint"))?;
            self.metadata = self.metadata.clone().set_token_endpoint(Some(url));
        }
        if let Some(url) = &aliases.userinfo_endpoint {
            screened(url, "mtls userinfo_endpoint")?;
            let url = UserInfoUrl::new(url.clone()).map_err(|_| invalid("userinfo_endpoint"))?;
            self.metadata = self.metadata.clone().set_userinfo_endpoint(Some(url));
        }
        if let Some(url) = aliases.revocation_endpoint {
            screened(&url, "mtls revocation_endpoint")?;
            self.revocation_endpoint = Some(url);
        }
        if let Some(url) = aliases.pushed_authorization_request_endpoint {
            screened(&url, "mtls pushed_authorization_request_endpoint")?;
            self.par_endpoint = Some(url);
        }
        if let Some(url) = aliases.device_authorization_endpoint {
            screened(&url, "mtls device_authorization_endpoint")?;
            self.device_authorization_endpoint = Some(url);
        }
        Ok(())
    }

    /// The verifier for an ID token: the client's, with the clock and the
    /// algorithms of [`id_token_algs`](Self::id_token_algs), in place of the
    /// list the IdP advertised. The client holds the client secret the
    /// `HS*` among them are checked with.
    pub(super) fn id_token_verifier<'a>(
        &self,
        client: &'a super::OidcClient,
    ) -> openidconnect::core::CoreIdTokenVerifier<'a> {
        client
            .id_token_verifier()
            .set_time_fn(self.time_fn())
            .set_allowed_algs(self.id_token_algs.iter().cloned())
    }

    /// Verify a JARM authorization response (see
    /// [`OAuthProvider::verify_authorization_response_jwt`]).
    pub(super) fn verify_authorization_response(
        &self,
        response: &str,
    ) -> Result<JarmResponse, OAuthError> {
        let payload = self.verify_issuer_jwt(response)?;

        let text = |name: &str| {
            payload
                .get(name)
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        let iss = text("iss").ok_or_else(|| {
            OAuthError::IdTokenValidation("authorization response has no `iss`".to_string())
        })?;
        Ok(JarmResponse {
            iss,
            code: text("code"),
            state: text("state"),
            // The refusal's code is the IdP's text and is usually logged:
            // escaped and cut, as every other upstream error text.
            error: text("error").map(|code| {
                crate::http_body::log_safe(&code, crate::http_body::ERROR_CODE_LOG_BYTES)
            }),
        })
    }
}
