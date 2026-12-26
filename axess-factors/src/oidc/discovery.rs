//! OIDC discovery: fetch and parse a provider's
//! `.well-known/openid-configuration` document, then prime a refreshable
//! JWKS cache from `jwks_uri`.
//!
//! The OAuth provider parses metadata via the `openidconnect` crate for
//! the full typed authorisation/token endpoint surface; this primitive
//! parses the raw JSON for adopters that only need issuer identity +
//! JWKS access (workload identity verification, federated IdPs, custom
//! token validators).

use crate::egress::{EgressClient, EgressPolicy};
use crate::oidc::error::OidcError;
use crate::oidc::jwks_cache::JwksCache;
use jsonwebtoken::jwk::JwkSet;
use std::sync::{Arc, RwLock};

/// Largest discovery document body read (1 MiB). Real documents are a few
/// kilobytes; a larger body is refused while it arrives, not buffered.
pub const MAX_DISCOVERY_BYTES: usize = 1024 * 1024;

/// Path appended to the issuer URL when fetching the discovery document
/// (OIDC Core 1.0 §4.1).
const WELL_KNOWN_SUFFIX: &str = "/.well-known/openid-configuration";

/// The endpoint fields of a discovery document a screened policy checks, apart
/// from `jwks_uri`.
const ENDPOINT_FIELDS: [&str; 7] = [
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "end_session_endpoint",
    "revocation_endpoint",
    "pushed_authorization_request_endpoint",
    "device_authorization_endpoint",
];

/// Parsed OIDC discovery document.
///
/// Only OIDC-standard fields are typed; everything else (provider
/// extensions, FAPI metadata, etc.) is preserved in [`raw`](Self::raw).
#[derive(Debug, Clone)]
pub struct DiscoveryDocument {
    /// The `issuer` claim: must match the issuer URL the document was
    /// fetched from (RFC 8414 §3.3).
    pub issuer: String,
    /// JWKS endpoint URL: mandatory in OIDC Core.
    pub jwks_uri: String,
    /// Authorization endpoint URL.
    pub authorization_endpoint: Option<String>,
    /// Token endpoint URL.
    pub token_endpoint: Option<String>,
    /// UserInfo endpoint URL.
    pub userinfo_endpoint: Option<String>,
    /// OIDC RP-Initiated Logout endpoint.
    pub end_session_endpoint: Option<String>,
    /// OAuth 2.0 Token Revocation endpoint (RFC 7009).
    pub revocation_endpoint: Option<String>,
    /// Pushed Authorization Request endpoint (RFC 9126).
    pub pushed_authorization_request_endpoint: Option<String>,
    /// Device Authorization endpoint (RFC 8628).
    pub device_authorization_endpoint: Option<String>,
    /// Raw JSON, preserved so callers can read provider-specific
    /// extension fields without re-fetching.
    pub raw: serde_json::Value,
}

impl DiscoveryDocument {
    /// Fetch and parse the discovery document at
    /// `{issuer_url}/.well-known/openid-configuration` through `client`,
    /// under the policy the client was built with.
    ///
    /// The issuer URL and every URL the document names (`jwks_uri` and the
    /// endpoint fields) are checked against that policy, and the client
    /// follows no redirect and, under a screened policy, connects to no
    /// reserved address; an answer that is a redirect is refused. The
    /// fetch has no policy of its own: a client built under
    /// [`EgressPolicy::screened`] reaches HTTPS on a host outside the
    /// reserved ranges, and an identity provider on the deployment's own
    /// network is reached through a client built under the named opt-out
    /// [`EgressPolicy::unscreened`], which keeps the transport rule: HTTPS,
    /// or HTTP to loopback.
    ///
    /// # Errors
    ///
    /// Plain HTTP to a host that is not loopback ends the fetch with
    /// [`OidcError::NonHttpsIssuer`]; [`OidcError::EgressRefused`] is a URL
    /// the policy refuses; [`OidcError::DiscoveryFetch`] is a transport
    /// failure, a non-2xx status or a redirected answer.
    pub async fn fetch(issuer_url: &str, client: &EgressClient) -> Result<Self, OidcError> {
        Self::fetch_inner(issuer_url, client.inner(), client.policy()).await
    }

    /// The fetch itself: `policy` on the URLs, `http_client` for the
    /// request, and no answer taken that did not come from the URL asked.
    async fn fetch_inner(
        issuer_url: &str,
        http_client: &reqwest::Client,
        policy: &EgressPolicy,
    ) -> Result<Self, OidcError> {
        require_https_or_loopback(issuer_url)?;
        policy
            .check_url(issuer_url, "issuer URL")
            .map_err(|e| OidcError::EgressRefused {
                setting: e.setting,
                range: e.range,
            })?;

        let url = format!("{}{WELL_KNOWN_SUFFIX}", issuer_url.trim_end_matches('/'));
        let requested =
            reqwest::Url::parse(&url).map_err(|e| OidcError::DiscoveryFetch(format!("{e}")))?;
        let response = http_client
            .get(requested.clone())
            .send()
            .await
            .map_err(|e| OidcError::DiscoveryFetch(format!("{e}")))?;
        crate::oidc::body::require_answered_in_place(&response, &requested)
            .map_err(OidcError::DiscoveryFetch)?;
        // A 500 with a JSON body is not a discovery document.
        let mut response = response
            .error_for_status()
            .map_err(|e| OidcError::DiscoveryFetch(format!("{e}")))?;
        let body = crate::oidc::body::read_capped(
            &mut response,
            MAX_DISCOVERY_BYTES,
            || OidcError::DiscoveryFetch("discovery body exceeds limit".to_string()),
            |e| OidcError::DiscoveryFetch(format!("read body: {e}")),
        )
        .await?;

        let raw: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| OidcError::DiscoveryParse(crate::remote_text::parse_error(&e)))?;

        let issuer = raw
            .get("issuer")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .ok_or(OidcError::MissingField("issuer"))?;
        let jwks_uri = raw
            .get("jwks_uri")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .ok_or(OidcError::MissingField("jwks_uri"))?;

        // The document is bound to the issuer it was fetched from (OIDC
        // Discovery §4.3, RFC 8414 §3.3): a document naming another issuer is
        // a mix-up, not a configuration. And the key set it points at travels
        // over the same rail as the document, else an on-path attacker swaps
        // the keys the document names.
        if issuer != issuer_url {
            // The issuer is the document's text: quoted escaped and cut.
            return Err(OidcError::InvalidIssuer(format!(
                "discovery document names issuer {} but was fetched from {issuer_url}",
                crate::log_text::log_safe(&issuer, crate::remote_text::PARSE_ERROR_LOG_BYTES)
            )));
        }
        require_https_or_loopback(&jwks_uri)?;

        let pick = |key: &str| -> Option<String> {
            raw.get(key).and_then(|v| v.as_str()).map(String::from)
        };
        let aliases = raw
            .get("mtls_endpoint_aliases")
            .and_then(|v| v.as_object())
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| v.as_str().map(|u| (k.as_str(), u.to_owned())));
        let named = [("jwks_uri", jwks_uri.clone())].into_iter().chain(
            ENDPOINT_FIELDS
                .iter()
                .filter_map(|k| pick(k).map(|u| (*k, u))),
        );
        for (what, url) in named.chain(aliases) {
            if policy.is_screened() {
                policy
                    .check_url(&url, what)
                    .map_err(|e| OidcError::EgressRefused {
                        setting: e.setting,
                        range: e.range,
                    })?;
            } else {
                // No address is screened, and the scheme still is: a token
                // endpoint over plain HTTP takes the client's secret.
                require_https_or_loopback(&url)?;
            }
        }

        Ok(Self {
            issuer,
            jwks_uri,
            authorization_endpoint: pick("authorization_endpoint"),
            token_endpoint: pick("token_endpoint"),
            userinfo_endpoint: pick("userinfo_endpoint"),
            end_session_endpoint: pick("end_session_endpoint"),
            revocation_endpoint: pick("revocation_endpoint"),
            pushed_authorization_request_endpoint: pick("pushed_authorization_request_endpoint"),
            device_authorization_endpoint: pick("device_authorization_endpoint"),
            raw,
        })
    }
}

/// OIDC discovery + refreshable JWKS cache, bundled.
///
/// Adopters that need both the parsed metadata and a long-lived JWKS
/// handle (e.g. token verifiers running across multiple requests) hold
/// one of these per issuer.
pub struct Discovery {
    document: DiscoveryDocument,
    jwks_cache: JwksCache,
}

impl Discovery {
    /// Fetch the discovery document at `issuer_url` through `client`, then
    /// the key set at the `jwks_uri` it advertises, and return both, under
    /// the policy the client was built with.
    ///
    /// The client is kept in the cache for every later refresh, so each
    /// follows no redirect and, under a screened policy, connects to no
    /// reserved address. The issuer URL, every endpoint the document names
    /// and `jwks_uri` are checked against the policy, as in
    /// [`DiscoveryDocument::fetch`].
    ///
    /// # Errors
    ///
    /// As [`DiscoveryDocument::fetch`], and the key set's own
    /// fetch errors ([`JwksCache::fetch`]).
    pub async fn fetch(issuer_url: &str, client: &EgressClient) -> Result<Self, OidcError> {
        let document = DiscoveryDocument::fetch(issuer_url, client).await?;
        let jwks_cache = JwksCache::fetch(document.jwks_uri.clone(), client).await?;
        Ok(Self {
            document,
            jwks_cache,
        })
    }

    /// Parsed discovery document.
    pub fn document(&self) -> &DiscoveryDocument {
        &self.document
    }

    /// Shared handle to the cached `JwkSet`.
    pub fn jwks(&self) -> Arc<RwLock<JwkSet>> {
        self.jwks_cache.handle()
    }

    /// Underlying JWKS cache, for callers that need direct access (e.g.
    /// to drive a background rotation loop).
    pub fn jwks_cache(&self) -> &JwksCache {
        &self.jwks_cache
    }

    /// Re-fetch the JWKS, coalescing concurrent callers.
    pub async fn refresh_jwks(&self) -> Result<(), OidcError> {
        self.jwks_cache.refresh().await
    }
}

/// Reject non-HTTPS issuer URLs unless they target the loopback
/// allowlist (`localhost`, `127.0.0.1`, `[::1]`). HTTPS-on-issuer is what
/// transitively secures the JWKS URI: an attacker that can rewrite the
/// discovery doc can swap `jwks_uri` to a key set they control.
pub(crate) fn require_https_or_loopback(issuer_url: &str) -> Result<(), OidcError> {
    if crate::endpoint::is_https_or_loopback(issuer_url) {
        Ok(())
    } else {
        // The URL may be one a discovery document named (its `jwks_uri`),
        // so the error carries it escaped and cut.
        Err(OidcError::NonHttpsIssuer(crate::log_text::log_safe(
            issuer_url,
            crate::remote_text::PARSE_ERROR_LOG_BYTES,
        )))
    }
}

#[cfg(test)]
mod tests;
