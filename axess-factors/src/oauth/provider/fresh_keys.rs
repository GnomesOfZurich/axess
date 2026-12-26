//! ID-token verification against the provider's refreshable key set.
//!
//! The key set parsed into the discovery metadata is a snapshot from startup.
//! Verification instead builds its client from [`JwksCache`](crate::oidc::JwksCache),
//! so the cache's maximum age and the refresh loop govern ID tokens as well
//! as logout tokens.
//!
//! The ID-token verifier runs on `openidconnect`, which verifies RSA
//! signatures with `rsa` 0.9: it keeps no floor on the key's size, and it
//! refuses a key over [`ID_TOKEN_MAX_RSA_BITS`]. So the RSA keys under the
//! provider's policy minimum, and those over that ceiling, are taken out of
//! the set before it is handed over, each with a warning: an ID token signed
//! by one fails as a token whose key the set lacks. So is a key whose
//! `key_ops` leave out `verify`, a member `openidconnect` does not read.

use super::{OAuthProviderConfig, OidcClient};
use crate::oauth::types::OAuthError;
use openidconnect::{ClaimsVerificationError, SignatureVerificationError, core::CoreJsonWebKeySet};

/// The `kid` reported when an ID token's signing key is not in the key set.
/// The verifier does not hand the header back, so the message names the token.
const ID_TOKEN_KID: &str = "(ID token header)";

/// Map a claims verification failure: a signing key missing from the key set
/// is [`OAuthError::UnknownKid`], which callers answer by refreshing; anything
/// else is a validation failure. A signature failure keeps its reason (an
/// algorithm outside the allowed list, a bad signature): the outer error
/// alone reads only "Signature verification failed".
pub(super) fn claims_error(e: ClaimsVerificationError) -> OAuthError {
    match e {
        ClaimsVerificationError::SignatureVerification(
            SignatureVerificationError::NoMatchingKey,
        ) => OAuthError::UnknownKid(ID_TOKEN_KID.to_string()),
        ClaimsVerificationError::SignatureVerification(reason) => {
            OAuthError::IdTokenValidation(format!(
                "signature verification failed: {}",
                crate::remote_text::error_text(&reason)
            ))
        }
        // The library's text quotes the token's own claims (an issuer, an
        // audience): escaped and cut as every other remote text.
        other => OAuthError::IdTokenValidation(crate::remote_text::error_text(&other)),
    }
}

/// The largest RSA key, in bits, the ID-token verifier reads: `rsa` 0.9,
/// which `openidconnect` verifies RSA signatures with, refuses a larger
/// modulus. Logout tokens and JARM responses verify through `jsonwebtoken`
/// and read keys up to [`MAX_RSA_BITS`](crate::jwt::policy::MAX_RSA_BITS).
pub(super) const ID_TOKEN_MAX_RSA_BITS: u32 = 4096;

/// The most bytes of a dropped key's `kid` a log line quotes.
const DROPPED_KID_LOG_BYTES: usize = 128;

/// Take out of the key set `value` every key published for operations that
/// `verify` is not among, and every RSA key whose modulus is under
/// `min_bits`, over [`ID_TOKEN_MAX_RSA_BITS`] or cannot be read, and log
/// each one: such a key can verify no ID token the policy accepts.
fn drop_unusable_keys(value: &mut serde_json::Value, min_bits: u32) {
    let Some(keys) = value
        .get_mut("keys")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    keys.retain(|key| {
        let kid = key
            .get("kid")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let verifies = key
            .get("key_ops")
            .and_then(serde_json::Value::as_array)
            .is_none_or(|ops| ops.iter().any(|op| op.as_str() == Some("verify")));
        if !verifies {
            tracing::warn!(
                kid = %crate::log_text::log_safe(kid, DROPPED_KID_LOG_BYTES),
                "a key of the IdP's key set is not published for verifying signatures \
                 (`key_ops`); ID tokens signed by it are refused"
            );
            return false;
        }
        if key.get("kty").and_then(serde_json::Value::as_str) != Some("RSA") {
            return true;
        }
        let bits = key
            .get("n")
            .and_then(serde_json::Value::as_str)
            .and_then(crate::jwt::policy::rsa_modulus_bits);
        let too_large = bits.is_some_and(|bits| bits > ID_TOKEN_MAX_RSA_BITS);
        if !too_large && bits.is_some_and(|bits| bits >= min_bits) {
            return true;
        }
        if too_large {
            tracing::warn!(
                kid = %crate::log_text::log_safe(kid, DROPPED_KID_LOG_BYTES),
                bits = ?bits,
                max_bits = ID_TOKEN_MAX_RSA_BITS,
                "an RSA key of the IdP's key set is larger than the ID-token verifier \
                 reads; ID tokens signed by it are refused"
            );
        } else {
            tracing::warn!(
                kid = %crate::log_text::log_safe(kid, DROPPED_KID_LOG_BYTES),
                bits = ?bits,
                min_bits,
                "an RSA key of the IdP's key set is under the JWS policy's minimum; \
                 ID tokens signed by it are refused"
            );
        }
        false
    });
}

impl OAuthProviderConfig {
    /// A client whose verifier holds the cache's current key set, without
    /// the keys that verify no ID token ([`drop_unusable_keys`]).
    ///
    /// Fails with [`OAuthError::JwksExpired`] when that key set is older than
    /// the cache's maximum age.
    fn client_with_cached_keys(&self) -> Result<OidcClient, OAuthError> {
        let min_rsa_bits = self.jws_policy.min_rsa_bits();
        let handle = self.cached_jwks()?;
        let mut value = {
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            serde_json::to_value(&*guard)
        }
        .map_err(|e| OAuthError::Discovery(format!("cached JWKS is not serialisable: {e}")))?;
        drop_unusable_keys(&mut value, min_rsa_bits);
        let keys: CoreJsonWebKeySet = serde_json::from_value(value).map_err(|e| {
            OAuthError::Discovery(format!(
                "cached JWKS is not a key set: {}",
                crate::remote_text::parse_error(&e)
            ))
        })?;
        Ok(openidconnect::core::CoreClient::from_provider_metadata(
            self.metadata.clone().set_jwks(keys),
            self.client_id.clone(),
            self.client_secret.clone(),
        )
        .set_redirect_uri(self.redirect_url.clone()))
    }

    /// Run an ID-token verification against the cached key set.
    ///
    /// When the key set is past its maximum age, or the token names a key the
    /// set lacks (IdP key rotation), the key set is refreshed once and the
    /// verification runs again; a second failure is the result. A failed
    /// refresh is logged and the retry then fails with the original reason.
    pub(super) async fn with_fresh_keys<T>(
        &self,
        run: impl Fn(&OidcClient) -> Result<T, OAuthError>,
    ) -> Result<T, OAuthError> {
        let first = self.client_with_cached_keys().and_then(|c| run(&c));
        match first {
            Err(OAuthError::UnknownKid(_) | OAuthError::JwksExpired) => {}
            other => return other,
        }
        if let Err(e) = self.refresh_jwks().await {
            tracing::warn!(error = %e, "JWKS refresh before ID-token retry failed");
        }
        self.client_with_cached_keys()
            .and_then(|c| run(&c))
            .map_err(|e| match e {
                OAuthError::UnknownKid(kid) => OAuthError::IdTokenValidation(format!(
                    "no key in the refreshed JWKS matches the ID token ({kid})"
                )),
                other => other,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An ID token signed with an algorithm the profile refuses says so,
    /// rather than reporting a bare signature failure.
    #[test]
    fn a_refused_algorithm_is_named() {
        let err = claims_error(ClaimsVerificationError::SignatureVerification(
            SignatureVerificationError::DisallowedAlg("RS256".to_string()),
        ));
        let message = err.to_string();
        assert!(matches!(err, OAuthError::IdTokenValidation(_)), "{err:?}");
        assert!(message.contains("RS256"), "{message}");
    }

    /// An RSA key of `bits` bits, as a JWK of the key set.
    fn rsa_jwk(kid: &str, bits: usize) -> serde_json::Value {
        use base64::Engine as _;
        let mut modulus = vec![0xff_u8; bits / 8];
        modulus[0] = 0x80;
        serde_json::json!({
            "kty": "RSA",
            "kid": kid,
            "n": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&modulus),
            "e": "AQAB",
        })
    }

    /// The kids left in `value`'s key set.
    fn kids(value: &serde_json::Value) -> Vec<&str> {
        value["keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|key| key["kid"].as_str())
            .collect()
    }

    /// A dropped key's warning says which bound it broke, and a key without
    /// a readable modulus is dropped as one under the floor is.
    #[test]
    fn a_dropped_rsa_key_is_logged_with_the_bound_it_broke() {
        let capture = axess_testing::mock_tracing::TracingCapture::install();
        let mut value = serde_json::json!({ "keys": [
            rsa_jwk("small", 3064),
            rsa_jwk("at-the-floor", 3072),
            rsa_jwk("large", 4104),
            { "kty": "RSA", "kid": "unread", "n": "*", "e": "AQAB" },
        ]});
        drop_unusable_keys(&mut value, 3072);
        assert_eq!(kids(&value), ["at-the-floor"]);
        let lines: Vec<String> = capture.events().into_iter().map(|e| e.message).collect();
        assert_eq!(lines.len(), 3, "{lines:?}");
        for (line, (kid, bound)) in lines.iter().zip([
            ("small", "minimum"),
            ("large", "larger"),
            ("unread", "minimum"),
        ]) {
            assert!(line.contains(kid) && line.contains(bound), "{line}");
        }
    }

    /// The ID-token verifier reads no RSA key over 4096 bits: such a key
    /// leaves the set with a warning naming it, as a key under the floor
    /// does, and a key of 4096 bits and a key of another type stay.
    #[test]
    fn an_rsa_key_over_the_verifiers_ceiling_is_dropped_with_a_warning() {
        let capture = axess_testing::mock_tracing::TracingCapture::install();
        let mut value = serde_json::json!({ "keys": [
            rsa_jwk("rsa-2048", 2048),
            rsa_jwk("rsa-4096", 4096),
            rsa_jwk("rsa-6144", 6144),
            rsa_jwk("rsa-8192", 8192),
            { "kty": "EC", "kid": "ec", "crv": "P-256", "x": "AA", "y": "AA" },
        ]});
        drop_unusable_keys(&mut value, 2048);
        assert_eq!(kids(&value), ["rsa-2048", "rsa-4096", "ec"]);
        for dropped in ["rsa-6144", "rsa-8192"] {
            assert!(
                capture.contains_at_level(tracing::Level::WARN, dropped),
                "{:?}",
                capture.events()
            );
        }
    }

    /// A key whose `key_ops` leave out `verify` verifies no ID token, as it
    /// verifies no other token: `openidconnect` does not read the member, so
    /// the key leaves the set. One with `verify`, or no `key_ops`, stays.
    #[test]
    fn a_key_published_for_another_operation_is_dropped() {
        let capture = axess_testing::mock_tracing::TracingCapture::install();
        let with_ops = |kid: &str, ops: serde_json::Value| {
            let mut jwk = rsa_jwk(kid, 2048);
            jwk["key_ops"] = ops;
            jwk
        };
        let ec = serde_json::json!({ "kty": "EC", "kid": "ec-derive", "crv": "P-256",
            "x": "AA", "y": "AA", "key_ops": ["deriveKey"] });
        let set: jsonwebtoken::jwk::JwkSet = serde_json::from_value(serde_json::json!({ "keys": [
            rsa_jwk("no-ops", 2048),
            with_ops("verifies", serde_json::json!(["verify"])),
            with_ops("encrypts", serde_json::json!(["encrypt", "wrapKey"])),
            ec,
        ]}))
        .unwrap();
        let mut value = serde_json::to_value(&set).unwrap();
        drop_unusable_keys(&mut value, 2048);
        assert_eq!(kids(&value), ["no-ops", "verifies"]);
        for dropped in ["encrypts", "ec-derive"] {
            assert!(capture.contains_at_level(tracing::Level::WARN, dropped));
        }
    }
}
