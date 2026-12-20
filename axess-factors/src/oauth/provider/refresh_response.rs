//! The result of a refresh-token response: the rotated tokens, and the claims
//! of its ID token (verified against a client whose verifier holds the
//! provider's current key set) when it carries one.

use super::OAuthProviderConfig;
use super::OidcClient;
use crate::oauth::types::*;
use crate::secret::ZeroizedString;

/// The check an ID token's `nonce` must pass on a refresh (OIDC Core 12.2):
/// absent is fine, present must equal the nonce of the original login. A
/// nonce with no original to compare it with is refused, since accepting it
/// would let any value through.
pub(super) fn refresh_nonce_check(
    token_nonce: Option<&openidconnect::Nonce>,
    original: Option<&str>,
) -> Result<(), String> {
    use subtle::ConstantTimeEq;
    match (token_nonce, original) {
        (None, _) => Ok(()),
        (Some(got), Some(want)) if bool::from(got.secret().as_bytes().ct_eq(want.as_bytes())) => {
            Ok(())
        }
        (Some(_), Some(_)) => Err("refresh ID token nonce does not match the original".to_string()),
        (Some(_), None) => Err(
            "refresh ID token carries a nonce and no original nonce was supplied to compare"
                .to_string(),
        ),
    }
}

impl OAuthProviderConfig {
    /// Turn a refresh response into a [`RefreshOutcome`]: verify the ID token
    /// when there is one, and take the rotated tokens either way.
    pub(super) async fn refresh_outcome(
        &self,
        token_response: &openidconnect::core::CoreTokenResponse,
        refresh_token: &str,
        original_nonce: Option<&str>,
    ) -> Result<RefreshOutcome, OAuthError> {
        use openidconnect::{OAuth2TokenResponse, TokenResponse};

        let id_token_claims = if token_response.id_token().is_some() {
            Some(
                self.with_fresh_keys(|client| {
                    self.claims_from_refresh_response(
                        client,
                        token_response,
                        refresh_token,
                        original_nonce,
                    )
                })
                .await?,
            )
        } else {
            // OIDC Core 12.2: the ID token of a refresh response is optional.
            // The exchange succeeded and the IdP may have rotated the token,
            // so the tokens are returned and nothing is claimed about the
            // subject.
            None
        };

        let access_token = ZeroizedString::new(
            OAuth2TokenResponse::access_token(token_response)
                .secret()
                .to_string(),
        );
        // A response without a refresh token leaves the one that was sent
        // valid (RFC 6749 §6).
        let new_refresh = ZeroizedString::new(
            OAuth2TokenResponse::refresh_token(token_response)
                .map(|t| t.secret().to_string())
                .unwrap_or_else(|| refresh_token.to_string()),
        );
        Ok(RefreshOutcome {
            id_token_claims,
            access_token,
            refresh_token: new_refresh,
            expires_in: OAuth2TokenResponse::expires_in(token_response).map(|d| d.as_secs()),
        })
    }

    /// Verify the ID token of a refresh response against `client`'s verifier
    /// and return the claims, with the rotated tokens.
    ///
    /// The ID token is held to every check a login's is held to (see
    /// [`verified_id_token_claims`](OAuthProviderConfig::verified_id_token_claims)),
    /// and its claims are read as a login reads them, the ones the typed
    /// view drops (`groups`, `roles`, `sid`) from the verified payload. Only
    /// the nonce rule is the refresh's own, and a response without a rotated
    /// refresh token returns the one that was sent.
    pub(super) fn claims_from_refresh_response(
        &self,
        client: &OidcClient,
        token_response: &openidconnect::core::CoreTokenResponse,
        refresh_token: &str,
        original_nonce: Option<&str>,
    ) -> Result<OAuthClaims, OAuthError> {
        // OIDC Core 12.2: a nonce in a refresh ID token, if present, must
        // equal the original one. A missing nonce is accepted.
        let mut claims = self.verified_id_token_claims(
            client,
            token_response,
            |nonce: Option<&openidconnect::Nonce>| refresh_nonce_check(nonce, original_nonce),
        )?;
        // A response without a refresh token leaves the one that was sent
        // valid (RFC 6749 §6).
        if claims.refresh_token.is_none() {
            claims.refresh_token = Some(ZeroizedString::new(refresh_token.to_string()));
        }
        Ok(claims)
    }
}
