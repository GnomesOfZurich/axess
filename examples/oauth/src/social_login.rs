//! Login through a provider without OIDC that ends in a session.
//!
//! [`SocialProvider`] runs the exchange with such a provider and answers
//! [`SocialClaims`], and nothing in axess signs a user in from those. The
//! login of [`crate::app`] is the one that does, and it asks its provider for
//! no more than the [`OAuthProvider`] trait. [`SocialLogin`] is that trait
//! over a `SocialProvider`: registered with `with_oauth_provider`, it is begun,
//! finished and completed like any other, with the same state, PKCE, claim
//! lock, tenant rail, session registration and audit rows.
//!
//! What it cannot add is a signature. The subject is what the userinfo
//! endpoint said over TLS, so prefer OIDC where the provider has it.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axess::SecureRng;
use axess::federation::oauth::{
    AuthUrlResult, DpopSigner, OAuthClaims, OAuthError, OAuthLoginOptions, OAuthProvider,
    RefreshOutcome, UserInfoClaims,
};
use axess::social::{SocialClaims, SocialError, SocialProvider};

type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, OAuthError>> + Send + 'a>>;

// ANCHOR: adapter
/// A [`SocialProvider`] as an [`OAuthProvider`]. Leave its PKCE on: the login
/// refuses a ceremony without a verifier.
pub struct SocialLogin<F>
where
    F: Fn(&serde_json::Value) -> Result<SocialClaims, SocialError> + Send + Sync + 'static,
{
    /// The authorization server's issuer identifier: the one it publishes or
    /// sends as the callback's `iss`, or its origin when it has neither. The
    /// callback is held to it, and with the subject it is the key of a
    /// federated identity.
    pub issuer: String,
    /// The provider that runs the exchange.
    pub provider: SocialProvider<F>,
}

impl<F> OAuthProvider for SocialLogin<F>
where
    F: Fn(&serde_json::Value) -> Result<SocialClaims, SocialError> + Send + Sync + 'static,
{
    fn name(&self) -> &Arc<str> {
        self.provider.name()
    }

    fn issuer(&self) -> Option<&str> {
        Some(&self.issuer)
    }

    /// The scopes are part of the `SocialProvider`, which writes them into
    /// the URL itself.
    fn scopes(&self) -> &[String] {
        &[]
    }

    fn ceremony_timeout(&self) -> Duration {
        Duration::from_secs(10 * 60)
    }

    fn binds_to_dpop(&self) -> bool {
        false
    }

    fn build_auth_url(
        &self,
        options: &OAuthLoginOptions,
        _: &dyn SecureRng,
    ) -> Result<AuthUrlResult, OAuthError> {
        if !options.extra_scopes.is_empty() {
            return Err(OAuthError::Config(
                "a social provider's scopes are fixed when it is built".into(),
            ));
        }
        let auth = self.provider.build_auth_url();
        Ok(AuthUrlResult {
            url: auth
                .url
                .parse()
                .map_err(|_| OAuthError::Config("the authorization URL does not parse".into()))?,
            // No ID token carries a nonce back, so the state fills the field.
            nonce: auth.state.clone(),
            csrf_state: auth.state,
            pkce_verifier: auth.pkce_verifier,
        })
    }

    fn exchange_code<'a>(
        &'a self,
        code: &'a str,
        pkce_verifier: String,
        nonce: String,
        dpop: Option<DpopSigner<'a>>,
    ) -> Answer<'a, OAuthClaims> {
        Box::pin(async move {
            if dpop.is_some() {
                return Err(OAuthError::Config(
                    "a social login takes no DPoP key".into(),
                ));
            }
            // `finish_oauth_login` compared the callback's state with the
            // session's before it called this; the provider's own comparison
            // has nothing left to find.
            let access_token = self
                .provider
                .exchange_code(&nonce, &nonce, code, &pkce_verifier)
                .await
                .map_err(|e| OAuthError::TokenExchange(e.to_string()))?;
            let user = self
                .provider
                .fetch_userinfo(&access_token)
                .await
                .map_err(|e| OAuthError::UserInfo(e.to_string()))?;
            Ok(OAuthClaims {
                provider: self.provider.name().clone(),
                subject: user.subject,
                email: user.email,
                email_verified: Some(user.email_verified),
                name: user.display_name,
                groups: Vec::new(),
                roles: Vec::new(),
                access_token: Some(access_token),
                refresh_token: None,
                oidc_sid: None,
                nonce: None,
                id_token_hint: None,
                // Beside each other, so that an `iss` the userinfo response
                // happens to hold is not read as the issuer.
                additional_claims: serde_json::json!({
                    "iss": self.issuer,
                    "userinfo": user.raw,
                }),
                dpop_key: None,
            })
        })
    }

    fn fetch_userinfo_unchecked<'a>(
        &'a self,
        access_token: &'a str,
        _: Option<DpopSigner<'a>>,
    ) -> Answer<'a, UserInfoClaims> {
        Box::pin(async move {
            let user = self
                .provider
                .fetch_userinfo(access_token)
                .await
                .map_err(|e| OAuthError::UserInfo(e.to_string()))?;
            Ok(UserInfoClaims {
                sub: user.subject,
                email: user.email,
                email_verified: Some(user.email_verified),
                name: user.display_name,
                given_name: None,
                family_name: None,
                picture: None,
                locale: None,
                additional: user.raw,
            })
        })
    }

    /// `SocialProvider` keeps no refresh token, so there is none to spend.
    fn refresh_token_unchecked<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: Option<DpopSigner<'a>>,
    ) -> Answer<'a, RefreshOutcome> {
        Box::pin(async { Err(OAuthError::NoRefreshToken) })
    }
}
// ANCHOR_END: adapter
