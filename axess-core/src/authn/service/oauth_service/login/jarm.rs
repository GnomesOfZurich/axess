//! `finish_oauth_login_jarm`: the callback of a provider that returns the
//! authorization response as a signed JWT (JWT Secured Authorization Response
//! Mode, `response_mode=jwt`).

use super::finish::{AuthorizationResponse, ResponseForm};
use super::route::OAuthCallbackRoute;
use crate::authn::event::AuthFailureReason;
use crate::authn::service::RequestAuthnService;
use crate::authn::store::{FactorStore, IdentityStore};
use crate::session::extractor::AuthSession;
use subtle::ConstantTimeEq;

/// Longest response JWT accepted, in bytes. A signed response carries a code,
/// a state and a few claims; anything near this size is not one.
const MAX_JARM_RESPONSE_BYTES: usize = 16 * 1024;

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Complete an OAuth/OIDC login whose authorization response is a JWT
    /// (the `response` query or form parameter of the callback), at the
    /// callback route `route`.
    ///
    /// `route` is the route the callback arrived on, as for
    /// [`finish_oauth_login`](Self::finish_oauth_login), and is compared
    /// with the registration the login began with in the same way, once
    /// the response has verified and carries this ceremony's `state`.
    ///
    /// The JWT is verified against the provider's key set (its signature, an
    /// `iss` equal to the provider's issuer, an `aud` naming this client, an
    /// unexpired `exp`; never `none`, never a symmetric algorithm). A stale
    /// key set is refreshed once and the check repeated. The `code`, `state`
    /// and `iss` it carries then go through exactly the checks
    /// [`finish_oauth_login`](Self::finish_oauth_login)
    /// makes, with `iss` required, so a signed response cannot be replayed
    /// into another flow.
    ///
    /// Only a response whose `state` is this ceremony's can end it. One that
    /// arrives while the provider does not resolve, that does not verify, or verifies but carries another `state` (a signed
    /// error response an attacker obtained for their own flow and replayed
    /// here), is refused and leaves the ceremony in place for the real
    /// response. A response that carries this ceremony's `state` and the
    /// IdP's `error` instead of a code ends the ceremony and is refused as
    /// [`OAuthError::TokenExchange`](axess_factors::oauth::OAuthError::TokenExchange).
    ///
    /// # Errors
    ///
    /// [`OAuthError::NoFlow`](axess_factors::oauth::OAuthError::NoFlow)
    /// without a ceremony in the session,
    /// [`OAuthError::InvalidParameter`](axess_factors::oauth::OAuthError::InvalidParameter)
    /// for an oversized or incomplete response,
    /// [`OAuthError::IdTokenValidation`](axess_factors::oauth::OAuthError::IdTokenValidation)
    /// when the JWT does not verify, and
    /// [`OAuthError::CsrfMismatch`](axess_factors::oauth::OAuthError::CsrfMismatch)
    /// when its `state` is not the ceremony's. Everything
    /// [`finish_oauth_login`](Self::finish_oauth_login)
    /// reports follows.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(not(feature = "testing"))]
    /// # fn main() {}
    /// # #[cfg(feature = "testing")]
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use axess_core::authn::service::OAuthCallbackRoute;
    /// use axess_factors::oauth::{FapiConfig, OAuthLoginOptions};
    /// # use axess_clock::{Clock, testing::MockClock};
    /// # use axess_core::authn::{AuditContext, AuthnService, IdentityLookup, RequestAudit};
    /// # use axess_core::testing::{oauth_provider::oauth_discover_provider, test_session};
    /// # use axess_factors::client_assertion::ClientAssertionSigner;
    /// # use axess_testing::oauth_wiremock::{oauth_discovery_document, oauth_generate_rsa_keypair, oauth_rsa_private_pem};
    /// # use jsonwebtoken::{Algorithm, EncodingKey, Header};
    /// # use serde_json::{Value, json};
    /// # use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};
    /// # let clock = MockClock::at_reference();
    /// # let (idp, now) = (MockServer::start().await, clock.now().unix_seconds());
    /// # let answer = async |at: &str, body: Value| {
    /// #     let body = ResponseTemplate::new(200).set_body_json(body);
    /// #     Mock::given(path(at)).respond_with(body).mount(&idp).await;
    /// # };
    /// # let (key, mut jwk, kid) = oauth_generate_rsa_keypair();
    /// # jwk["alg"] = json!("PS256");
    /// # let mut metadata = oauth_discovery_document(&idp.uri());
    /// # metadata["id_token_signing_alg_values_supported"] = json!(["PS256"]);
    /// # metadata["pushed_authorization_request_endpoint"] = json!(format!("{}/par", idp.uri()));
    /// # answer("/.well-known/openid-configuration", metadata).await;
    /// # answer("/jwks", json!({ "keys": [jwk] })).await;
    /// # answer("/par", json!({ "request_uri": "urn:par:1", "expires_in": 60 })).await;
    /// # let mut header = Header::new(Algorithm::PS256);
    /// # header.kid = Some(kid);
    /// # let sign = |mut claims: Value| {
    /// #     (claims["iss"], claims["aud"]) = (json!(idp.uri()), json!("test-client-id"));
    /// #     (claims["iat"], claims["exp"]) = (json!(now), json!(now + 60));
    /// #     axess_factors::jwt::encode(&header, &claims, &EncodingKey::from_rsa_der(&key))
    /// # };
    /// # let signer = ClientAssertionSigner::from_pem("test-client-id", &oauth_rsa_private_pem(&key), Algorithm::PS256)?;
    /// # let provider = oauth_discover_provider(&idp.uri()).await.with_clock(std::sync::Arc::new(clock.clone()));
    /// # let backend = axess_core::InMemoryBackend::new()
    /// #     .with_default_tenant("acme", "Acme Inc.")
    /// #     .with_user_password("alice", "acme", "Sample2+");
    /// // `provider` is the builder discovery returned.
    /// let fapi = FapiConfig { require_jarm: true, ..FapiConfig::default() };
    /// let provider = provider.with_private_key_jwt(signer).with_fapi(fapi).build()?;
    /// # let authn = AuthnService::builder_from_backend(backend.clone())
    /// #     .with_clock(clock)
    /// #     .with_oauth_provider(provider)
    /// #     .build();
    /// # // In a handler: `authn.with_audit_context(audit)`, `audit` its extractor.
    /// # let service = authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    /// # let session = test_session();
    ///
    /// let options = OAuthLoginOptions::default();
    /// let (idp_url, state) = service.begin_oauth_login("test", &options, &session).await?;
    /// # assert!(idp_url.as_str().contains("request_uri=urn"), "{idp_url}");
    /// # let nonce = session.get_custom("axess.oauth.nonce").await;
    /// # let id_token = sign(json!({ "sub": "idp-alice", "nonce": nonce }))?;
    /// # answer("/token", json!({ "access_token": "at-1", "token_type": "DPoP", "id_token": id_token })).await;
    /// # let response = sign(json!({ "code": "code-1", "state": state }))?;
    ///
    /// // The callback, `/callback/test?response=..`, in the same session:
    /// let route = OAuthCallbackRoute::global("test");
    /// let claims = service.finish_oauth_login_jarm(route, &response, &session).await?;
    /// assert_eq!(claims.subject, "idp-alice");
    ///
    /// // The application finds its user by issuer and subject.
    /// # let tenant = backend.default_tenant().await?.id;
    /// # let user = backend.find_user("alice", &tenant).await?.ok_or("a user")?;
    /// service.complete_oauth_login(&user, &claims, &session).await?;
    /// assert_eq!(session.user_id().await, Some(user.id));
    /// # Ok(())
    /// # }
    /// ```
    #[tracing::instrument(
        skip(self, route, response, session),
        fields(
            callback_provider = %super::super::logged_provider_name(route.provider()),
            callback_tenant = ?route.tenant(),
        )
    )]
    pub async fn finish_oauth_login_jarm(
        &self,
        route: OAuthCallbackRoute<'_>,
        response: &str,
        session: &AuthSession,
    ) -> Result<axess_factors::oauth::OAuthClaims, axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::{OAuthError, keys as oauth_keys};

        session.require_checked().await?;
        if response.len() > MAX_JARM_RESPONSE_BYTES
            || route.provider().len() > crate::validation::MAX_OAUTH_PARAM_BYTES
        {
            return Err(OAuthError::InvalidParameter);
        }
        let provider_name = session
            .get_custom(oauth_keys::PROVIDER)
            .await
            .and_then(|v| v.as_str().map(str::to_string))
            .ok_or(OAuthError::NoFlow)?;
        let stored_csrf = session
            .get_custom(oauth_keys::CSRF_STATE)
            .await
            .and_then(|v| v.as_str().map(str::to_string))
            .ok_or(OAuthError::NoFlow)?;
        let binding = self
            .ceremony_binding(&stored_csrf, &provider_name, session)
            .await?;
        // The ceremony stays when its provider does not resolve: nothing has
        // been verified yet, so the response may be anyone's.
        let resolved = match self
            .ceremony_provider(binding, &provider_name, session)
            .await
        {
            Ok(resolved) => resolved,
            Err(e) => {
                tracing::warn!(
                    provider = %super::super::logged_provider_name(&provider_name),
                    error = %e,
                    "the provider of a signed authorization response does not resolve"
                );
                self.record_oauth_failure(
                    AuthFailureReason::ProviderUnavailable,
                    &provider_name,
                    session,
                )
                .await?;
                return Err(e);
            }
        };
        let provider = &resolved.provider;

        let verified = match provider.verify_authorization_response_jwt(response) {
            Err(OAuthError::UnknownKid(_) | OAuthError::JwksExpired) => {
                if let Err(e) = provider.refresh_jwks().await {
                    tracing::warn!(error = %e, "JWKS refresh before JARM retry failed");
                }
                provider.verify_authorization_response_jwt(response)
            }
            other => other,
        };
        let verified = match verified {
            Ok(v) => v,
            Err(e) => {
                // The ceremony stays: anyone can post to the callback, and
                // a response that is not the IdP's must not end a flow the
                // IdP is still about to answer.
                tracing::warn!(
                    provider = %super::super::logged_provider_name(&provider_name),
                    error = %e,
                    "authorization response JWT did not verify"
                );
                self.record_oauth_failure(
                    AuthFailureReason::ProviderMismatch,
                    &provider_name,
                    session,
                )
                .await?;
                return Err(OAuthError::IdTokenValidation(
                    "authorization response did not verify".to_string(),
                ));
            }
        };

        // The response is the IdP's; whether it is this ceremony's is what
        // `state` says. A signed response for another flow (an attacker's
        // own, with its error or its code) is refused without touching the
        // ceremony, before its error or a missing code could end it.
        let state_is_ours = verified
            .state
            .as_deref()
            .is_some_and(|state| bool::from(state.as_bytes().ct_eq(stored_csrf.as_bytes())));
        if !state_is_ours {
            tracing::warn!(
                provider = %super::super::logged_provider_name(&provider_name),
                "authorization response state is not this ceremony's; refusing"
            );
            self.record_oauth_failure(AuthFailureReason::CsrfMismatch, &provider_name, session)
                .await?;
            return Err(OAuthError::CsrfMismatch);
        }

        if verified.error.is_some() {
            tracing::warn!(
                provider = %super::super::logged_provider_name(&provider_name),
                "the identity provider refused the authorization request"
            );
            self.record_oauth_failure_and_clear(
                AuthFailureReason::from("authorization_refused"),
                &provider_name,
                session,
            )
            .await?;
            return Err(OAuthError::TokenExchange(
                "the identity provider refused the authorization request".to_string(),
            ));
        }
        let (Some(code), Some(state)) = (&verified.code, &verified.state) else {
            // This ceremony's own response, and no better one will follow.
            self.record_oauth_failure_and_clear(
                AuthFailureReason::from("authorization_response_incomplete"),
                &provider_name,
                session,
            )
            .await?;
            return Err(OAuthError::InvalidParameter);
        };
        self.finish_oauth_login_checked(
            route,
            AuthorizationResponse {
                code,
                state,
                iss: Some(&verified.iss),
                form: ResponseForm::Jarm,
            },
            Some(resolved),
            session,
        )
        .await
    }
}
