//! OAuth/OIDC error enum + transient-vs-permanent classification.

fn describe_status(status: Option<u16>) -> String {
    match status {
        None => "no answer".to_string(),
        Some(status) => format!("HTTP {status}"),
    }
}

/// Errors returned by OAuth 2.0 / OIDC operations across discovery, token
/// exchange, ID-token validation, and refresh.
#[derive(Debug, thiserror::Error)]
pub enum OAuthError {
    /// The audit store rejected the event recording this OAuth outcome.
    ///
    /// The flow is failed rather than allowed to proceed unrecorded: an
    /// authentication that leaves no evidence has not, for evidence
    /// purposes, happened. Carries the store's own message.
    #[error("audit store rejected the event: {0}")]
    AuditStore(String),

    /// Provider configuration is missing required fields or fails validation.
    #[error("OAuth configuration error: {0}")]
    Config(String),

    /// Failure fetching or parsing the OIDC discovery document.
    #[error("OIDC discovery failed: {0}")]
    Discovery(String),

    /// Token endpoint rejected the authorization code or returned an unparseable response.
    #[error("token exchange failed: {0}")]
    TokenExchange(String),

    /// ID token failed signature, issuer, audience, or claim-set validation.
    #[error("ID token validation failed: {0}")]
    IdTokenValidation(String),

    /// No provider is registered under the requested name.
    #[error("unknown provider: {0}")]
    UnknownProvider(String),

    /// `state` returned by the IdP did not match the value stored at flow start.
    #[error("CSRF state mismatch")]
    CsrfMismatch,

    /// Callback received but no in-progress flow was found in the session.
    #[error("no OAuth flow in progress")]
    NoFlow,

    /// The session the request brought could not be checked, as a store did
    /// not answer, so whether it holds a ceremony is not known. Nothing was
    /// begun, sent or ended: answered `503 Service Unavailable`, and the same
    /// request may pass a moment later, a callback included.
    #[error("the session could not be checked: a store did not answer")]
    SessionUnverified,

    /// In-progress flow exceeded its TTL before the user completed the IdP redirect.
    #[error("OAuth ceremony expired")]
    Expired,

    /// A begin under the FAPI profile was refused: the session holds the
    /// marker of a pushed authorization request (PAR, RFC 9126) that an
    /// earlier begin made, still in its single-use window (the provider's
    /// ceremony timeout, at most 600 s). The callback that ends the ceremony
    /// the request was pushed for removes the marker, and a begin is
    /// admitted again once the window ends; a retry before then meets the
    /// same refusal, so this is not transient.
    #[error(
        "an earlier pushed authorization request of this session is still in its single-use window"
    )]
    ParInFlight,

    /// A begin was refused: its ceremony (under the FAPI profile, with the
    /// PAR marker written beside it) does not fit in the session's custom
    /// data under its cap (`max_custom_bytes`), and a session written past the
    /// cap loses its custom data, ceremony and all. The application keeps
    /// too much there, or the cap is set too low. A retry meets the same
    /// refusal until the custom data shrinks, so this is not transient.
    #[error("the OAuth ceremony does not fit in the session's custom data")]
    CeremonyTooLarge,

    /// Required callback parameter is missing or malformed.
    #[error("invalid OAuth callback parameter")]
    InvalidParameter,

    /// IdP rejected the refresh token (RFC 6749 `invalid_grant`).
    #[error("refresh token expired or revoked")]
    RefreshTokenExpired,

    /// Operation requires a refresh token but none is stored for this session.
    #[error("no refresh token provided")]
    NoRefreshToken,

    /// Operation requires an access token but none is stored for this session.
    #[error("no access token provided")]
    NoAccessToken,

    /// UserInfo endpoint call failed.
    #[error("userinfo request failed: {0}")]
    UserInfo(String),

    /// Access token expired or was rejected by the resource server.
    #[error("access token expired or invalid")]
    AccessTokenExpired,

    /// Stored access token lacks the scopes required to call UserInfo.
    #[error("insufficient scope for userinfo endpoint")]
    InsufficientScope,

    /// RFC 8628 device authorization endpoint returned an error.
    #[error("device authorization failed: {0}")]
    DeviceAuthorization(String),

    /// JWT verification failed because the `kid` is not present in
    /// the cached JWKS. Callers (e.g. back-channel logout) match on this
    /// variant to trigger a `refresh_jwks()` + retry, instead of fragile
    /// substring-matching the error message.
    #[error("no key in JWKS matching kid `{0}`; call refresh_jwks() to re-fetch")]
    UnknownKid(String),

    /// The cached JWKS is older than its maximum age and was not used.
    /// Callers (e.g. back-channel logout) refresh the key set and retry,
    /// like for [`UnknownKid`](Self::UnknownKid); verification stays refused
    /// until a refresh succeeds.
    #[error("cached JWKS is past its maximum age; call refresh_jwks() to re-fetch")]
    JwksExpired,

    /// RFC 7009 §2.2.1: the authorization server received the
    /// revocation request but does not support the supplied token type
    /// (e.g. it can revoke `refresh_token` but not `access_token`).
    /// Callers should usually log + ignore: a token the AS cannot revoke
    /// is, from its perspective, already "not a valid token".
    #[error("revocation endpoint reports unsupported_token_type")]
    UnsupportedTokenType,

    /// A failure of a token endpoint that a retry may cure: a server-side
    /// (5xx) answer, an answer cut off before its body was complete, or no
    /// answer at all (`status` is `None`). Distinct from
    /// [`TokenExchange`](Self::TokenExchange), where the server refused the
    /// request.
    #[error("token endpoint transient failure ({})", describe_status(*status))]
    TokenEndpointTransient {
        /// HTTP status code returned by the AS (5xx range, or the status of
        /// an answer whose body could not be read to the end), or `None`
        /// when no answer arrived. The response body is not kept: an error
        /// page can echo the request, tokens and secrets included.
        status: Option<u16>,
    },

    /// The UserInfo response names a different subject than the one the
    /// caller expected (OIDC Core 5.3.2). Neither subject is carried: both
    /// are an identity the caller should not have to scrub from a log.
    #[error("userinfo `sub` does not match the expected subject")]
    SubjectMismatch,

    /// The provider binds its tokens to a DPoP key (RFC 9449) and the call
    /// passed none: the `dpop` argument of the [`OAuthProvider`] methods,
    /// or the `dpop_key` argument of the service's `refresh_oauth_token`,
    /// `fetch_userinfo` and `revoke_oauth_token`. Refused before anything
    /// is sent: a bound token presented as `Bearer` is refused by a
    /// resource server that checks the binding and taken by one that does
    /// not. A caller fault, not an IdP refusal; pass the key the login
    /// returned in `OAuthClaims::dpop_key`.
    ///
    /// [`OAuthProvider`]: crate::oauth::OAuthProvider
    #[error(
        "this provider binds tokens to a DPoP key and the call passed none: pass the key \
         the login returned (`dpop` on the provider methods, `dpop_key` on the service)"
    )]
    DpopKeyRequired,

    /// The call passed a DPoP key on a curve the provider's profile does not
    /// permit. Under the FAPI profile with
    /// [`SenderConstraint::DPoP`](crate::oauth::SenderConstraint::DPoP)
    /// every proof is signed `ES256`, which FAPI 2.0 permits; a P-384 key
    /// would sign `ES384`, which it does not. Refused before anything is
    /// sent, on every call that would sign a proof with the key. A caller
    /// fault: a key kept from a session made before the profile was
    /// switched on can be on P-384, and that session signs in again.
    #[error(
        "this provider signs DPoP proofs {} and the call passed a key that signs {}",
        .required.name(),
        .key.name()
    )]
    DpopKeyAlgorithm {
        /// The algorithm the key passed signs with, from its curve.
        key: super::dpop_algorithm::DpopAlgorithm,
        /// The algorithm the provider's profile signs every proof with.
        required: super::dpop_algorithm::DpopAlgorithm,
    },

    /// The `private_key_jwt` signer could not sign the client assertion of
    /// a request. The signer signs one when it is built, so this is a
    /// runtime fault of the signing backend, not a configuration the
    /// caller can correct.
    #[error("client assertion: {0}")]
    ClientAssertion(#[from] crate::client_assertion::ClientAssertionError),

    /// A store or cipher the OAuth surface reads failed: the per-tenant
    /// provider store is unreachable, or a sealed credential could not be
    /// sealed or opened. The cause is kept as the
    /// [`source`](std::error::Error::source). Distinct from
    /// [`Discovery`](Self::Discovery), which is the IdP's document or key
    /// set, and from [`Config`](Self::Config), which is a setting the caller
    /// can correct.
    #[error("OAuth store failed: {0}")]
    Store(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl OAuthError {
    /// A transient token-endpoint failure: the answer's status, or `None`
    /// when none arrived.
    pub(crate) fn transient(status: Option<u16>) -> Self {
        Self::TokenEndpointTransient { status }
    }

    /// Whether retrying the call may succeed.
    ///
    /// `true` for a 5xx from the token endpoint and for network failures
    /// of discovery and userinfo. `false` for a refusal that a retry
    /// repeats: a state mismatch, an expired ceremony, invalid parameters,
    /// an unknown provider, an unsupported token type, and a begin refused
    /// while an earlier pushed request is in its single-use window (up to
    /// ten minutes). `Config(_)`, `IdTokenValidation(_)` and `UnknownKid(_)`
    /// are `false` too: they need a configuration change or `refresh_jwks()`
    /// first. When in doubt the answer is `false`.
    ///
    /// The caller owns the backoff and must cap the attempts:
    ///
    /// ```
    /// use axess_factors::oauth::OAuthError;
    /// use std::time::Duration;
    ///
    /// async fn with_retry<T, F, Fut>(mut op: F) -> Result<T, OAuthError>
    /// where
    ///     F: FnMut() -> Fut,
    ///     Fut: std::future::Future<Output = Result<T, OAuthError>>,
    /// {
    ///     const MAX_ATTEMPTS: u32 = 4;
    ///     let mut delay = Duration::from_millis(250);
    ///     let mut attempt = 1;
    ///     loop {
    ///         match op().await {
    ///             Err(e) if e.is_transient() && attempt < MAX_ATTEMPTS => {
    ///                 tokio::time::sleep(delay).await;
    ///                 delay = delay.saturating_mul(2); // 250ms, 500ms, 1s
    ///                 attempt += 1;
    ///             }
    ///             done => return done, // success, a refusal, or the cap
    ///         }
    ///     }
    /// }
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// # let calls = std::cell::Cell::new(0);
    /// # let down_once = || async { match calls.replace(calls.get() + 1) {
    /// #     0 => Err(OAuthError::Discovery("connection reset".into())),
    /// #     _ => Ok("discovered"),
    /// # } };
    /// # assert!(matches!(with_retry(down_once).await, Ok("discovered")));
    /// # assert_eq!(calls.replace(0), 2);
    /// # let refused = || async { calls.set(calls.get() + 1); Err::<(), _>(OAuthError::CsrfMismatch) };
    /// # assert!(with_retry(refused).await.is_err());
    /// # assert_eq!(calls.get(), 1);
    /// # }
    /// ```
    ///
    /// A misbehaving server can answer transiently for ever, so never retry
    /// without a cap.
    pub fn is_transient(&self) -> bool {
        match self {
            // 5xx from a token endpoint.
            Self::TokenEndpointTransient { .. } => true,

            // Network-class wrappers; the inner String carries the
            // reqwest / openidconnect error, which we cannot pattern-match
            // typedly. Treat as transient by convention; an attacker
            // cannot abuse a retry loop here because the AS is the
            // authoritative gate.
            Self::Discovery(_) | Self::UserInfo(_) => true,

            // An audit-store rejection is an outage on our side, and the
            // same request replayed once the store recovers records
            // correctly. Retrying is the right response; the cap in the
            // caller's loop is what stops it spinning while the store
            // stays down.
            Self::AuditStore(_) => true,

            // An unreachable store answers again once it recovers; a cipher
            // fault does not, but the two share the variant and a capped
            // retry costs little.
            Self::Store(_) => true,

            // Nothing was done, and the store answers again once it recovers.
            Self::SessionUnverified => true,

            // Permanent / semantic rejections; retrying the same input
            // produces the same outcome.
            Self::Config(_)
            | Self::TokenExchange(_)
            | Self::IdTokenValidation(_)
            | Self::UnknownProvider(_)
            | Self::CsrfMismatch
            | Self::NoFlow
            | Self::Expired
            | Self::InvalidParameter
            | Self::RefreshTokenExpired
            | Self::NoRefreshToken
            | Self::NoAccessToken
            | Self::AccessTokenExpired
            | Self::InsufficientScope
            | Self::DeviceAuthorization(_)
            | Self::UnknownKid(_)
            | Self::JwksExpired
            | Self::UnsupportedTokenType
            | Self::SubjectMismatch
            | Self::DpopKeyRequired
            | Self::DpopKeyAlgorithm { .. }
            | Self::ClientAssertion(_) => false,

            // A begin refused while an earlier pushed request is in its
            // single-use window meets the same refusal until the window
            // ends, which can be ten minutes: too long for a retry loop.
            Self::ParInFlight => false,

            // A ceremony that does not fit the session's custom data does not
            // fit on a retry either, until the data shrinks.
            Self::CeremonyTooLarge => false,
        }
    }
}

#[cfg(test)]
mod oauth_error_is_transient_tests {
    use super::OAuthError;

    #[test]
    fn token_endpoint_5xx_is_transient() {
        let e = OAuthError::TokenEndpointTransient { status: Some(503) };
        assert!(e.is_transient());
        assert_eq!(e.to_string(), "token endpoint transient failure (HTTP 503)");
    }

    #[test]
    fn no_answer_is_transient_and_says_so() {
        let e = OAuthError::TokenEndpointTransient { status: None };
        assert!(e.is_transient());
        assert_eq!(
            e.to_string(),
            "token endpoint transient failure (no answer)"
        );
    }

    #[test]
    fn discovery_and_userinfo_are_transient() {
        assert!(OAuthError::Discovery("network".into()).is_transient());
        assert!(OAuthError::UserInfo("timeout".into()).is_transient());
    }

    #[test]
    fn permanent_classes_are_not_transient() {
        for e in [
            OAuthError::CsrfMismatch,
            OAuthError::NoFlow,
            OAuthError::Expired,
            OAuthError::InvalidParameter,
            OAuthError::RefreshTokenExpired,
            OAuthError::NoRefreshToken,
            OAuthError::NoAccessToken,
            OAuthError::AccessTokenExpired,
            OAuthError::InsufficientScope,
            OAuthError::UnsupportedTokenType,
            OAuthError::SubjectMismatch,
            OAuthError::DpopKeyRequired,
            OAuthError::DpopKeyAlgorithm {
                key: crate::oauth::DpopAlgorithm::Es384,
                required: crate::oauth::DpopAlgorithm::Es256,
            },
            OAuthError::UnknownProvider("p".into()),
            OAuthError::Config("c".into()),
            OAuthError::TokenExchange("t".into()),
            OAuthError::IdTokenValidation("v".into()),
            OAuthError::UnknownKid("k".into()),
            OAuthError::JwksExpired,
            OAuthError::DeviceAuthorization("d".into()),
        ] {
            assert!(!e.is_transient(), "expected permanent: {e:?}");
        }
    }

    /// A begin refused while an earlier pushed request is in its single-use
    /// window meets the same refusal until the window ends, which can be ten
    /// minutes: a retry loop must not spin on it.
    #[test]
    fn a_par_in_flight_refusal_is_not_transient() {
        let e = OAuthError::ParInFlight;
        assert!(!e.is_transient());
        assert_eq!(
            e.to_string(),
            "an earlier pushed authorization request of this session is still in its single-use window"
        );
    }

    /// A begin refused because its ceremony does not fit the session's
    /// custom data meets the same refusal until the data shrinks, and its
    /// text names the begin's refusal, not a callback's.
    #[test]
    fn a_ceremony_that_does_not_fit_is_not_transient_and_names_the_begin() {
        let e = OAuthError::CeremonyTooLarge;
        assert!(!e.is_transient());
        assert_eq!(
            e.to_string(),
            "the OAuth ceremony does not fit in the session's custom data"
        );
    }
}
