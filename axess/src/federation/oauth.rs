//! What the providers of a service are built from, take and answer.

/// What `AuthnService::oauth_providers` answers: the global providers
/// in force when it is asked.
pub use axess_core::federation::oauth::OAuthProviderRegistry;
pub use axess_core::{
    AuthUrlResult, ClientAssertionError, ClientAssertionSigner, OAuthClaims, OAuthError,
    OAuthLoginOptions, OAuthProvider, OAuthProviderBuilder, OAuthProviderConfig, ResponseMode,
    SignerSpec, UserInfoClaims, spawn_jwks_refresh,
};
/// The key DPoP-bound tokens are tied to, the algorithm it signs
/// with, what a request needs to sign a proof with it, and the
/// proof. A provider binds its tokens to one by default when the IdP
/// advertises DPoP; keep the key beside the refresh token
/// (`DpopKey::to_bytes`, `DpopKey::from_bytes`).
pub use axess_core::{DpopAlgorithm, DpopKey, DpopProof, DpopSigner, StoredDpopKeyError};
/// What the server may fetch for a URL a tenant supplied: the screen
/// `StoredTenantOAuthProviders` applies, and its named opt-outs; what
/// the policy's builders take and return; the bounds a client that
/// carries credentials is held to; and the errors of openidconnect's
/// requests sent through the client. Whom its clients believe is
/// `axess::tls::TrustAnchors`.
pub use axess_factors::egress::{
    ClientBuildError, ClientSettings, EgressClient, EgressPolicy, EgressRefusal,
    EgressRequestError, MAX_CLIENT_ANSWER_BYTES, MAX_CREDENTIAL_CONNECT_TIMEOUT,
    MAX_CREDENTIAL_REQUEST_TIMEOUT, ReservedRange,
};
/// The curve a DPoP key sits on, which `DpopAlgorithm::curve` names.
pub use axess_factors::jwk_ec::EcCurve;
/// The algorithms a proof may be signed with.
pub use axess_factors::oauth::DpopAlgorithms;
/// The resource server's half of DPoP: the check of a proof, with the
/// record of the `jti`s seen in this process, or in a store every
/// node reaches (`backends::valkey::JtiReplayStore`).
pub use axess_factors::oauth::provider::dpop_verify::{
    DpopJtiCache, DpopProofRequest, DpopVerified, DpopVerifyRequest, MemoryJtiCache,
    verify_dpop_proof, verify_dpop_proof_with_store,
};
/// What the methods of an `OAuthProvider` of your own answer beside
/// the types above: a refresh, a client-credentials token, a device grant's start and polls,
/// and a verified JARM response.
pub use axess_factors::oauth::{
    ClientCredentialsToken, DeviceAuthResponse, DeviceTokenOutcome, JarmResponse, RefreshOutcome,
};

/// The reason on the audit row of an operator's attestation that a
/// tenant owns an OAuth client.
pub use axess_core::authn::service::CLIENT_OWNERSHIP_ATTESTED_REASON;
/// The reason on the row a scoped token revocation writes before
/// the provider is asked.
pub use axess_core::authn::service::OAUTH_REVOCATION_REQUESTED_REASON;
/// The route a callback arrived on, which `finish_oauth_login`
/// compares with the registration the login began with.
pub use axess_core::authn::service::OAuthCallbackRoute;
/// The by-name helpers (refresh, userinfo, revocation, logout URL)
/// resolved by a session's or a tenant's provider.
pub use axess_core::authn::service::ScopedOAuth;
/// The reasons on the rows of an operator's hand-over of a client's
/// issuer and client id: the request, and each record removed.
pub use axess_core::authn::service::{
    CLIENT_PAIR_HAND_OVER_REQUESTED_REASON, CLIENT_PAIR_HANDED_OVER_REASON,
};
#[cfg(any(feature = "sqlite", feature = "sqlite-unbundled"))]
pub use axess_core::federation::oauth_tenant::SqliteTenantOAuthProviderStore;
/// Bring your own IdP: providers resolved by `(tenant, name)` from
/// a store at request time.
pub use axess_core::federation::oauth_tenant::{
    BrokenTenantProvider, IssuerProviders, LiveTenantOAuthProviders,
    MemoryTenantOAuthProviderStore, ReassignedPair, Reproved, StoredTenantOAuthProviders,
    TenantClientCredential, TenantDpop, TenantIdTokens, TenantOAuthProviderRecord,
    TenantOAuthProviderStore, TenantOAuthProviderStoreError, TenantOAuthProviders,
    TenantOAuthRecords, TenantProvider,
};
/// Proof that a tenant owns the client it registers, which the
/// directory asks before it stores a record.
pub use axess_core::federation::oauth_tenant::{
    ClientOwnershipProof, DEFAULT_OWNERSHIP_PROBE_TIMEOUT, OperatorAttestation,
    OwnershipAttestation, OwnershipClaim, OwnershipFuture, OwnershipProofs, OwnershipProven,
    OwnershipPurpose, OwnershipRefused, TokenEndpointProbe,
};
// The providers of a running service, for the back-channel handler.
pub use axess_core::federation::oauth::LiveOAuthProviders;
// IdP-initiated logout: mount the back-channel handler as a route,
// and pass `AuthnService::backchannel_logout_audit` to `with_audit`
// so the sessions it ends are audited.
pub use axess_core::federation::backchannel_logout::{
    BackChannelLogoutHandler, IdpSessionEnded, LogoutAudit, LogoutProviderError,
};
// The `sid` map and the replay log behind a trait, so instances can
// share them (`ValkeySidStore` and `ValkeyReplayLog` with `valkey`).
pub use axess_core::federation::replay_log::{
    LogoutReplayLog, Recorded, ReplayFuture, ReplayLogError,
};
pub use axess_core::federation::sid_map::{
    DisplacedSid, RestoreOutcome, SidEntry, SidKey, SidLookup, SidMap, SubjectSession,
};
pub use axess_core::federation::sid_store::{SidFuture, SidStore, SidStoreError};
#[cfg(feature = "valkey")]
pub use axess_core::federation::valkey_logout::{SidPrefixError, ValkeyReplayLog, ValkeySidStore};
// The front-channel handler, and the bound form `new` returns, which
// ends a session only when it is the request's own and is mounted
// behind the session layer (`new_unbound` makes the plain handler).
pub use axess_core::federation::frontchannel_logout::{
    BoundFrontChannelLogoutHandler, FrontChannelLogoutHandler, FrontChannelLogoutParams,
};

pub use axess_core::{FapiConfig, ParResponse, SenderConstraint};
/// What a [`JwsPolicy`] and a [`ClientAssertionSigner`] are given.
pub use axess_factors::jwt::Algorithm;
/// The JWS policy that `FapiConfig::jws_policy`,
/// `OAuthProviderBuilder::with_id_token_policy` and
/// `TenantIdTokens::policy` carry, and why one is refused. The same
/// type as `axess::jwt::policy::JwsPolicy`, here so that `oauth`
/// names it whichever crate chose the JWT backend.
pub use axess_factors::jwt::policy::{JwsPolicy, JwsPolicyError};
