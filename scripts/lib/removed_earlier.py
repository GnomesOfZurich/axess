"""The names earlier releases removed: the REMOVED set of
scripts/check-doc-identifiers.sh.

Not ours to define. Each entry is a claim about provenance, not a mute.
Names this workspace deliberately removed, which the migration guide must
still write in order to tell an adopter to delete their call. Distinct from
the gate's ALLOW, which is for names that were never ours.

Keep this list short-lived: an entry belongs here for the release that
removed the name and the one that documents the migration, then goes when
that migration section is retired. A permanent entry means the gate has
stopped checking something it should.

Holds bare type and method names and `Type::member` alike; every branch of
the gate consults it, so a removed *type* has a way through the gate that is
not ALLOW, which would be a false claim about provenance. A removal of
0.21.0 goes into scripts/lib/removed_in_0_21.py, never here.

Run with `python3 -I`; the caller puts this directory on sys.path.
"""

NAMES = {
    # 0.20.0: the configured windows held as signed counts of seconds are
    # `std::time::Duration`s with the `_secs` suffix dropped, and the cap
    # refusal that could no longer be negative is `ZeroCap`; the "0.19.0 to
    # 0.20.0" section names each old name to say what replaces it.
    "DpopVerifyRequest::max_iat_skew_secs", "DpopProofRequest::max_iat_skew_secs",
    "max_iat_skew_secs", "MAX_IAT_SKEW_SECS",
    "RequestProofCheck::max_age_secs", "RequestProofCheck::max_ahead_secs",
    "max_ahead_secs",
    "StoredDelegationSession::with_refresh_skew_secs", "with_refresh_skew_secs",
    "LifetimeFault::NonPositiveCap", "NonPositiveCap",
    # 0.20.0: the bounds and settings held as integer counts of seconds are
    # `std::time::Duration`s with the `_secs` or `_seconds` suffix dropped;
    # the same section names each old name to say what replaces it.
    "MAX_IAT_AGE_SECS", "MAX_IAT_FUTURE_SECS", "JTI_RETENTION_SECS", "GRACE_SECS",
    "ValidationConfig::leeway_secs", "leeway_secs", "MAX_LEEWAY_SECS",
    "FapiConfig::max_id_token_lifetime_secs", "max_id_token_lifetime_secs",
    "SignerSpec::assertion_ttl_secs", "assertion_ttl_secs",
    "EmailOtpConfig::ttl_secs", "MIN_EMAIL_OTP_TTL_SECS", "MAX_EMAIL_OTP_TTL_SECS",
    "TotpConfig::period_secs", "period_secs",
    "AssumeRoleWithWebIdentityRequest::duration_seconds",
    "AssumeRoleWithWebIdentityRequest::with_duration_seconds", "with_duration_seconds",
    # 0.20.0: no stored session is carried over, so the migrate step, the
    # Valkey session store's legacy-blob switch and the JSON read's error
    # variant are gone; the "0.19.0 to 0.20.0" section names each under
    # "Compile breaks".
    "SessionData::migrate", "ValkeySessionStore::with_legacy_blobs",
    "SqlStoreError::Serialization",
    # 0.20.0: no code outside the cookie reads a session's id, so the
    # extractor's accessor and the snapshot's field that handed it out are
    # gone for `session_key`; the same section names both.
    "AuthSession::session_id", "AuthSnapshot::session_id",
    # 0.20.0: the discovery fetches that named their policy beside a client
    # of the caller's own (`fetch_screened`), the profile's `jwt_verifier`,
    # the by-name token revocation and the nine provider reload and removal
    # methods on `AuthnService` are gone; the "0.19.0 to 0.20.0" section names
    # each under "Compile breaks" to say what replaces it, and two earlier
    # sections name them where they were introduced.
    "DiscoveryDocument::fetch_screened", "Discovery::fetch_screened", "fetch_screened",
    "ProfileValues::jwt_verifier", "jwt_verifier",
    # 0.20.0: the setters that replaced a library-built HTTP client with one
    # of the caller's own, or handed out the raw builder, are gone in favour
    # of `with_client_settings`; the same section names them, each by its
    # type, which is how the semver inventory reads a break.
    "OutboundOAuthClient::with_http_client", "with_http_client",
    "TokenExchangeClient::with_http_client", "StoredDelegationSession::with_http_client",
    "AwsStsClient::with_http_client", "AzureFicClient::with_http_client",
    "GcpStsClient::with_http_client", "GcpServiceAccountImpersonator::with_http_client",
    "SocialProvider::with_http_client_builder", "with_http_client_builder",
    "AuthnService::revoke_oauth_token",
    "AuthnService::reload_ldap", "reload_ldap",
    # 0.20.0: the helpers that read the global registration by a provider's
    # name, the raw client builder of the egress policy, the unbound type's
    # constructor of the bound front-channel handler and the old name of
    # `ScopedOAuth::attributed_to` are gone; the same section names them, and
    # the "0.15.0 to 0.16.0" section names two where they were introduced.
    "AuthnService::fetch_userinfo",
    "AuthnService::build_end_session_url", "AuthnService::generate_dpop_proof",
    "RequestAuthnService::refresh_oauth_token",
    "EgressPolicy::client_builder", "client_builder",
    "FrontChannelLogoutHandler::new",
    "ScopedOAuth::as_user", "as_user",
    # 0.20.0: the eight provider reload and removal methods beside
    # `reload_ldap` above, and the callback form that took the `iss` beside
    # the others; the same section names each by its type, which is how the
    # semver inventory reads a break.
    "AuthnService::reload_oauth_provider", "AuthnService::remove_oauth_provider",
    "AuthnService::reload_tenant_oauth_provider",
    "AuthnService::remove_tenant_oauth_provider", "AuthnService::reload_fido2",
    "AuthnService::reload_fido2_with", "AuthnService::remove_fido2",
    "AuthnService::remove_ldap",
    "RequestAuthnService::finish_oauth_login_with_iss",
    "reload_oauth_provider", "remove_oauth_provider", "reload_tenant_oauth_provider",
    "remove_tenant_oauth_provider", "reload_fido2", "reload_fido2_with", "remove_fido2",
    "remove_ldap", "finish_oauth_login_with_iss",
    # 0.19.0: the `testing-oauth` feature of axess-core is gone, its fixtures
    # live in the `axess-testing` crate; the "0.18.0 to 0.19.0" section names it.
    "testing-oauth",
    # 0.20.0: `AuthzStore::role_uid` went with `tenant_uid`, `platform_uid`
    # and `entity_uid`, which nothing on the store took; the "0.19.0 to
    # 0.20.0" section names them to say `make_entity_uid` builds each, each by
    # its type, which is how the semver inventory reads a break.
    "AuthzStore::role_uid", "AuthzStore::tenant_uid", "AuthzStore::platform_uid",
    "AuthzStore::entity_uid",
    "role_uid", "tenant_uid", "platform_uid", "entity_uid",
    # 0.20.0: the holder lookup left the trait when the claim began to answer
    # who holds the id; the "0.19.0 to 0.20.0" section says what to do with a
    # store's own, and the sections and changelog entries before it name it.
    "FactorStore::fido2_credential_holder",
    "fido2_credential_holder",
    # 0.20.0: the trace context layer and middleware keep their own names
    # only; the "0.19.0 to 0.20.0" section names the two others under
    # "Compile breaks" to say which type takes each one's place.
    "TraceIdLayer", "TraceIdMiddleware",
    # 0.20.0: the W3C Trace Context feature is `trace-context`; the same
    # section names the feature it replaces, to say what to change in
    # Cargo.toml.
    "trace-id",
    # 0.20.0: the module is `trace_context`; the same section names each
    # item by its old module path to say where it is now.
    "trace_id::TraceContext", "trace_id::TraceContextLayer",
    "trace_id::TraceContextMiddleware", "trace_id::TraceIdLayer",
    "trace_id::TraceIdMiddleware",
    # 0.18.0: `Fido2Credential::passkey` is `Fido2Credential::key`; the
    # "0.17.0 to 0.18.0" section and the assurance page name the old field.
    "Fido2Credential::passkey",
    # 0.17.0: `AuthnMetrics` is replaced by one trait per concern; the
    # "0.16.0 to 0.17.0" section names it.
    "AuthnMetrics",
    # 0.16.0: the deprecated `refresh_session_with_status_check_in_tenant`
    # and its `RefreshScope` argument went with it; the "0.15.0 to 0.16.0"
    # section names them to say `Refresh::new` replaces each.
    "RefreshScope",
    # 0.16.0: `RevocationAwareSocket::is_revoked` went with the close reasons;
    # the "0.15.0 to 0.16.0" section names it to say `is_closed` replaces it.
    "RevocationAwareSocket::is_revoked", "is_revoked",
    # 0.16.0: `EntityState::is_locked` is `is_suspended`; the "0.15.0 to 0.16.0"
    # section names the old one.
    "EntityState::is_locked", "is_locked",
    # 0.16.0: `AuthzStore::new` became `new_unvalidated`, with `try_new` the
    # validating constructor; the "0.15.0 to 0.16.0" section names the old one.
    "AuthzStore::new",
    # 0.13.0: the unaddressed v1 service signature; the migration guide names it.
    "ServiceSigner::sign",
    # 0.14.0: the provider settings moved from `OAuthProviderConfig` to
    # `OAuthProviderBuilder`; the "0.12.0 to 0.13.0" section names the
    # method where 0.13.0 had it.
    "OAuthProviderConfig::with_required_logout_typ",
    # Removed in 0.14.0: `SidMap::take_subject_sessions` dropped mappings
    # before the registry confirmed, and `SidMap::remove` and
    # `IdentityLookup::lockout_policy` (the fallback of a provided policy
    # method that is now required) had no caller. The "0.13.0 to 0.14.0"
    # section names them to say what replaces them.
    "SidMap::take_subject_sessions", "take_subject_sessions", "SidMap::remove",
    "IdentityLookup::lockout_policy",
    # Removed in 0.6.0. The migration guide (`docs/production/migrating/`) names it under
    # "0.5.0 to 0.6.0" to say the call has no replacement.
    "ShortString::prefix",
    # Removed in 0.7.0: the runtime policy that checked whether a route had
    # wired an audit context. The migration guide (`docs/production/migrating/`) names it to say
    # the check is the compiler's.
    "AuditContextPolicy",
    # Removed in 0.11.0: `verify_reset_token` takes the instant, so the mock
    # no longer needs a clock of its own. The migration guide (`docs/production/migrating/`)
    # names it under "0.10.0 to 0.11.0" to say what replaces it.
    "MockIdentityStore::with_clock",
    # Removed in 0.12.0: the public seal and open with an empty AAD, which
    # bound nothing to the row. The migration guide (`docs/production/migrating/`) names them
    # under "0.11.0 to 0.12.0" to say what replaces them.
    "SessionCrypto::encrypt", "encrypt",
    # Removed in 0.12.0: the store counts, evicts and inserts in one step
    # through `issue_capped`. The migration guide (`docs/production/migrating/`) names it under
    # "0.11.0 to 0.12.0" to say what replaces it.
    "RefreshTokenStore::issue_with_eviction", "issue_with_eviction",
    # Removed in 0.13.0: every administrative call names its actor and
    # defaults to the tenant rail, so the variants that left the actor out or
    # the rail off are gone. The migration guide (`docs/production/migrating/`) names them under
    # "0.12.0 to 0.13.0" to say what replaces them.
    "invalidate_user_sessions_as", "invalidate_session_as",
    "RequestAuthnService::invalidate_user_sessions_as",
    "RequestAuthnService::invalidate_session_as",
    "suspend_user_by", "suspend_user_in_tenant", "suspend_user_by_in_tenant",
    "activate_user_by", "activate_user_in_tenant", "activate_user_by_in_tenant",
    "begin_impersonation_in_tenant",
    "RequestAuthnService::suspend_user_by", "RequestAuthnService::suspend_user_in_tenant",
    "RequestAuthnService::suspend_user_by_in_tenant", "RequestAuthnService::activate_user_by",
    "RequestAuthnService::activate_user_in_tenant", "RequestAuthnService::activate_user_by_in_tenant",
    "RequestAuthnService::begin_impersonation_in_tenant",
    # Removed in 0.14.0: hiding a taken identifier at signup is the default,
    # and `with_signup_conflicts_revealed` is the opt-out.
    # The migration guide (`docs/production/migrating/`) names it under "0.13.0 to 0.14.0".
    "with_hidden_signup_conflicts", "AuthnServiceBuilder::with_hidden_signup_conflicts",
    # Removed in 0.15.0: `totp-rs` left the dependency tree, and with it the
    # `TotpBuilder` re-export; the `moka-cache` feature and `MokaEntityCache`
    # went too. The migration guide (`docs/production/migrating/`) names them under "0.14.0 to
    # 0.15.0" to say what replaces them.
    "TotpBuilder", "moka-cache", "MokaEntityCache",
}
