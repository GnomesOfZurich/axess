"""The names 0.21.0 removes: the REMOVED_IN_0_21 set of
scripts/check-doc-identifiers.sh, which answers each only on a page under
`docs/production/migrating/` and reports it on any other page and in a doc
comment of a library crate's production source (scripts/lib/removed_names.py
says how an entry is matched). A commit that removes a name adds it here,
under the change that removed it.

Run with `python3 -I`; the caller puts this directory on sys.path.
"""

NAMES = {
    # The client an egress policy builds carries whichever policy built it,
    # unscreened included, so it is named for where it may connect. The old
    # name stays a deprecated alias through 0.21.x.
    "ScreenedClient",
    # A `require_authz!` resource id is one path value, taken whole: the
    # template filling, the separator guard and the checks of the joined
    # forms went with the session values in an id.
    "interpolate_path_params",
    "path_params",
    "InvalidPathParam",
    "assert_one_path_placeholder",
    "assert_resource_type_is_literal",
    "SINGLE_VALUE_SEPARATORS",
    "ambiguous_id",
    "unknown_placeholder",
    # The macro crate is folded into axess-core, and 0.21.0 does not publish
    # it: the macros keep their paths through the facade.
    "axess-macros",
    "axess_macros",
    # A store's set changes by a reload alone, which refuses a set that
    # reads `context` under an installation without a context provider:
    # adopting a set left the public trait.
    "PolicyEvaluator::adopt",
    # The edge resolves the client address, assigns the request id, writes
    # the trace context and fills the certificate slot: what a handler read
    # from the extension map it takes as an extractor of a new name, and the
    # layers are the edge's. The live address source has no unknown; the
    # stored one is `IpSource`. The events crate keeps a `TraceContext` of
    # its own, so the trace type is held by its paths.
    "ClientIp",
    "client_ip::",
    "Source::Unknown",
    "TrustedProxies::client_ip",
    "PeerCertChain",
    "RequestId",
    "RequestIdExt",
    "RequestIdLayer",
    "trace_context::TraceContext",
    "axess::TraceContext",
    "axess_core::TraceContext",
    "TraceContext::from_request",
    "TraceContextLayer",
    # The services those layers and the CSRF layer wrapped a router in are
    # the edge's and the CSRF step's own, crate-private.
    "RequestIdService",
    "TraceContextMiddleware",
    "CsrfService",
    # The session layer is `Sessions`, which a session assembly of the stack
    # applies; the CSRF layer is the guarded assembly's `csrf(..)` step; the
    # token and its issuer are the extractors `CsrfFormToken` and
    # `CsrfTokenIssuer`.
    "SessionLayer",
    "CsrfLayer",
    "CsrfToken",
    "CsrfIssuer",
    # The bound front-channel logout reads the caller's session, so it is
    # routed inside the sessions through the method router it hands out.
    "BoundFrontChannelLogoutHandler::handle_frontchannel_logout",
    # The principal steps are `SessionPrincipals`, which a session assembly
    # holds, with the `WorkloadSteps` it may add; neither goes into the
    # request's extensions.
    "PrincipalResolverChain",
    # The device-key routes are mounted by a session assembly's
    # `device_keys(..)`, which holds its sessions to the key service and puts
    # a rate limiter in front of the routes, unless the mount says by name
    # that they have none: the key service hands out no router, and
    # `Sessions` takes no key service of its own.
    "DeviceKeyService::router",
    "Sessions::with_device_keys",
    # The mTLS and SPIRE configurations take their provider as an argument
    # and read none the process installed: `axess::tls` names the default.
    # Both SPIFFE verifiers take a list of the peers they admit.
    "installed_provider",
    "SpiffeServerCertVerifier::with_peer_id",
    # A gate holds what it decides with: `AuthzGates`, built where the
    # router is built and handed to `require_authz!`, replaces the
    # installation a gate read from the request. The authentication gates
    # are values, `AuthGate::authenticated`, `live`, `partial` and
    # `predicate`, attached with `.gate(..)`, in place of the macros and the
    # validator layer.
    "AuthzInstallation",
    "require_authn!",
    "require_partial_authn!",
    "predicate_required!",
    "require_valid_session",
    # A rate limiter's key is its constructor (`RateLimiter::by_peer`,
    # `by_client_address`, `by_user`, ..): no value carries a key kind, the
    # configuration holds what is not the key, and the login limit reads the
    # identifier from the login handler's own body value through
    # `LimitedLogin` and `limit_logins`.
    "KeyExtractor",
    "RateLimitLayer",
    "RateLimitService",
    "RateLimitUserId",
    "RateLimitTenantId",
    "RateLimitLoginIdentifier",
    "inject_login_identifier",
    "allow_shared_bucket",
    "key_extractor",
    "RateLimitConfigBuilder::key",
    "RateLimitConfigBuilder::allow_shared_bucket",
    # The key kinds' variant names: `PeerIp` goes with `KeyExtractor`, and
    # `ForwardedIp`, which an earlier release replaced, was still named by
    # the limiter's doc comment that goes with it; the migration pages name
    # both.
    "PeerIp",
    "ForwardedIp",
    # The service-secret and bearer-token checks are checks of sealed
    # levels, which the stack applies to their routes
    # (`AuthStack::service_secrets`, `AuthStack::bearer_tokens`): neither is
    # a tower layer, and the caller each proves is an extractor of its level
    # (`ServiceSecretCaller`, `BearerWorkload`), not a value of the
    # extension map.
    "ServiceSecretLayer",
    "ServiceSecretService",
    "ServiceCaller",
    "BearerTokenLayer",
    "BearerTokenService",
    "WorkloadIdentity",
    # A device resolver reads the `ResolveContext` the session layer builds,
    # never the request's extensions: the values the layer left there for it
    # are gone, the check of the device keys a request proved is the layer's
    # own, read through `ResolveContext::keys`, and the fingerprint is taken
    # over the request's headers.
    "SessionUser",
    "SessionTenant",
    "SessionDevice",
    "DeviceCookieSlot",
    "KeyCheck",
    "KeyEnforcement::of",
    "KeyEnforcement::for_tests",
    "extract_from_request",
    # A request's audit is the `RequestAudit` its extractor builds: the
    # event builder stamps one with `with_request_audit`, and replays a
    # stored `AuditContext` with `with_recorded_context`, by name.
    "AuthEventBuilder::with_audit_context",
    # The session fields of the audit records and of a human principal
    # hold a session key and are named `session_key`; the stored name, and
    # the principal's Cedar attribute, stay `session_id`.
    "AuditContext::session_id",
    "AuthEvent::session_id",
    "ArchivedAuthEvent::session_id",
    "IdpSessionEnded::session_id",
    "LayerSessionEnded::session_id",
    "HumanPrincipal::session_id",
    # A verifier, a bearer issuer and `verify_jwt` take a `JwsPolicy`: the
    # algorithms and the least RSA key in one value, in place of a list of
    # algorithms.
    "ALLOWED_ALGORITHMS",
    "JwtVerifier::with_algorithms",
    "with_algorithms",
    # The FAPI profile holds one `JwsPolicy` for every signature it covers,
    # `FapiConfig::jws_policy`, in place of a list of ID-token algorithm
    # names.
    "FAPI_ID_TOKEN_ALGS",
    "allowed_id_token_algs",
    # A provider's ID-token pin is a `JwsPolicy`, typed:
    # `with_id_token_policy` in place of a list of JOSE names read at build.
    "OAuthProviderBuilder::with_id_token_signing_algs",
    "with_id_token_signing_algs",
    # A device key and a key proof's key name their curve, P-256 or P-384:
    # `DevicePublicKey` and `EcPublicKey` replace the P-256 types, and the
    # algorithms a proof may be signed with are its shape's
    # (`KeyProofShape::algorithms`), not one constant.
    "P256PublicKey",
    "P256Key",
    "KEY_PROOF_ALG",
    # A DPoP proof is signed with the algorithm of its key's curve, and a
    # verifier accepts a set: `DPOP_SIGNING_ALGS` replaces the one name.
    "DPOP_SIGNING_ALG",
    # A DPoP key is made on the curve its provider signs with, so it is
    # asked of a scope by provider name: `ScopedOAuth::new_dpop_key`.
    "AuthnService::new_dpop_key",
    # A DPoP key exports only through `DpopKey::to_bytes`, which names its
    # curve: the bare 32-byte scalar a P-384 key does not have went.
    "DpopKey::to_seed_bytes",
    "to_seed_bytes",
    # An RSA client key signs on either JWT backend, so the refusal of one
    # the build had not chosen is gone with the feature that chose it.
    "ClientAssertionError::RsaNotChosen",
    "RsaNotChosen",
    "client-assertion-rsa",
    # The one earlier Argon2 cost is a list of every earlier generation,
    # `with_previous_argon2_costs`.
    "AuthnServiceBuilder::with_previous_argon2_cost",
    "with_previous_argon2_cost",
    # The password-run record keeps nothing until it is armed: the guard
    # `recording::start` returns reads it, where `take_runs` read a record
    # every hash had filled.
    "take_runs",
}
