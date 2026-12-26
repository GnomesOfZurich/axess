# Impersonation standing, tenant egress and unverified signups

This page covers five rules: an impersonation ends with its
administrator's standing, tenant-supplied provider URLs are screened, an
unverified signup writes nothing, only a proven device lifts a lockout,
and an account's live reset links are bounded.

## An impersonation ends with its administrator

An impersonation session lasts only while the administrator who began it
is in good standing. Suspending or deleting them, or ending their sessions,
ends it on its next request. So does ending the one session it was begun
on, by any key that session had: a provider's logout token for the login, or
a kick.

**How.** The session is registered under the target, so the target's own
revocations reach it. A second entry stands under
the administrator, keyed by the SHA-256 of a dedicated tag, the
administrator, the target and the start time
(`Impersonation::registry_anchor`). It is the entry of the session the
impersonation was begun on, moved to that key in one step as a rotation moves
one, so an ending by an earlier key follows it, and a session that was ended
meanwhile leaves nothing to move and refuses the impersonation. The key does not change when the
session rotates and names no session row. On every request of an
impersonated session, the session layer asks the registry about both
entries and ends the session when either is gone. `AuthGate::live` and the
authorization gates ask the same, so it holds under a layer built without a
registry as well, and a socket under a `RevocationAwareSocket` watches both
entries. `suspend_user`,
`delete_user` and `invalidate_user_sessions` end every entry under the
administrator, the anchor included; `end_impersonation` removes it.

The layer checks the registry rather than the administrator's account
because it has no identity store, and every revocation path already writes
to the registry.

**Failure modes.**

- A registry that cannot answer is `unknown`, and the layer's
  `UnknownLiveness` policy decides, as for any session.
- A registry that holds entries for a bounded time keeps the anchor alive
  while the impersonation is in use.
- An impersonation registers two entries: the anchor, under the administrator,
  and the session itself, under the target. The target's session limit is not
  applied when it begins; at the target's next login it counts as one of their
  sessions.
- The anchor counts as one of the administrator's sessions for
  `with_max_sessions_per_user`, in place of the session the impersonation was
  begun on and with that session's age; evicting it ends the impersonation. Under a limit, a registry that
  cannot list the administrator's sessions refuses the impersonation (`NoFlow`,
  audit reason `session_not_registered`).

**Who may begin one.**

- An administrator cannot impersonate themselves (`NoFlow`, audit reason
  `self_impersonation`).
- Of two requests that begin an impersonation on the same session one does.
  The other leaves the session as it was (`NoFlow`, reason
  `session_not_claimed`); `ExternalService` with that reason says that the
  session store did not answer.
- An administrator whose session was ended since cannot begin one: the service
  asks its registry where the session layer has none, ends the session and
  refuses (`NoFlow`, reason `session_not_claimed`).
- `AuthnServiceBuilder::with_impersonation_max_authn_age(window)` refuses
  an administrator whose authentication is older than `window` (`NoFlow`,
  reason `authn_too_old`); they step up and retry. There is no limit by
  default.
- An impersonation that fails after the anchor was registered ends the
  anchor. If the registry does not confirm, the caller gets
  `ExternalService` naming the anchor, and the ending is retried in the
  background up to five times over about 15 seconds. An anchor that still
  stays lasts until the registry's entry lifetime passes unused, or until
  the administrator's sessions are ended.

**A handler that changes who a session is.** A rotation in which the user
changed is treated like a login's: the layer checks the new key the
handler registered for the new user, not the old key under the new user.

## Tenant-supplied provider URLs are screened

The issuer URL a tenant writes, and every URL its discovery document
names, are checked before they are fetched, and every connection is
checked again at the address it resolves to. Plain HTTP and any loopback,
private, link-local, unique-local, shared-address, metadata, unspecified
or multicast destination are refused by name, an IPv6 address that carries a
reserved IPv4 one included.

### The policy

`axess_factors::egress::EgressPolicy`, in its own `egress` feature (turned
on by `oidc`, `social` and `outbound-oauth`):

| Policy | What it allows |
|--------|----------------|
| `screened()` (default) | HTTPS to public addresses |
| `screened_allowing_loopback_http()` | the same, and plain HTTP to loopback; for tests and local development |
| `unscreened()` | any address, HTTPS or loopback HTTP; the named opt-out for an identity provider on the deployment's own network |

- `StoredTenantOAuthProviders` applies `screened()` unless
  `with_egress_policy` says otherwise. `upsert` refuses an issuer the
  policy refuses, and a record written past `upsert` is refused when its
  provider is built.
- `OAuthProviderConfig::discover` and `discover_with_private_key_jwt` run
  under `screened()`. `discover_screened` and
  `discover_screened_with_private_key_jwt` take the policy: for a tenant
  provider you build yourself, an IdP on your own network (`unscreened()`),
  or a loopback mock (`screened_allowing_loopback_http()`).
- `SocialProvider::new_screened` and `OutboundOAuthClient::new_screened`
  take the policy, check their endpoints and connect through a client it
  built; their `new` uses `screened()`.

### Connect-time checks

- The client's DNS resolver drops every reserved address from an answer
  and fails when none is left, so a name that points at, or later changes
  to, a reserved address is refused at connect. A host written as an
  address is refused by the URL check.
- The discovery document's `jwks_uri`, `authorization_endpoint`,
  `token_endpoint`, `userinfo_endpoint`, `end_session_endpoint`,
  `revocation_endpoint`, `pushed_authorization_request_endpoint`,
  `device_authorization_endpoint` and every `mtls_endpoint_aliases` entry
  are checked.
- Redirects are off.
- Certificate checks send nothing: rustls verifies against the client's
  trust anchors, and the operating system's verifier (which may fetch an
  issuer or revocation list) is not asked.

### The client carries its policy

`EgressPolicy::build_client` returns an `EgressClient`, with the caller's
settings applied first and the policy's last.

- The caller's settings are a `ClientSettings`: timeouts, a `User-Agent`,
  trust anchors, a trusted root certificate and a client certificate,
  nothing else. Nothing the caller sets can turn redirects or the
  environment proxy back on, turn the resolver screen off, or pin a host
  name around it.
- `DiscoveryDocument::fetch`, `Discovery::fetch`, `JwksCache::fetch` and
  `JwksCache::from_parts` take only that client and screen their URLs
  under its policy. Each, and every refresh, refuses a redirect or an
  answer from another URL than the one requested.
- The provider keeps the policy discovery ran under and builds every later
  client from it. Under FAPI with mTLS, the certificate-presenting client
  is built the same way, and each `mtls_endpoint_aliases` entry is checked
  before a token, PAR, userinfo or revocation request goes to it.

### Credential timeouts

Clients that send credentials are built with
`EgressPolicy::build_credential_client`: the token requests of the outbound
OAuth client, social login, the FAPI mTLS client, the ownership probe,
token exchange, stored delegation and the cloud STS adapters.

- The request timeout is held to two minutes
  (`MAX_CREDENTIAL_REQUEST_TIMEOUT`) and the connect timeout to 30 seconds
  (`MAX_CREDENTIAL_CONNECT_TIMEOUT`), whatever `ClientSettings` asks.
  Per-request bounds (`with_timeout`, `with_request_timeout`) are held to
  two minutes too.
- `EgressClient::request_timeout` and `EgressClient::connect_timeout`
  report the built values.
- A function that takes its client from the caller and sends credentials
  (the client authentication probe, the stored delegation's code exchange)
  bounds each request by `EgressClient::credential_request_timeout`.

### Crypto provider and trust anchors

- A policy-built client runs on the rustls crypto provider the process
  installed. With none, `build_client` returns
  `ClientBuildError::NoCryptoProvider`. Call
  `axess::tls::install_default_provider()` at start and stop when it
  returns `OtherProviderInstalled` (see
  [Security posture](../production/security-posture.md#tls-crypto-provider)).
- Servers are verified against the policy's `TrustAnchors`:
  `TrustAnchors::platform()` (the OS store, the default),
  `TrustAnchors::bundled()` (the Mozilla roots compiled in, feature
  `bundled-roots`, for a host with no usable store), or
  `TrustAnchors::from_pem` (your own set only).
- `EgressPolicy::with_trust_anchors` sets them for every client the policy
  builds; `ClientSettings::trust_anchors` for one client;
  `ClientSettings::root_certificate` adds one root beside them.
- An empty set is refused when made (`TrustAnchorsError::NoCertificate`),
  and a platform store that is empty or cannot be read when a client is
  built (`ClientBuildError::Tls`); see
  [Security posture](../production/security-posture.md#trust-anchors) for
  what each system's store distrusts.
- The TLS configuration is built from the installed provider and the
  anchors and handed to the HTTP client whole.

### openidconnect

With the `oidc` feature, `EgressClient` implements openidconnect's and
oauth2's async HTTP client trait, so a request you build with
openidconnect goes through the same policy: the URL is checked first
(`EgressRequestError::Refused`, nothing sent), the request is bounded by
`EgressClient::credential_request_timeout`, a redirect is returned rather
than followed, and an answer over `MAX_CLIENT_ANSWER_BYTES` (1 MiB) is
refused. openidconnect is built without an HTTP client of its own.

### Failure modes

- A URL the policy refuses is a configuration error naming the setting and
  the range, not the URL (`OAuthError::Config`, `SocialError::Config`,
  `OAuthClientError::EgressRefused`). A plain-HTTP endpoint in the discovery
  document, and a name that resolves to a refused address, come out as a
  failed discovery or key fetch, whose text may name the URL.
- A screened client never follows `HTTP_PROXY`, `HTTPS_PROXY` or
  `ALL_PROXY`, since a proxy that resolves names would hide the
  destination. Behind such a proxy, use `unscreened()` (which follows
  them) and filter at the proxy.
- Under the default anchors, `SSL_CERT_FILE` and `SSL_CERT_DIR`, when set,
  replace the system store. To keep roots out of the environment's hands,
  name your own (`EgressPolicy::with_trust_anchors` with
  `TrustAnchors::from_pem` or `TrustAnchors::bundled`).

## An unverified signup holds nothing in the stores

`begin_signup` writes no user. It admits the password (the tenant's rules,
then the breached-password check), hashes it once, and keeps the account
and hash in the session's pending signup, kept small by the bounds on the
identifier and display name. `complete_signup` creates the account,
active, and stores the password once the secret is verified. Starting a
signup and walking away holds no identifier, and there is no row to
expire.

**Equal work.** A free identifier, a taken one and one held by a candidate
row get the same answer (`Started`, with a secret only for the free one),
the same store calls (the tenant, its password rules, the user lookup, one
audit row) and the same single Argon2id hash, which the taken path drops.

- Send the verification mail off the request path (a queue or a spawned
  task), or the mail server's time tells free from taken.
- An identifier another account took between begin and complete answers
  as a wrong secret and creates nothing (or as `AuthnError::Store`, when it
  is taken while the account is being created).
- A passkey is enrolled after completion, from the authenticated session;
  a session pending a signup cannot enrol one.

**Candidate rows.** A deployment upgraded from a release that created the
account at begin, as a `Candidate`, may still hold such rows. Each holds
its identifier, and a signup for it is answered as taken.

- `purge_expired_candidates(limit)` deletes candidates older than
  `candidate_ttl`: `DEFAULT_CANDIDATE_TTL` (24 hours), or
  `with_candidate_ttl`, never shorter than the verification secret's life.
  It goes through `IdentityAdmin::delete_candidates_created_before`, writes
  one `AccountDeleted` row per deletion, and removes at most `limit` per
  call. Run it from a timer, again while it returns `limit`.
- The session that began such a signup may submit it again, even past
  `candidate_ttl`: it gets a new secret for the same candidate and a
  `SignupResumed` row, and the new secret activates the candidate with the
  password stored at begin. The resubmitted password is hashed and dropped,
  as on the taken path.

## A device lifts a lockout only when the client proved it

The per-account lockout lets an account's own `Seen` or `Trusted` device
through, but only a device the request proved.

- The session records the device a resolver bound; each request notes
  whether it proved it (`SessionData::device_proven`, never stored).
- A `DeviceResolver` returns a `BoundDevice`: `Proven` only from a
  `ProvenDevice`, which only `resolve_or_keep` and `resolve_proven` yield,
  or `Unproven` for a bare id. Both yield one for a request that presents
  the device's cookie token, and for a device they create on that request.
- Under a session layer that enforces device keys, a keyed device is
  proven only by its key.
- A request that presents no token (a cross-site visit, or a copied
  session cookie alone) keeps the session's device as `Unproven`.
- The lockout reads `ReadOnlySession::proven_device`, so neither a device
  found by fingerprint nor one a session only kept lifts a lock.

## A reset request never invalidates a live link

An account holds up to `DEFAULT_MAX_LIVE_RESET_TOKENS` (3) live reset
tokens. `store_reset_token` adds one unless the account is full. A request
beyond that is audited as `live_tokens_full` and answered `None`, as an
unknown identifier is. Using any one token deletes all of the account's
tokens.
