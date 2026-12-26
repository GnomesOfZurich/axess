# Security Policy

## Reporting a Vulnerability

Report a security issue through GitHub's private vulnerability reporting (**Report a vulnerability** under the repository's Security tab) or to security@gnomes.ch. Do not open a public issue.

**Response targets** (best-effort while the project is pre-1.0):

- **Acknowledgement:** within 48 hours of report
- **Triage and severity assessment:** within 7 calendar days
- **Critical / High fix:** patch release within 7 calendar days of confirmation
- **Medium fix:** patch in the next scheduled release (typically within 30 days)
- **Advisory:** published via GitHub Security Advisory once a fix is available

## Using Axess Securely

The security of an application built on axess depends on how it integrates and configures it.

### Production integration checklist

#### Transport and cookies

- [ ] **Terminate TLS** before Axess sees requests. All session cookies default to `Secure; HttpOnly; SameSite=Lax`.
- [ ] **Set an HSTS header** (`Strict-Transport-Security: max-age=63072000; includeSubDomains`) at the reverse-proxy or application layer so browsers never downgrade to HTTP.
- [ ] **Use a cryptographically random 32-byte signing key** loaded from a secrets manager. `SigningKey::try_from` refuses a wrong length and a constant key, such as an all-zero placeholder, so no `Sessions` constructor sees one.

#### CSRF

- [ ] **Serve browser routes as guarded routes**: `stack.guarded(routes).csrf(config)`, the step a guarded assembly cannot skip, implements signed double-submit cookie protection; `CsrfConfig::new(signing_key)` is the entry point. Routes that take writes without it say so by name, with `stack.session_without_csrf(routes)`.
- [ ] `SameSite=Lax` (the cookie default) mitigates the most common vectors, but is not sufficient on older browsers or cross-site `GET`-triggered mutations; keep the CSRF step on every browser route.
- [ ] For API-only endpoints, validate `Origin` / `Referer` headers or use a custom request header as a CSRF defence in addition.

#### Session binding and hijacking

- [ ] **Enable session binding** (e.g. `UserAgentBinding`) to detect cookie theft from a different browser/client.
- [ ] Understand the trade-off: session binding raises the bar for opportunistic theft but does not protect against an attacker who copies the User-Agent string along with the cookie.
- [ ] Consider combining with IP-subnet or TLS channel binding for higher-security environments.

#### Session registry and forced logout

- [ ] If using a session registry for forced logout, **gate all authenticated routes** with registry validity checks (`AuthGate::live(authn.session_validator())`, or an authorization gate, which asks the validator), not `AuthGate::authenticated()` alone, so suspended or force-logged-out users cannot continue using stale sessions.
- [ ] Call `suspend_user` (which automatically invalidates registry entries) rather than updating store status manually.

#### Rate limiting

- [ ] **Apply per-address and per-account rate limiting** on login, factor verification, and OAuth callback endpoints using the built-in `RateLimiter`. Axess enforces per-user lockout, but distributed brute-force across many usernames requires address-level throttling, and guesses spread across many addresses at one username require the per-account limit.

Recommended configuration for authentication endpoints:

```rust,ignore
use axess::prelude::*;
use axess::{RateLimitConfig, RateLimiter};
use std::time::Duration;

let per_minute = |n| {
    RateLimitConfig::builder()
        .max_requests(n)
        .window(Duration::from_secs(60))
        .build()
};

// Per client address: 5 attempts per 60 s at login and factor verification.
let auth_rate_limit = RateLimiter::by_client_address(per_minute(5));
// Per account, from every address together: 10 attempts per 60 s, on the
// username the login handler's own body value names.
let per_account = RateLimiter::by_login_identifier(per_minute(10), 16 * 1024);
// Separate, tighter limit for OTP verification (3 attempts per 60 s).
let otp_rate_limit = RateLimiter::by_client_address(per_minute(3));

let app = Router::new()
    // The handler takes its body as `LimitedLogin<Json<LoginForm>>`.
    .route("/login", post(login_handler.limit_logins(per_account)))
    .route("/verify-totp", post(totp_handler))
    .gate(auth_rate_limit)
    // Or per route:
    .route("/verify-email-otp", post(otp_handler).gate_routes(otp_rate_limit));
```

- [ ] Rate-limit OTP verification separately and tighter. An 8-digit email OTP has 10^8 values.

#### Trusted proxy and IP extraction

- [ ] Serve the router through the stack's edge, built with a `TrustedProxies` set naming your proxies (`Edge::new(trusted)`, or `Edge::unix(..)` on a Unix socket), and read `ClientAddress` wherever an address is needed. No axess function reads a forwarded header and trusts it.
- [ ] Configure the reverse proxy to strip client-supplied `X-Forwarded-For` and `X-Real-IP` as well. The trusted-proxy walk is defence in depth, not a substitute.

#### Login routes and the audit store

- [ ] Apply a rate limiter to every route that reaches `begin_login`; the service does **not** limit itself. Every failed login, for an unknown identifier too, writes an audit row, and a failed audit write fails the login. Without a limit, an unauthenticated caller can fill the audit store and so fail every login. A sink may shed load by returning `AuditOutcome::Shed`: shed on a global rate or watermark, never on the identifier tried, or the drop tells an attacker which users exist.
- [ ] Alert on `AuditMetrics::audit_store_outage`. It fires on exactly that path.
- [ ] Put the audit sink behind something durable: write locally, ship asynchronously, rather than a remote service on the request path.

#### Identity store lookup latency

- [ ] If your `IdentityStore` caches `find_user` or `account_status`, cache misses on the same terms as hits. Axess equalises login time for unknown identifiers with a fresh random id, which never hits a cache; a cache of real users only makes known users answer faster, which reveals which users exist.

#### Session store selection

- [ ] **In-memory stores** (`MemorySessionStore`, `MemoryRefreshTokenStore`) are for testing only. They use non-constant-time lookups and do not persist across restarts.
- [ ] **SQL stores** (`SqliteSessionStore`, `PostgresSessionStore`, `MysqlSessionStore`) support optional AES-256-GCM encryption at rest via `SqliteSessionStore::new(pool, SessionCrypto::new(key))`; opt out only via the explicit `::plaintext_insecure(pool)` constructor (dev/test only).
- [ ] **Valkey store** supports AES-256-GCM encryption via `ValkeySessionStore::new(client, key)`. Plaintext available via `::plaintext_insecure(client)` for dev/test.
- [ ] All encryption-capable stores support **key rotation** via `SessionCrypto::with_previous_key(old_key)`; sessions encrypted with the previous key are transparently re-encrypted on the next access.

#### Content Security Policy

- [ ] Set a `Content-Security-Policy` header on all HTML responses to mitigate XSS impact. At minimum: `default-src 'self'; script-src 'self'; style-src 'self'`.
- [ ] Avoid `unsafe-inline` and `unsafe-eval` in CSP directives.

#### OAuth / OIDC

- [ ] Register only **HTTPS** issuer URLs. Axess rejects `http://` issuer URLs in discovery (localhost / `127.0.0.1` / `[::1]` exemption for dev).
- [ ] Request the **minimum scopes** needed; avoid `offline_access` unless refresh tokens are required.
- [ ] Validate that the OAuth redirect URI matches exactly; do not use wildcard patterns.

#### Social login (plain OAuth 2.0)

- [ ] **Prefer OIDC whenever the provider supports it.** Reach for `SocialProvider` only for IdPs that explicitly don't (GitHub user login, Twitter/X, Discord, Reddit, Spotify, …).
- [ ] Understand the weaker security model: identity comes from a userinfo HTTPS GET, not from a signed assertion. A compromised IdP can impersonate any of its users to your service; you accept that blast radius when you adopt the provider.
- [ ] Link or create accounts by `SocialClaims::email` only when `SocialClaims::email_verified` is `true`, and set it `true` in your claim mapper only for a provider that states it verified the address.
- [ ] Keep PKCE on (the default). A handful of providers reject the extra parameter; `SocialProvider::without_pkce` is the opt-out and should be used sparingly.
- [ ] Store `AuthUrl::state` and the PKCE verifier from `build_auth_url` (the provider mints both) and pass the stored and the echoed state to `exchange_code`, which compares them in constant time and refuses a PKCE verifier under 43 characters before sending anything.

#### Workload identity

- [ ] **Pin the trust domain** at resolver construction. Every shipped resolver (`JwtSvidResolver`, `MtlsResolver`, `WorkloadResolver`) accepts an expected `TrustDomain`. `MtlsResolver` rejects certs whose SPIFFE ID lives under a different one; `WorkloadResolver` builds the `WorkloadId` itself under the pinned domain (the claim mapper cannot name another). The separation between issuers sharing a JWKS is the verifier's `iss` and `aud` pins.
- [ ] Give `WorkloadResolver` and `MtlsResolver` a slug-to-`TenantId` lookup that answers `None` for a tenant you do not know; the resolver calls it on the verified claims' or certificate's own slug and refuses the request when it is `None`.
- [ ] For the generic `WorkloadResolver`, keep adopter-supplied claim mappers **strict** about which `subject` paths the application admits. The recipes in [`examples/workload-identity/`](examples/workload-identity/) are templates, not policy.
- [ ] When fetching SVIDs from a local SPIRE agent (feature `spire`), reach the agent over its Unix domain socket (a TCP endpoint is clear text, and off the loopback interface it is refused unless built with `Endpoint::tcp_clear_text`), read SVIDs and bundles from a source rather than caching them yourself, alert on `workload_credential_refresh_failed` and `workload_credential_expired`, and name the trust domains each verifier admits; see [`docs/workload-identity/spire.md`](docs/workload-identity/spire.md).

#### Dependencies

- [ ] Regularly update Axess and its dependencies (`cargo update`).
- [ ] Run `cargo audit` in CI to catch known vulnerabilities in the dependency tree.

### Trusted proxy configuration (detailed)

Axess reads the client address from `X-Forwarded-For` and `X-Real-IP` for audit and rate limiting. The headers are trustworthy **only when your reverse proxy strips or overwrites them** and the trusted-proxy set below names that proxy. Without one, the client controls them, and any decision on the address (rate limiting, geo-blocking, audit) can be spoofed.

Configure your reverse proxy to:

1. **Strip incoming `X-Forwarded-For` and `X-Real-IP`** from client requests.
2. **Set `X-Real-IP`** to the immediate client address (TCP peer).
3. **Append `X-Forwarded-For`** with the client address (for multi-hop chains).

Example for nginx:
```nginx
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

#### What axess does with these headers

The stack's edge runs `TrustedProxies::resolve(headers, peer)` once per request. It:

1. Returns the TCP peer immediately if the peer is not itself a trusted proxy: an unproxied client's headers are never read.
2. Otherwise joins **every** `X-Forwarded-For` field line in order (RFC 9110 §5.3 makes repeated lines one comma-joined list) and walks it **right to left**, skipping hops that are themselves trusted, returning the first address that is not.
3. Stops at a malformed entry and returns the peer, rather than trusting past it.
4. Reads `X-Real-IP` only when the set was built with `proxy_overwrites_real_ip()`, only when no `X-Forwarded-For` is present, and only when there is exactly one such line: more than one means something appended rather than overwrote, so the first is whatever the client sent.
5. With no peer address at all (a Unix socket), answers only for a set built with `TrustedProxies::private_transport()`, from the headers alone; the edge refuses a request they do not label with 400.

The rightmost untrusted entry is the only safe reading: `X-Forwarded-For` is appended to, so the **leftmost** entry is whatever the client sent, even through a correctly configured proxy.

Build the allowlist with exact addresses or CIDR ranges:

```rust,ignore
use axess::client_address::TrustedProxies;

let trusted = TrustedProxies::from_cidrs(["10.0.0.0/8", "2001:db8::/32"])?;
// or, for a same-pod sidecar:
let trusted = TrustedProxies::loopback_only();
```

A range with bits set below the prefix is refused, not widened: `10.0.0.5/8` reads like one host and would mean sixteen million. Write `10.0.0.0/8` or `10.0.0.5/32`.

The edge runs the walk outside every route and hands each handler a `ClientAddress`:

```rust,ignore
let stack = axess::AuthStack::new(app_state, axess::Edge::new(trusted));
let served = stack.edge(routes).serve();
axum::serve(listener, served.into_make_service()).await?;
```

Only the edge fills `ClientAddress`; no header reading produces one, and it is not in the request's extensions. Every request a served router handles has one: on TCP the peer is always known, and on a Unix socket a request the proxy did not label is refused with 400 first. The audit context, the Cedar request context, the rate limiter's `by_client_address`, the device gate and lockout all take the address from it.

## Feature inventory

The security features, by area.

### Authentication factors

| Feature | Notes |
|---|---|
| Password | Argon2id hashing at the cost the service names (`with_argon2_cost`, 19 MiB at least), per-user lockout, password-reuse history, plaintext zeroized after hash. |
| TOTP (RFC 6238) | Constant-time comparison, last-step replay guard, SHA-1 / SHA-256 / SHA-512, 6–8 digit codes, secret sealed at rest with a `FactorSecretCipher`. |
| HOTP (RFC 4226) | Counter advancement, zeroized secrets, secret sealed at rest with a `FactorSecretCipher`, same algorithm options as TOTP. |
| Email OTP | 8-digit default, Argon2-hashed codes at rest, TTL-bound, single-use. |
| FIDO2 / WebAuthn | Registration + authentication + clone detection + discoverable / passwordless. The typed ceremony is chosen per operation (passkey, security key with UV preferred or discouraged, attested passkey against a named trust anchor), and what each factor proved (user verification, attestation trust anchor, synced or device-bound, age) reaches Cedar as `context.assurance`, so a policy can require it and a gate names the step-up a shortfall needs. See [Authentication assurance and ceremonies](docs/authorization/assurance.md). |
| LDAP bind | Verifier over `ldap3` with TLS via rustls. A bind, and an optional group search whose names reach the session; mapping them to roles is the application's responsibility. |
| mTLS factor | X.509 certificate verification against a configured trust anchor; SAN URI extraction for SPIFFE / regular identity binding. |
| JWT bearer | Generic JWT verifier with JWKS rotation, `iss` / `aud` / `exp` / `nbf` checks and a `JwsPolicy` of algorithms and a smallest RSA key, clock-injected for DST. |
| Multi-factor chains | Ordered factor pipeline (`FactorStep::AnyOf` for choice steps); the login flow accepts only the current step's factors, and a credential for any other factor fails as a wrong code does. |

### Sessions

| Feature | Notes |
|---|---|
| Session cookies | HMAC-SHA256 signed, `Secure; HttpOnly; SameSite=Lax` by default. Configurable via `Sessions::with_secure` / `with_same_site`; a combination no browser stores is refused when the stack is assembled. |
| Session binding | HMAC-keyed fingerprint (not a plain hash); `UserAgentBinding` + extension points for IP / TLS channel binding. |
| Session registry + forced logout | `SessionRegistry::invalidate_user` is error-observable and fail-closed; cooperates with `suspend_user` for combined identity + session revocation. |
| ID cycling | Automatic on Guest→Authenticated transition (fixation defense) and on logout; explicit `AuthSession::regenerate` for app-defined privilege boundaries (MFA enrollment, password change, role grant). See [`docs/sessions/lifecycle.md`](docs/sessions/lifecycle.md). |
| Refresh tokens | Rotation with family revocation on reuse; integration with device-binding cascade. |
| In-memory store | Testing only; no persistence, no encryption, non-constant-time lookups. |
| SQLite session store | Optional AES-256-GCM via `SqliteSessionStore::new(pool, SessionCrypto::new(key))`. Key rotation via `with_previous_key`. |
| Postgres session store | Same encryption model. Recommended for multi-instance deployments. Validated against CockroachDB via the `cockroach_compat` CI job. |
| MySQL / MariaDB session store | Same encryption model. CI tests it against MySQL 8. |
| Valkey session store | AES-256-GCM, key rotation, TTL-managed eviction. |
| Cross-backend `Store<K, V>` trait | All five backends implement it for adopters that want backend-agnostic dispatch via `Arc<dyn Store<…>>`. |

### Device identity

| Feature | Notes |
|---|---|
| Three-stage trust ladder | `Unknown` → `Seen` → `Trusted` (plus terminal `Revoked`); retention sweep demotes idle devices and purges revoked rows past the grace window. |
| Per-tenant fingerprint pepper | Stops cross-tenant fingerprint correlation; `TenantPepperResolver` is adopter-provided. |
| Cascade revocation | Refresh-token family compromise revokes every device the family's tokens were issued to, with a `CascadingRefreshStore`. |
| `CachedDeviceStore` decorator | LRU + clock-driven TTL eviction; revocation propagates through `set_trust_level`. |
| Five `DeviceStore` backends | `Memory`, `SQLite`, `Postgres`, `MySQL` / MariaDB, `Valkey`; surface-equivalent across SQL dialects + Valkey hash storage, optional AES-256-GCM envelope on the bindings blob (SQL backends). |
| Adopter-supplied store recipe | Documented contracts (tenant scoping, atomic save, hot-path sighting, required sweep) in [`docs/identity/device.md`](docs/identity/device.md) for adopters with non-shipped backends (DynamoDB, MongoDB, …). |
| PII tokenisation | `MemoryDevicePiiStore` reference impl + adopter trait for the GDPR-scoped fields (label, last-seen IP). |

### Workload identity

| Feature | Notes |
|---|---|
| `Principal::{Human, Workload}` unified abstraction | Same `ToCedarEntity` bridge for both shapes; Cedar policies authorise across without branching. |
| `JwtSvidResolver` | SPIFFE JWT-SVID spec adherence; mandatory `spiffe://` URI in `sub`, trust-domain extracted and pinned. |
| `MtlsResolver` | SPIFFE X.509-SVID over mTLS via leaf-cert SAN URI extraction. |
| `WorkloadResolver<C, F, R>` | Generic JWT-bearer workload resolver covering GitHub Actions OIDC, Kubernetes service accounts, GitLab CI, Okta, Azure AD, Auth0, `LocalIdP`, and any other JWT-issuer via an adopter-supplied claim parser + mapping closure. Ready-made recipes for GitHub Actions + k8s SA ship in [`examples/workload-identity/`](examples/workload-identity/). |
| Cloud STS exchange | `aws-sts`, `gcp-wif`, `azure-fic` adapters for exchanging federated workload identity for short-lived cloud credentials. |
| Outbound identity | `outbound-oauth` (axess as OAuth client with `client_credentials` / `private_key_jwt`) and `outbound-mtls` (axess presenting an mTLS identity to downstream services). |
| SPIRE Workload API client | `spire`: `SpireClient` fetches X.509 and JWT SVIDs and trust bundles from a local SPIRE agent and rotates them on the injected clock; an expired SVID is never served, a bundle set the agent has stopped confirming goes stale and fails closed, and each verifier names the trust domains it admits. |

### OAuth / OIDC ceremonies

| Feature | Notes |
|---|---|
| Authorization Code + PKCE | Discovery, token exchange, nonce validation; HTTPS-enforced (localhost / `127.0.0.1` / `[::1]` exemption for dev). |
| Client Credentials | Real HTTP token exchange via `OAuthProviderConfig`. |
| Device Code (RFC 8628) | Real HTTP; device endpoint from the IdP's metadata, or `with_device_authorization_endpoint`. Nonce-bindable per RFC. |
| Token refresh | Provider-delegated refresh with audit logging. |
| FAPI 2.0 Baseline Profile | Pushed Authorization Requests (PAR, RFC 9126), DPoP (RFC 9449), JARM, RP-initiated logout. Strict `nbf` enforcement on ID tokens with clock-injected validation. |
| Back-Channel Logout | JWT signature verified via cached JWKS; `sid`-based session invalidation. |
| Front-Channel Logout | `GET` handler with `sid` query parameter; shared `SidMap` with back-channel. |
| Plain-OAuth-2.0 social login | `SocialProvider` (gated on `social`, off by default) for IdPs that don't support OIDC (GitHub user login, Twitter/X, Discord, Reddit, Spotify, …). **Weaker security model than OIDC**; identity comes from a TLS-trusted userinfo endpoint, not from a signed assertion. Parallel types (`SocialClaims` vs `OAuthClaims`) keep the distinction visible at the call site. PKCE on by default. |
| LocalIdpFixture | In-process IdP minting workload JWTs against an in-memory keypair + matching JWKS endpoint: ES384 by default, ES256, and RS256, RS384 and RS512 over a generated RSA-3072 key with `local-idp-rsa`. RFC 8414 discovery, multi-key rotation. |

### On-behalf-of (OBO)

| Feature | Notes |
|---|---|
| `delegated-stored` | RFC 6749 §4.1 Authorization Code + PKCE with persisted refresh token for long-lived offline access. |
| `delegated-exchange` | RFC 8693 Token Exchange for short-lived per-request exchange. |
| `delegated-stored-encrypted` | `EncryptedDelegatedCredentialStore<S, K>` decorator wraps any delegated-credential backend with AES-256-GCM at rest. |

### Authorization

| Feature | Notes |
|---|---|
| Cedar Policy engine | RBAC + ABAC + ReBAC. `AuthzStore` orchestrates evaluation; `ToCedarEntity` bridges principals, resources, and contexts. |
| Layered policy bundle | Base + overlay; adopters drop additional `.cedar` and `.schema.cedar.json` files into an `overlay/` directory. |
| Gates | `AuthGate::authenticated`, `live`, `partial` and `predicate`, and `require_authz!(gates, ..)`, which builds an authorization gate holding its `AuthzGates` handle: values attached with `.gate(..)` at a level inside the session, so a gate without what it decides with does not compile. `require_authz!` checks its resource template at compile time, and `route_gate!` checks a placeholder against its route's path. |
| Entity caching | `EntityCache` (in-process, default), `ValkeyEntityCache` (cross-node). Asymmetric defaults: cache authz, not authn. |

### Middleware

| Feature | Notes |
|---|---|
| CSRF | Signed double-submit cookie; required for state-changing form posts. |
| Rate limiting | Sliding window via `RateLimiter`, its key named by its constructor: `by_peer` and `by_client_address` for direct vs proxied deployments (`by_client_address` reads what the edge resolved and no header), `by_login_identifier` for the per-account login limit on the identifier the handler's own body value names. |
| Request ID | `X-Request-Id` on every request the edge serves (`Edge::request_ids`), read as `AssignedRequestId`. |
| Trace ID | W3C Trace Context (`traceparent`): a new trace per request; an inbound header is adopted only with `trust_inbound(true)`. |
| WebSocket | Revocation-aware wrapper that closes connections on session invalidation. |

### Audit and observability

| Feature | Notes |
|---|---|
| `AuthEvent` regulatory audit trail | Every authn event and nine device-identity events (first seen, trust granted, revoked, purged, binding added, fingerprint mismatch, key registered, key proof refused, session key bound). |
| `AuthFlowMetrics`, `FactorMetrics`, `SessionMetrics`, `RotationMetrics`, `ProviderRegistryMetrics`, `RequestGuardMetrics`, `AuthzCacheMetrics`, `AuditMetrics` | One trait per concern, counters with no-op defaults, wired by `MetricSinks`. |
| `AuditArchiver` + `AuditRetentionPolicy` | Hot / cold tiering with two-stage retention (90d / 7d defaults, the cold sink owns its own expiry). `FilesystemAuditArchiver` reference impl behind `audit-archive-fs`. |
| `AuthnAnalyticsSink` + `RichAuthnEvent` | Denormalised analytics path parallel to the regulatory `AuthEvent`. serde + rkyv derives for Apache Iggy / ClickHouse / DuckDB / Snowflake. |
| `axess_testing::mock_tracing::TracingCapture` | Test subscriber for asserting on emitted `tracing` events, in the dev-dependency crate `axess-testing`. |

## PII classification

What axess logs, stores and never holds, for GDPR data protection impact assessments and SOC2 evidence.

### What axess logs (via `tracing` and `AuthEvent`)

| Field | Where | Purpose | PII? |
|---|---|---|---|
| `user_id` | Structured log spans, `AuthEvent` | Correlate events to accounts | **Pseudonymous**; opaque ID, not directly identifying |
| `tenant_id` | Structured log spans, `AuthEvent` | Multi-tenant correlation | No |
| `session_key` (stored as `session_id`) | `AuthEvent` and `AuditContext`, the session-end records of the session layer and of the back-channel logout | Session correlation | No: a digest of the session id (64 hexadecimal characters), not a credential; no span carries it, and a log line prints its first eight characters |
| `IP address` | `AuditContext`, from the address the stack's edge resolved (`RequestAudit`); none on a row of a flow that attributes no client (`AuthnService::without_client()`) | Geo/fraud detection, compliance | **Yes**; personal data under GDPR |
| `User-Agent` | `AuditContext`, session binding | Client identification, hijack detection | **Indirect**; device fingerprint |
| `event_type` | `AuthEvent` | Audit trail (login, factor verified, logout) | No |
| `factor_kind` | `AuthEvent` | Which factor was attempted | No |
| `success/failure` | `AuthEvent` | Security monitoring | No |
| `request_id` | `AuditContext` | Request tracing | No |

### What axess stores in session data

| Field | Storage | PII? |
|---|---|---|
| `user_id` / `tenant_id` | Session store (Memory / SQLite / Postgres / MySQL / Valkey) | Pseudonymous |
| `auth_state` | Session store | No |
| `fingerprint` | Session store (HMAC hash) | No (one-way hash) |
| `device_id` and the device-key binding | Session store, with `device` / `device-keys` | Pseudonymous |
| `custom` | Session store (application-defined) | **Depends on application** |

### What axess NEVER logs or stores

- Plaintext passwords (only Argon2id hashes are stored; input is zeroized after hashing)
- TOTP/HOTP secrets in logs (zeroized on drop and redacted in `Debug`). At rest they are
  sealed with AES-256-GCM, bound to the tenant, user and factor, once you pass a
  `FactorSecretCipher` to `AuthnServiceBuilder::with_factor_secret_cipher`; without one they
  are whatever your `FactorStore` writes, plaintext (see `docs/factors/password-totp.md`)
- Session cookie values
- OAuth tokens (access, refresh, ID tokens); these stay in memory only during the exchange
- PKCE verifiers, CSRF state tokens (cleared from session after use)

### Recommendations

- **Encrypt at rest**: pass a `SessionCrypto::new(key)` to the SQL session-store constructors (`SqliteSessionStore::new(pool, crypto)`, same for Postgres / MySQL) or use `ValkeySessionStore::new(client, key)` so session data (which contains `user_id`) is AES-256-GCM protected. The explicit `::plaintext_insecure(pool)` constructor opts out and is dev/test only.
- **Log retention**: configure your log aggregator to retain auth events per your compliance requirements (MiFID II: 5 years; GDPR: minimize).
- **Right to erasure**: `RequestAuthnService::delete_user` (or `delete_user_across_tenants`) ends the user's sessions, revokes every refresh token, then calls `IdentityAdmin::delete_user`, which must erase the user row, factor configs, refresh tokens, persisted sessions and password history and pseudonymise any audit rows it retains. The `custom` session field is the application's responsibility.

## Compliance framework mapping

### GDPR

| Requirement | How Axess addresses it |
|---|---|
| Lawful basis for processing | Application's responsibility. Axess processes only what the app sends. |
| Data minimization | Session data holds the auth state (user and tenant ids), the binding fingerprint (an HMAC), the device id and device-key binding where used, timestamps, and the application's `custom` value. |
| Right to erasure | `RequestAuthnService::delete_user()`: ends sessions, revokes refresh tokens, then `IdentityAdmin::delete_user()` erases the user's records. |
| Data protection by design | AES-256-GCM encryption at rest, zeroization of secrets in memory. |
| Breach notification | Application responsibility. Axess provides audit trail via `AuthEvent`. |
| DPA (Data Processing Agreement) | Not applicable; Axess is a library, not a service. |

### SOC2

| Trust service criteria | How Axess addresses it |
|---|---|
| CC6.1; Logical access security | MFA, session binding, Cedar policy authorization |
| CC6.3; Access revocation | `SessionRegistry::invalidate_user()`, session TTL |
| CC7.2; Monitoring | metric traits per concern, `AuthEvent` audit trail, tracing |
| CC8.1; Change management | Application responsibility (CI/CD, version pinning) |

### PCI-DSS

| Requirement | How Axess addresses it |
|---|---|
| 8.3; MFA for admin access | Multi-factor chain support (password + TOTP/FIDO2) |
| 8.6; Session management | Signed cookies, TTL, session binding, forced logout |
| 3.4; Encryption of cardholder data | AES-256-GCM session encryption (session store, not card data) |
| 10.2; Audit trails | `AuthEvent` records login attempts, factor verifications, logouts |

### HIPAA

| Safeguard | How Axess addresses it |
|---|---|
| Access control (§164.312(a)) | MFA, Cedar RBAC/ABAC, session state machine |
| Audit controls (§164.312(b)) | `AuthEvent` audit trail with timestamps |
| Integrity controls (§164.312(c)) | HMAC-signed session cookies, AES-GCM encryption |
| Transmission security (§164.312(e)) | Application must terminate TLS; Axess sets `Secure` cookie flag |

> These mappings are informational. Compliance certification requires assessment of the complete application stack, not just the authentication library.

## Supported versions

Only the latest 0.x minor release receives security fixes.
