# Axess

[![CI](https://github.com/GnomesOfZurich/axess/actions/workflows/ci.yml/badge.svg)](https://github.com/GnomesOfZurich/axess/actions/workflows/ci.yml)
![Coverage](.github/badges/coverage.svg)
![Version](.github/badges/version.svg)
![Status](.github/badges/status.svg)
![License](.github/badges/license.svg)

[crates.io](https://crates.io/crates/axess) · [docs.rs](https://docs.rs/axess) · [Book](https://gnomesofzurich.github.io/axess/) · [GitHub](https://github.com/GnomesOfZurich/axess)

**Authentication and authorization for [Axum](https://github.com/tokio-rs/axum).**

Axess is a session-based multi-factor authentication and Cedar Policy authorization library. Time and randomness are injected traits, so a test replays a flow exactly, under deterministic simulation testing (DST).

> **Status:** pre-1.0. The public API may change between minor versions.

---

## 60-second look

```toml
[dependencies]
axess = { version = "0.22.0", features = ["sqlite", "authz", "testing"] }
axum = "0.8"
sqlx = { version = "0.9", features = ["sqlite", "runtime-tokio"] }
tokio = { version = "1", features = ["full"] }
```

```rust,no_run
use axess::authn::AuthnService;
use axess::backends::sqlite::SessionStore as SqliteSessionStore;
use axess::client_address::TrustedProxies;
use axess::csrf::CsrfConfig;
use axess::session::SessionCrypto;
use axess::{
    AuthStack, Edge, Guarded, InMemoryBackend, MemorySessionRegistry, SessionPrincipals, SigningKey,
    Stacked,
};
use axum::{Router, routing::get};
use sqlx::SqlitePool;
use std::{sync::Arc, time::Duration};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = SqlitePool::connect("sqlite:app.db").await?;
    // 32 random bytes from your secret store; sessions are sealed with it.
    let key_from_secret_store: [u8; 32] = std::fs::read("/run/secrets/axess-session-key")?
        .try_into()
        .map_err(|_| "session key must be exactly 32 bytes")?;
    let session_store = SqliteSessionStore::new(pool.clone(), SessionCrypto::new(key_from_secret_store));
    session_store.init_schema().await?;

    // Replace InMemoryBackend with your DB-backed `IdentityStore` +
    // `FactorStore` impl. See `examples/sqlite/src/models/backend.rs`
    // and `docs/identity/store.md`.
    let backend = InMemoryBackend::new()
        .with_default_tenant("default", "Default tenant")
        .with_user_password("alice", "default", "Sample2+");
    // The service records every login in its registry. Use the Valkey
    // registry for more than one instance.
    let service = Arc::new(
        AuthnService::builder_from_backend(backend)
            .with_registry(MemorySessionRegistry::new())
            .build(),
    );

    // 32 random bytes from your secret store; a wrong length or a constant
    // key is refused.
    let signing_key = SigningKey::try_from(std::fs::read("/run/secrets/axess-signing-key")?.as_slice())?;
    let csrf_key: [u8; 32] = std::fs::read("/run/secrets/axess-csrf-key")?
        .try_into()
        .map_err(|_| "CSRF key must be exactly 32 bytes")?;
    // Built from the service: the sessions end a session its registry
    // revoked, on every route, and record each session they end by
    // themselves (an age cap, a registry entry gone) as an audit row.
    let sessions = service
        .sessions(session_store, signing_key)?
        .with_ttl(Duration::from_secs(86400));

    // The stack: the edge resolves each request's client address, and the
    // guarded routes stand inside CSRF and the sessions.
    let stack = AuthStack::new((), Edge::new(TrustedProxies::loopback_only()));
    let routes: Router<Stacked<Guarded>> = Router::new().route("/", get(|| async { "hello" }));
    let app = stack
        .guarded(routes)
        .csrf(CsrfConfig::new(csrf_key))
        .sessions(sessions, SessionPrincipals::session())?;

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    axum::serve(listener, stack.edge(app).serve().into_make_service()).await?;
    Ok(())
}
```

[`examples/sqlite/`](examples/sqlite/) is a complete application: login pages, factor enrollment, route guards, rate limiting, health probes, and device identity as a second binary. [`examples/`](examples/README.md) covers OAuth/OIDC, social login, FAPI, Cedar authorization and machine callers.

External login and SSO work with any OIDC provider, Google and Microsoft Entra ID among them. SAML is not supported.

---

## Design concepts

Three ideas shape the library.

### Explicit session state machine

Authentication is an enum, `AuthState`, not a boolean: `Guest`, `Identifying`, `Authenticating`, `Authenticated`, `PendingWorkflow`. Each transition is checked before it applies; an invalid one returns a typed error. A partly authenticated session cannot pass for an authenticated one.

`Authenticating` holds the remaining factors, attempt counts and timestamps. The transitions are pure functions on `AuthState`, testable without a session or a runtime. `AuthSession` holds the lock, applies the transition and runs its side effects (id rotation, fingerprint binding).

### Deterministic simulation testing (DST)

Session ids, OTP windows, lockout timing and nonces depend on time and randomness. Axess reads both through injected traits, `Clock` and `SecureRng`. `SystemClock` and `SystemRng` read the operating system in production. In tests, `MockRng::new(seed)` gives the same bytes for the same seed, and `MockClock` moves only when the test moves it. With `InMemoryBackend` (identity and factor stores in memory) and `MemorySessionRegistry`, a complete login runs without a database.

### Cedar Policy for authorization

[Cedar Policy](https://cedarpolicy.com/) is declarative, has formal semantics and denies by default. One policy file expresses RBAC (`principal in Role::"finance-viewer"`), ABAC (`context.ip like "192.168.*"`) and ReBAC (`resource.owner == principal`). Axess denies any request a policy could not evaluate (a malformed UID, a missing attribute, a type mismatch), even where another policy permits it.

The policies live outside the Rust code, where they can be reviewed on their own. `PolicyStore` is built at startup and `AuthzStore::reload_policies` replaces it at run time. Entities are built per request from the backend.

---

## Workspace layout

10 library crates, 7 example crates and the `dev-env` crate the examples share. [`examples/README.md`](examples/README.md) says which example to read first; [`docs/intro/architecture.md`](docs/intro/architecture.md) has the dependency diagram.

| Crate | Role |
|---|---|
| `axess` | Facade: re-exports the public API. Depend on this. |
| `axess-core` | Orchestrator: session/authn/authz flow, the gates (`AuthGate`, `require_authz!`, `route_gate!`), device identity, workload hub, delegated/OBO, storage, middleware |
| `axess-factors` | Verifier and protocol primitives: password/TOTP/HOTP plus FIDO2, LDAP, OAuth/OIDC/JWT, mTLS, bearer, outbound OAuth |
| `axess-identity` | Typed IDs, `Principal { Human, Workload }` |
| `axess-cache` | TTL+LRU cache with single-flight, DST-friendly |
| `axess-clock` | `Clock` / `MockClock` for DST, and the time types every crate holds: `Timestamp`, `SignedDuration`, `Until`, `UtcDate` |
| `axess-rng` | `SecureRng` / `MockRng` for DST |
| `axess-events` | A typed event envelope (`Event<P>`) and sink, serde and rkyv, for an application's own events |
| `axess-strings` | `ShortString`, an immutable identifier: inline, `&'static str`, or shared |
| `axess-testing` | Test fixtures for a dev-dependency: tracing capture, an OIDC provider over wiremock, edge-case durations and IPv6 forms; on no production edge |

## Naming conventions

| Prefix | Layer | Examples |
|--------|-------|----------|
| `Auth*` | Shared (session + authn + authz) | `AuthSession`, `AuthState`, `AuthEvent`, `AuthMethod` |
| `Authn*` | Authentication only | `AuthnService`, `AuthnError`, `AuthnBackend`, `AuthnScope` |
| `Authz*` | Authorization only | `AuthzStore`, `AuthzSession`, `AuthzDecision`, `AuthzError` |

Suffixes: `*Store` (persistence), `*Config` (settings), `*Provider` (external integration), `*Outcome` (multi-variant operation result).

## Public API shape

Import from the facade's namespaces:

- `axess::session::*` for session and refresh primitives
- `axess::authn::*` for authentication types, services, and verifier helpers
- `axess::authz::*` for authorization types (long form: `axess::authorization::*`)
- `axess::federation::{oauth, ldap, fido2, mtls, pkce}::*` for external IdP integrations, and `axess::jwt::*` for JWT signing and verification
- `axess::device::*`, `axess::workload::*`, `axess::delegated::*`, `axess::local_idp::*` for specialized integrations
- `axess::backends::*` for storage backends
- `axess::testing::*` for mocks, fixtures, and DST helpers (behind the `testing` feature)

The root re-exports the most used types: the stack (`AuthStack`, `Edge`, the levels), the session types (`Sessions`, `AuthSession`, `AuthState`, `SessionStore`), the gates (`AuthGate`, `gate_fn`, `require_authz!`, `route_gate!`), rate limiting, metrics and health checks, and the DST primitives `Clock` / `SecureRng`.

---

## What's in the box

Where each concern is documented:

| Concern | Where to read |
|---|---|
| Multi-factor flows + state machine | this README + [`docs/authentication/session-state-machine.md`](docs/authentication/session-state-machine.md) |
| Cedar authorization (RBAC / ABAC / ReBAC) | `examples/authz/` |
| Principal model | [`docs/authentication/principal.md`](docs/authentication/principal.md) |
| Multi-tenant model | [`docs/identity/tenancy.md`](docs/identity/tenancy.md) |
| Device identity (`device` feature, default-on) | [`docs/identity/device.md`](docs/identity/device.md) |
| OAuth 2.0 / OIDC | `examples/oauth/` |
| FAPI 2.0 (PAR / DPoP / JARM) | `examples/fapi/` |
| OpenID Foundation RP conformance run | [`docs/factors/conformance.md`](docs/factors/conformance.md) |
| FIDO2 / WebAuthn (passkeys) | [`docs/factors/fido2.md`](docs/factors/fido2.md), `examples/fido2/` |
| Workload identity (SPIFFE, K8s SA, GitHub OIDC) | [`docs/workload-identity/README.md`](docs/workload-identity/README.md) |
| Cloud STS exchange (AWS / GCP / Azure) | [`docs/workload-identity/cloud-sts.md`](docs/workload-identity/cloud-sts.md) |
| Cloud walkthroughs: pipeline to service to secret store | [`docs/workload-identity/azure.md`](docs/workload-identity/azure.md), [`docs/workload-identity/aws.md`](docs/workload-identity/aws.md) |
| On-behalf-of (OBO) downstream access | [`docs/identity/delegated-obo.md`](docs/identity/delegated-obo.md) |
| Local IdP for testing and on-host issuance | [`docs/factors/local-idp.md`](docs/factors/local-idp.md) |
| Audit events + SOC/SIEM integration | [`docs/production/audit-events.md`](docs/production/audit-events.md) |
| Audit-log archival to cold storage | [`docs/production/audit-pipeline.md`](docs/production/audit-pipeline.md) |
| Analytics path (Iggy + rkyv + ClickHouse / DuckDB) | [`docs/production/audit-pipeline.md`](docs/production/audit-pipeline.md) |
| Crypto + transport posture, FIPS routing | [`docs/production/security-posture.md`](docs/production/security-posture.md) |
| Production deployment runbook | [`OPERATIONS.md`](OPERATIONS.md) |
| Version-to-version migration | [`docs/production/migrating.md`](docs/production/migrating.md) |
| Release runbook (maintainers) | [`docs/production/release.md`](docs/production/release.md) |

For the complete docs index, see [`docs/README.md`](docs/README.md).

---

## Installation

```toml
[dependencies]
axess = { version = "0.22.0", features = ["sqlite", "authz"] }
```

To track the development branch instead of a release:

```toml
[dependencies]
axess = { git = "https://github.com/GnomesOfZurich/axess", features = ["sqlite", "authz"] }
```

### TLS provider and trust anchors

The features that build an HTTP or LDAP client (`oauth` and `fapi`, `social`, `ldap`, `outbound-oauth`, `aws-sts`, `gcp-wif`, `azure-fic`, the `delegated-*` features and their umbrellas) use the rustls crypto provider the process installed. Install one at start, before building any client:

```rust,ignore
axess::tls::install_default_provider()?;
```

This installs aws-lc-rs with the post-quantum hybrid key exchange first. It fails with `OtherProviderInstalled` when another provider is already installed; the clients then use that one. With no provider installed, no client is built:

- the egress builder returns `ClientBuildError::NoCryptoProvider`;
- the constructors that use it (OIDC discovery, social login, the outbound OAuth client, delegation, the cloud STS adapters) return an error naming the missing provider;
- a TLS connection to the directory is refused with `LdapError::Config` before anything is sent.

The HTTP clients trust the operating system's store by default. `EgressPolicy::with_trust_anchors` names others: the bundled web roots (`TrustAnchors::bundled()`, `bundled-roots` feature) for a host with no usable store, or the deployment's own set (`TrustAnchors::from_pem`).

The security posture has the detail: [TLS crypto provider](docs/production/security-posture.md#tls-crypto-provider), [trust anchors](docs/production/security-posture.md#trust-anchors).

### Feature flags

Names are kebab-case. The `axess` facade's default features are `["authz", "device"]`; everything else is opt-in. `axess-core` alone also defaults to `default-error-response` and `serde`; a crate that depends on the facade gets the facade's defaults.

#### Core + storage

| Feature | What it enables | Default |
|---|---|---|
| `authz` | Cedar Policy authorization, `PolicyStore`, entity builders | yes |
| `device` | First-class `Device` aggregate + binding factors | yes |
| `device-keys` | Device keys: a session and its device held to a key the client cannot export (needs a `jwt-*` backend) | no |
| `memory` | `MemorySessionStore` / `MemorySessionRegistry` / `MemoryStore<K, V>` (dev/test) | no |
| `testing` | Test doubles + fixtures (`MockIdentityStore`, `MockClock`, `LocalIdpFixture`, …). Implies `memory`. A release build with it on is refused unless `allow-testing-in-release` is on too | no |
| `allow-testing-in-release` | The named opt-out for the release-build guard on `testing`: for a benchmark, or a test run in release mode | no |
| `sqlite` | SQLite session store with optional AES-256-GCM encryption | no |
| `sqlite-unbundled` | The `sqlite` stores linked to the system's SQLite library instead of the source sqlx bundles; enable it in place of `sqlite` | no |
| `postgres` | PostgreSQL session store with optional AES-256-GCM encryption | no |
| `mysql` | MySQL / MariaDB session store with optional AES-256-GCM encryption | no |
| `valkey` | Valkey/Redis session store and registry with optional encryption | no |

#### Federated authn

| Feature | What it enables | Default |
|---|---|---|
| `fido2` | FIDO2/WebAuthn passkey authentication. Pulls one pre-release crate, kbkdf 0.1.0-rc.1, through webauthn-rs; the `axess_factors::fido2` docs say how to hold a lockfile to it | no |
| `ldap` | LDAP bind authentication (Active Directory, OpenLDAP) | no |
| `oauth` | OAuth 2.0 / OIDC (AuthCode+PKCE, Client Credentials, Device Code) | no |
| `fapi` | An alias for `oauth`, which carries DPoP (`verify_dpop_proof` for a resource server, and the client's proofs) and the FAPI 2.0 client profile (PAR, mTLS, JARM through `with_fapi`) | no |
| `social` | Plain OAuth 2.0 user login (GitHub, Twitter, Discord, Reddit, Spotify). **Weaker than OIDC**: claims come from a userinfo endpoint over TLS, not from a signed assertion; see the `axess::social` docs | no |

#### Workload identity

| Feature | What it enables | Default |
|---|---|---|
| `mtls` | Inbound mTLS / X.509-SVID workload identity resolver | no |
| `jwt` | JWT verification primitives: `JwtVerifier`, `WorkloadResolver` | no |
| `jwt-aws-lc` | `jwt`, verifying with aws-lc-rs: FIPS-capable, needs a C toolchain | no |
| `jwt-rust-crypto` | `jwt`, verifying with RustCrypto: pure Rust, for a target with no C toolchain when no feature that builds a TLS client is on | no |
| `jwt-svid` | Inbound SPIFFE JWT-SVID workload identity resolver (spec-bound: mandatory `spiffe://` URI in `sub`) | no |
| `bearer` | Routes that workloads call with a bearer JWT from issuers you configure: `stack.bearer_tokens(..)` with `axess::bearer::BearerTokenCheck`, read with `BearerWorkload` | no |
| `workload-id` | Umbrella over the SPIFFE / mTLS / outbound surfaces below | no |
| `outbound-mtls` | axess presenting an mTLS identity to downstream services | no |
| `outbound-oauth` | axess as an OAuth client to downstream services | no |
| `bundled-roots` | The bundled web roots (`TrustAnchors::bundled()`) as a choice of trust anchors for the HTTP clients, beside the platform's store, the default | no |
| `spire` | SPIFFE Workload API client: X.509 and JWT SVIDs and trust bundles from a local SPIRE agent, rotated by a watcher on the injected clock; plugs into `outbound-mtls` and `jwt`. In no umbrella | no |
| `aws-sts` | AWS STS exchange (federated workload identity → AWS creds) | no |
| `gcp-wif` | GCP Workload Identity Federation exchange | no |
| `azure-fic` | Azure Federated Identity Credentials exchange | no |
| `cloud-sts` | Umbrella: `aws-sts` + `gcp-wif` + `azure-fic` | no |

For JWT-bearer workload identity from a non-SPIFFE issuer (GitHub Actions OIDC, Kubernetes service-account tokens, GitLab CI, Okta, Azure AD, Auth0, the axess `LocalIdP`), use `WorkloadResolver`, under `jwt` (not `jwt-svid`). It takes a claim parser and a mapping closure of the application's; there is no feature per provider. [`examples/workload-identity/`](examples/workload-identity/) has claim parsers for GitHub Actions and Kubernetes service accounts.

#### Adjacent flows + audit

| Feature | What it enables | Default |
|---|---|---|
| `delegated-stored` | On-behalf-of (OBO) access with a persisted refresh token (authorization code with PKCE) | no |
| `delegated-stored-encrypted` | `delegated-stored`, with a decorator that encrypts any delegated-credential store at rest (AES-256-GCM) | no |
| `delegated-exchange` | On-behalf-of access by RFC 8693 token exchange, per request | no |
| `delegated` | Umbrella: the three `delegated-*` features | no |
| `local-idp` | `LocalIdpFixture` in-process IdP for tests / on-host issuance, with ES256 and ES384 keys | no |
| `local-idp-rsa` | RSA keys for the local IdP; compiles `rsa` | no |
| `audit-archive-fs` | `FilesystemAuditArchiver`, the filesystem-backed reference `AuditArchiver`, under `axess::authn` | no |
| `rkyv` | `rkyv::Archive`, `Serialize` and `Deserialize` on the ids, the audit events and `RichAuthnEvent`, for an analytics sink that sends them to a stream | no |

The audit archive types (`AuditArchiver`, `AuditRetentionLoop`, `AuditRetentionPolicy` and the rest) are under `axess::authn` with every feature set; `audit-archive-fs` adds the filesystem archiver.

#### Authz cache decorator

An alternative to the in-process `EntityCache` for the Cedar entity graph. Most deployments do not need it.

| Feature | What it enables | Default |
|---|---|---|
| `valkey-cache` | Valkey-backed authz entity cache decorator (shared across replicas) | no |

#### HTTP middleware

| Feature | What it enables | Default |
|---|---|---|
| `request-id` | UUID-based request ID injected into response headers | no |
| `trace-context` | W3C Trace Context propagation via headers | no |
| `service-secret` | Shared-secret check for internal machine callers that cannot hold a key: signed requests (preferred) or a presented secret. The weakest machine credential; prefer `jwt` or `mtls` | no |
| `accept-client-id` | With `request-id`: a well-formed request id the client sent is kept, where otherwise every request gets one the server generated | no |
| `ws` | WebSocket session middleware | no |

There is no umbrella over every feature: the session backends are alternatives, so a deployment picks one and adds the capabilities it uses. The umbrellas are `workload-id`, `cloud-sts` and `delegated`. The tables above list every feature of the `axess` facade; `scripts/check-docsrs-features.sh` holds them to its manifest.

`axess-factors` defaults to `password` (Argon2id), `totp` (RFC 6238), `hotp` (RFC 4226), `email_otp` and `recovery_code`. Its other features (`fido2`, `ldap`, `mtls`, `jwt`, `oidc`, `oauth`, `fapi`, `bearer`, `outbound-oauth`, the federation adapters) are opt-in, and most are switched on by the facade feature of the same name. `bearer` gives `axess::bearer`, whose `BearerTokenCheck` the stack applies to the routes of `stack.bearer_tokens(..)`.

#### JWT crypto backend

A build with `jwt` names exactly one backend for `jsonwebtoken`:

- `jwt-aws-lc`: aws-lc-rs. FIPS-capable; needs a C toolchain, and NASM on Windows.
- `jwt-rust-crypto`: RustCrypto, pure Rust. RSA signatures run in `rsa` 0.10.0.

Enabling neither is a compile error. Enabling both, which feature unification can force, is allowed: axess installs aws-lc-rs.

`jsonwebtoken` holds one provider per process, and with both backends compiled in, an operation before any install panics. Application code that signs or verifies with `jsonwebtoken` calls `axess::jwt::encode`, `decode`, `sign` or `verify` (also in `axess_factors::jwt`), which install the provider first, or calls `axess::jwt::ensure_crypto_provider` before its first operation.

The backend covers `jsonwebtoken` only. `openidconnect` verifies the ID token of an OAuth or OIDC login on RustCrypto (rsa 0.9, p256, p384, ed25519-dalek) on either backend. The features that build an HTTP or LDAP client (`oauth`, `social`, `ldap`, `outbound-oauth`, the cloud STS and `delegated-*` features) and `outbound-mtls` compile aws-lc-rs for TLS on either backend. The local IdP signs with RSA only under `local-idp-rsa`; a `private_key_jwt` client signs with RSA on either backend.

---

## Security

[`SECURITY.md`](SECURITY.md) has the production integration checklist (TLS, cookies, CSRF, session binding, rate limiting, key management) and the private channel for reporting a vulnerability.

---

## Contributing

[`CONTRIBUTING.md`](CONTRIBUTING.md) has the contributor workflow, the local checks and the repository conventions.

## Licence

Dual-licensed under [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE).
