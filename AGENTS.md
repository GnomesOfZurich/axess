# axess Agent Guide

This file is the canonical, repo-shared instruction source for AI coding agents and automation helpers working in this repository.

Tool-specific files should stay thin and point back here:

- `.claude/CLAUDE.md`
- `.github/copilot-instructions.md`

If project guidance changes, update this file first and only keep tool-specific deltas in the adapters.

## Overview

axess is a modular, policy-driven authentication and authorization library for the Axum web framework in Rust. Multi-factor authentication with an explicit session state machine, Cedar Policy authorization (RBAC + ABAC + ReBAC), and deterministic simulation testing (DST) from the ground up.

Rust edition `2024`, MSRV `1.95.0` (`rust-version` in `[workspace.package]` is the single source), the stable channel in `rust-toolchain.toml` (not pinned; CI also builds on the MSRV and, allowed to fail, on beta).

## Core Boundaries

Keep these boundaries intact:

- **axess-core = orchestrator, axess-factors = verifiers.** axess-factors holds per-credential algorithms + data (e.g. `Fido2Config`, `LdapBindFactorConfig`); axess-core holds the sum types that compose them (`FactorKind`, `FactorConfig`, `FactorCredential`, `FactorStep`, `FederatedProvider`). On-behalf-of (OBO) access lives in `axess-core/src/delegated/` and is exposed as `axess_core::delegated` behind the `delegated-*` features.
- **Defaults run zero-infra.** Infra-bound features (`sqlite`, `postgres`, `valkey`, `ldap`, etc.) stay opt-in. Hard rule.
- **All non-determinism is injectable.** Production code depends on traits; tests inject deterministic implementations.

## Repository Map

10 crates. One facade + one orchestrator + one verifier crate hold most public surface; the rest are foundation / specialised carve-outs.

```
axess/              Facade crate. Re-exports the public API from
                    axess-core + axess-factors. Adopters depend on this.

axess-core/         Orchestrator. Session state machine, AuthnService,
                    AuthzStore (Cedar), middleware (csrf / ratelimit /
                    request_id / trace_context / service_secret), session storage
                    backends, principal abstraction, workload identity,
                    LocalIdp, OBO delegated access, store unification.
                    The gates (AuthGate, gate_fn) and the
                    require_authz! and route_gate! macros, macro_rules!
                    in src/macros.rs.

axess-factors/      Verifiers. Every per-credential algorithm:
                    password (Argon2id), TOTP, HOTP, email OTP,
                    recovery codes, FIDO2,
                    LDAP bind, mTLS, OAuth/OIDC (incl. discovery + JWKS
                    cache + logout-token claim validation), JWT
                    validation (incl. JWT-SVID), generic workload-identity
                    resolver (single `WorkloadResolver` with adopter-
                    supplied claim mapping closure; covers GitHub
                    Actions, k8s SA, GitLab CI, Okta, Azure AD, …),
                    plain-OAuth-2.0 social login (`SocialProvider`,
                    weaker security model than OIDC; gated on
                    `social`, off by default), bearer token extractor,
                    outbound OAuth client. PKCE + secret helpers.
                    axess-core composes these into methods.

axess-cache/        ClockTtlCache. Asymmetric defaults: cache authz
                    decisions, do not cache authn.

axess-clock/        Clock trait + SystemClock + testing::MockClock,
                    and the time types every crate holds: Timestamp,
                    SignedDuration, Until, UtcDate, on std alone.
                    DST foundation; production code injects the trait.

axess-rng/          SecureRng trait + SystemRng + testing::MockRng.
                    DST foundation.

axess-identity/     Typed IDs (UserId, TenantId, WorkloadId,
                    Principal enum). Strict UUID parsing. Shared
                    across every other crate.

axess-events/       Event types, the `EventSink` trait and the two
                    standard sinks (`NoopEventSink`, `LogAndSwallow`).

axess-strings/      Shared string newtypes / helpers.

axess-testing/      Dev-dependency fixtures: tracing capture (`mock_tracing`)
                    and the OIDC-over-wiremock IdP fixture (`oauth_wiremock`).
                    Reachable from no production edge
                    (scripts/check-test-crate-edges.sh).

examples/
  minimal/            smallest working login, in memory
  sqlite/             reference app: SQLite sessions + full auth flow
                      (password, TOTP, recovery codes); --bin device for
                      device identity (Unknown → Seen → Trusted ladder)
  oauth/              OIDC login; --bin social for plain OAuth 2.0
  authz/              Cedar Policy authorization
  fapi/               FAPI 2.0 (PAR, DPoP, JARM, RP-initiated logout)
  fido2/              FIDO2 / WebAuthn with browser-side JavaScript:
                      registration, login, cross-device authentication,
                      and a step-up asked for by a Cedar policy
  workload-identity/  machine-caller recipes (GitHub Actions, Kubernetes,
                      shared secrets); --bin local-idp, an in-process IdP
  dev-env/            no example: what the examples share (a server that
                      stops when its background loop does, the cookie
                      setting a release build ignores)
```

A new example is a section of the crate its reader already uses, or a
binary in it, before it is a crate of its own: a crate earns its place
only when it needs setup the others do not (an outside IdP, a Keycloak
realm, a page that talks to an authenticator).

axess-core's `src/` layout (top-level modules):

```
authn/       authn-flow primitives + AuthnService orchestrator
authz/       Cedar Policy authorization
federation/  external-IdP / federation surface (OAuth, LDAP, FIDO2, JWT,
             mTLS, OIDC, PKCE, back/front-channel logout, federation
             adapters)
device/      first-class device identity (ladder + cascade + storage)
session/     state machine, layer, storage backends, refresh, codec
store/       generic Store<K,V> trait
principal/   AuthPrincipal { Human | Workload }
workload/    workload-identity hub
delegated/   OBO access (RFC 6749 §4.1 + RFC 8693)
local_idp/   in-process IdP (feature local-idp)
middleware/  Axum/Tower middleware
testing/     DST mocks + fixtures (always-on)
```

## Coding Rules

- `snake_case` functions, `CamelCase` types.
- `async`/`await` for all IO.
- `thiserror` for errors. Never `anyhow`.
- `tracing` for logging. `#[tracing::instrument]` on public async methods. Skip sensitive fields.
- Prefer traits for abstraction over concrete types.
- All code supports DST: depend on traits, not concrete implementations.
- **Time is axess-clock's.** A reading of the clock is a `Timestamp`, taken from an injected `Clock`; the difference of two readings is a `SignedDuration`; a configured lifetime, window, grace or tolerance is a `std::time::Duration`, so it cannot be negative; an end that a lifetime may carry past the range is an `Until`, computed with `Until::after`; a calendar day is a `UtcDate`. Arithmetic is checked (`checked_add`, `checked_sub`, `since`), with no operator that could panic. No public item names chrono or another time library, and no conversion to one is offered: `scripts/check-chrono-edges.sh` admits chrono only as a private dependency of `axess-factors` under `oauth`, where `openidconnect` hands it a time, and as axess-clock's dev-dependency.
- **No lint suppressions.** Never use `_` prefixes on names, `#[allow(...)]`, `#[allow(clippy::...)]`, `#[expect(...)]`, or equivalent. Fix the root cause: remove unused params/fields/code, extract structs for too-many-args, etc. Three forms are the rule where a name has no use:
  - A parameter a trait fixes and the implementation does not read is a bare `_` (`fn from_request_parts(parts: &mut Parts, _: &S)`). In the trait's own declaration the parameter keeps its plain name, and a default body that reads none of them says so in one line: `let _ = (code, state);`.
  - A value held for its `Drop` (a lock guard, a mock server, a subscription) is a plain name, ended by `drop(name)` at the point where what it guards must end. A field held for its `Drop` is ended by the `Drop` of the struct that holds it.
  - Anything else unused is removed, or matched by a bare `_` in a pattern or a closure whose shape the caller fixes (`let (url, _) = ...`, `|_| ...`).
  `scripts/check-underscore-names.sh` refuses an underscore-prefixed name in every Rust file and doc example; there is no allowlist.
- **Neutral sample data.** Tests, examples, doc examples, the book and scripts use the RFC 2606 domains (`example.org`, `example.com`, `example.net`), the tenant `acme` and the client `example-api`, and name no company or person. `scripts/check-owner-names.sh` refuses the publisher's name in every text file git lists outside `scripts/owner-name-exemptions.txt`, whose every entry is a path, a pattern and its reason.
- **No `#[non_exhaustive]`.** Bump semver instead. CI guard (`ban_non_exhaustive`) rejects PRs that add it.
- **No `cargo-mutants` markers** in committed source. CI guard (`ban_cargo_mutants_markers`) rejects the literal `~ changed by cargo-mutants ~` string in first-party `*.rs` files. Use `scripts/mutants.sh` to run mutations in an isolated git worktree.

## Naming Conventions

### Type prefixes

| Prefix | Scope | Examples |
|--------|-------|----------|
| `Authn*` | Authentication-layer-specific | `AuthnService`, `AuthnError`, `AuthnScope`, `AuthnBackend` |
| `Auth*` | Shared across authn and authz | `AuthSession`, `AuthState`, `AuthEvent`, `AuthMethod`, `AuthPrincipal` |
| `Authz*` | Authorization-layer-specific | `AuthzStore`, `AuthzSession`, `AuthzDecision`, `AuthzError` |

A type that is another type narrowed to a scope prefixes that scope
instead, keeping the base name intact so the pair scans together:
`RequestAuthnService` is `AuthnService` for the life of one request. The
scope goes first because it is what a reader has to get right, and the
base name stays last so the two sort next to each other in any listing.

### Type suffixes

| Suffix | Meaning | Examples |
|--------|---------|----------|
| `*Outcome` | Multi-variant result from an authn operation | `LoginOutcome`, `FactorOutcome`, `SignupOutcome` |
| `*Decision` | Binary allow/deny verdict from policy engine | `AuthzDecision` |
| `*Config` | Configuration / parameters | `SessionConfig`, `TotpConfig`, `RateLimitConfig` |
| `*Store` | Persistence trait or implementation | `SessionStore`, `IdentityStore`, `ValkeySessionStore`, `DeviceStore` |
| `*Registry` | Session validity tracking | `SessionRegistry`, `MemorySessionRegistry` |
| `*Provider` | External integration trait | `OAuthProvider`, `Fido2Provider`, `AuthzEntityProvider`, `LdapProvider` |
| `*Resolver` | Extract typed value from request | `DeviceResolver`, `PrincipalResolver`, `SessionResolver` |
| `*Error` | Error type | `AuthnError`, `OAuthError`, `CryptoError`, `OidcError` |
| `*Builder` | Builder pattern | `SessionConfigBuilder`, `AuthEventBuilder`, `SweepConfigBuilder` |

### Method verb conventions

| Verb | Semantics | Examples |
|------|-----------|----------|
| `get_*` | Lookup by primary key, deterministic, O(1) | `get_user(id)` |
| `find_*` | Search by business criteria, may scan | `find_user(identifier, tenant)` |
| `load_*` / `save_*` | Deserialize/serialize persisted state | `load_factor(scope, kind)` |
| `begin_*` / `complete_*` | Multi-step ceremony start/finish | `begin_login()`, `complete_oauth_login()` |
| `verify_*` | Check a credential or assertion | `verify_factor()` |

### Visibility

Internal types for cross-module access within `axess-core` (e.g. `SessionHandle`, `SessionInner`, `LoadOutcome`, `FinalizeOutcome`) should be `pub(crate)`, not `pub`. The public API surface is defined by re-exports in `lib.rs`. Default new types to `pub(crate)`; promote on concrete demand.

## Architecture Essentials

### Session State Machine

Authentication progresses through typed states: `Guest → Identifying → Authenticating → Authenticated` (plus `PendingWorkflow`). The `AuthState` enum enforces valid transitions at the type level. Pure state mutation lives in `pub(crate)` inherent methods on `AuthState`; `AuthSession`'s async wrappers hold the `RwLock`, delegate, and dispatch orchestration (id rotation, fingerprint binding, dirty flag) on `AdvanceOutcome`.

### Session layer / state machine shape

Vocabulary for the load → finalize → cookie pipeline and the typed `AuthState` machine; match this shape when extending or reviewing session-related code:

- **`load_session` / `finalize_session` / `build_set_cookie`**; three `pub(crate)` free helpers in `session/layer.rs` that compose `SessionService::call()`. The free-helper shape is deliberate; no `SessionLifecycle` struct or `LifecycleRequest` trait wraps them.
- **`LoadOutcome` / `FinalizeOutcome`**; `pub(crate)` outcome types in `session/layer.rs`. The invariant "handler never runs under a client-supplied id we don't trust the data behind" lives in `stored: bool` (`true` only when fully trusted).
- **`SessionCodec`**; `pub(crate)` struct in `session/storage/session_codec.rs` owning MessagePack serialization + optional AES-256-GCM envelope via `SessionCrypto`. All three encrypted backends (SQLite, Postgres, Valkey) share this one codec contract.
- **`AuthState` transition methods**; `pub(crate)` inherent methods on `AuthState` own the pure state mutation; `AuthSession`'s async wrappers hold the `RwLock`, delegate to those, and dispatch orchestration on `AdvanceOutcome { NotApplicable, StillAuthenticating, Completed }`.

### Multi-Factor Authentication

Factors (password, TOTP, HOTP, email OTP, recovery codes, FIDO2, OAuth/OIDC, LDAP, mTLS, bearer JWT) compose into methods via `FactorStep`. A method is a sequence of steps; each step is either a single factor or `AnyOf(factors)` (user's choice). The session keeps the steps themselves (`Authenticating::remaining: Vec<FactorStep>`), so a choice survives the whole flow: `verify_factor` verifies a credential as the choice its shape fits, and outcomes name the step's first choice. Recovery codes are the canonical choice: `AnyOf([Totp, RecoveryCode])`. Methods can vary per tenant or user via the three-tier scope hierarchy (Global, Tenant, User).

### Cedar Policy Authorization

`AuthzStore` loads Cedar policies at startup, validates them against a schema, and evaluates deny-by-default. The application provides entity graphs per request via `AuthzEntityProvider`. `StandardRequestContext` makes MFA status and IP available as Cedar context for ABAC policies.

### Device identity

`device` feature adds first-class device identity with a three-stage assurance ladder (`Unknown` → `Seen` → `Trusted`, plus terminal `Revoked`), per-tenant fingerprint pepper, refresh-family cascade revocation, retention sweep, and a `CachedDeviceStore` decorator. Backends under `SqliteDeviceStore` / `PostgresDeviceStore` / `MysqlDeviceStore` / `ValkeyDeviceStore`. Step-up policy lives in `axess_core::authn::service::step_up`.

### Deterministic Simulation Testing (DST)

All non-determinism is injectable. Production code depends on traits; tests inject deterministic implementations.

| Trait | Production | Test Mock | Crate |
|-------|-----------|-----------|-------|
| `Clock` | `SystemClock` | `MockClock` (manual advance) | axess-clock |
| `SecureRng` | `SystemRng` (OS entropy) | `MockRng` (seeded) | axess-rng |
| `AuthnBackend` | Real DB | `MockBackend` | axess-core::testing |
| `SessionRegistry` | Valkey/SQLite | `MemorySessionRegistry` | axess-core |
| `OAuthProvider` | HTTP discovery | `MockOAuthProvider` | axess-factors |
| `Fido2Provider` | WebAuthn ceremonies | `MockFido2Provider` | axess-factors |
| `LdapProvider` | LDAP directory | `MockLdapProvider` | axess-factors |
| `DeviceStore` | SQL / Valkey | `MemoryDeviceStore` | axess-core |
| `DeviceResolver` | header / IP | `RedactedResolver` / `NoopDeviceResolver` | axess-core |

All tests deterministic and reproducible, no flaky timing dependencies.

## Security Principles

- **No `unsafe` code.** `#![forbid(unsafe_code)]` is declared at the root of all ten published crates, with no exceptions (the `examples/*` members do not declare it). `axess-strings` holds its compact representation in a safe enum, not a union. A crate that needs `unsafe` needs a decision first, not an allow.
- **Constant-time comparisons** (`subtle::ConstantTimeEq`): HMAC cookie verification, TOTP/HOTP codes, OAuth CSRF state, session fingerprint, refresh token device binding.
- **Secret zeroization**: password hashes (`ZeroizedString`), TOTP/HOTP secrets (`Zeroizing`), signing and encryption keys (`Zeroizing`).
- **Timing equalization**: `begin_login` runs dummy queries on the unknown-user path so its store calls match a known user's, but it is identifier-first: a known account answers `FactorRequired` (and names the factor kind) where an unknown one answers `InvalidCredentials`, so used alone it tells a caller whether an account exists. A combined username-and-password form uses `login_with_password`, which answers every path alike and spends one Argon2id run on each.
- **Refresh token security**: SHA-256 hash-only storage, family tracking (reuse of rotated token revokes entire family); `device` feature adds cascade revocation across refresh families.
- **Session hardening**: ID cycling (fixation prevention), HMAC fingerprint binding, `max_custom_bytes` DoS limit (64 KiB), and an edit of custom data the store's row could not hold is refused at the call.
- **OAuth/OIDC**: HTTPS enforced on discovery URLs (loopback exempted), PKCE on all authorization code flows. `openidconnect` activated with `timing-resistant-secret-traits` (secret-bearing types refuse `PartialEq` / `Hash`, forcing constant-time comparison). `azp` checked when `aud` is multi-element array.
- **Back-channel logout token validation**: claim helpers in `axess_factors::oidc::logout_token` enforce 8 KiB size cap, ±60 s clock-skew + 5 min `iat` window, `aud`/`azp` checks, `events` URI match. Signature verification uses the per-provider JWKS cache.

## Feature Flags

### axess-core (default = `authz`, `device`, `default-error-response`, `serde`)

Every feature of the crate has a row; `scripts/check-docsrs-features.sh` holds this table, the one in `axess-core/src/lib.rs` and the `axess-factors` table below to the manifests.

| Feature | What it enables |
|---------|----------------|
| `authz` | Cedar Policy authorization (default) |
| `device` | Device identity ladder + cascade revoke (default) |
| `device-keys` | Device keys: sessions and devices held to a key the client cannot export (`axess_core::device_key`; pulls `axess-factors/key-proof`, needs a `jwt-*` backend) |
| `default-error-response` | Built-in `IntoResponse` mapping for `AuthnError` (default) |
| `serde` / `rkyv` / `sqlx` | Implementations on the typed ids, forwarded to `axess-identity` (`serde` default; the SQL backends switch `sqlx` on) |
| `memory` | In-memory session store + registry |
| `testing` | Test doubles + fixtures (implies `memory`); refused in a release build without `allow-testing-in-release` |
| `allow-testing-in-release` | Named opt-out for the release-build guard on `testing` |
| `accept-client-id` | With `request-id`: a well-formed request id the client sent is kept |
| `request-id` | `X-Request-Id` middleware |
| `service-secret` | Shared-secret check for machine callers that cannot hold a key (`stack.service_secrets` with `ServiceSecretCheck::signed` preferred, `bearer`/`header` weakest); weaker than `jwt`/`mtls` |
| `trace-context` | W3C Trace Context (`traceparent`) middleware |
| `sqlite` / `postgres` / `mysql` / `valkey` | Encrypted session stores (AES-256-GCM) |
| `sqlite-unbundled` | The `sqlite` stores linked to the system's SQLite; enable it in place of `sqlite` |
| `valkey-cache` | Valkey-backed Cedar entity cache shared across replicas (implies `authz`, `valkey`) |
| `audit-archive-fs` | `FilesystemAuditArchiver`, a filesystem-backed reference `AuditArchiver` |
| `fido2` | WebAuthn passkeys (pulls `axess-factors/fido2`) |
| `ldap` | LDAP bind (pulls `axess-factors/ldap`) |
| `oauth` | OAuth 2.0 / OIDC inbound (pulls `axess-factors/oauth`) |
| `fapi` | An alias for `oauth`, which carries FAPI 2.0 (PAR, DPoP, JARM) |
| `mtls` | mTLS verifier (pulls `axess-factors/mtls`) |
| `jwt` | JWT verification primitives + `WorkloadResolver`; needs a backend beside it |
| `jwt-aws-lc` / `jwt-rust-crypto` | `jwt` verifying with aws-lc-rs, or with RustCrypto: exactly one |
| `jwt-svid` | SPIFFE JWT-SVID resolver (spec-bound) |
| `bearer` | Routes workloads call with a bearer JWT (`stack.bearer_tokens`; pulls `axess-factors/bearer`) |
| `social` | Plain-OAuth-2.0 user login (`SocialProvider`; weaker than OIDC, off by default) |
| `outbound-oauth` / `outbound-mtls` | Outbound client-credential flows |
| `bundled-roots` | The bundled web roots as a choice of trust anchors for the HTTP clients (pulls `axess-factors/bundled-roots`) |
| `aws-sts` / `gcp-wif` / `azure-fic` / `cloud-sts` | Cloud workload-identity exchange |
| `local-idp` | In-process IdP (mints workload JWTs against an adopter key store); ES256 and ES384 keys, no `rsa` crate |
| `local-idp-rsa` | RSA keys for the local IdP (compiles `rsa`) |
| `spire` | SPIFFE Workload API client (`SpireClient`): SVIDs and trust bundles from a local SPIRE agent, kept current; in no umbrella |
| `workload-id` | Umbrella for the workload-identity feature bundle |
| `delegated-stored` / `delegated-exchange` / `delegated-stored-encrypted` / `delegated` | OBO access |
| `ws` | WebSocket helpers |

### axess-factors (default = `password`, `totp`, `hotp`, `email_otp`, `recovery_code`)

| Feature | What it enables |
|---------|----------------|
| `password` | Argon2id (default) |
| `totp` | RFC 6238 (default) |
| `hotp` | RFC 4226 (default) |
| `email_otp` | Email OTP (default) |
| `recovery_code` | One-time recovery codes, Argon2id-hashed (default; pulls `password`) |
| `fido2` | WebAuthn passkey verifier |
| `ldap` | LDAP bind verifier |
| `mtls` | mTLS verifier |
| `oidc` | OIDC discovery + JWKS cache + logout-token claim validation (pulls `jwt`) |
| `jwt` | JWT validation (incl. `JwtVerifier`). Needs a backend beside it |
| `jwt-aws-lc` | `jwt` verifying with aws-lc-rs: FIPS-capable, needs a C toolchain |
| `jwt-rust-crypto` | `jwt` verifying with RustCrypto: pure Rust, builds anywhere |
| `jwt-svid` | SPIFFE JWT-SVID resolver (pulls `jwt`; spec-bound; mandatory `spiffe://` URI in `sub`) |
| `key-proof` | Device-key proof verifier, browser draft and RFC 9449 shapes (pulls `jwt`) |
| `oauth` | Inbound OAuth ceremony (pulls `oidc` + `jwt`) |
| `fapi` | An alias for `oauth` |
| `social` | Plain-OAuth-2.0 user login (`SocialProvider`; see module docs for the weaker security model vs OIDC) |
| `bearer` | Bearer-token axum extractor |
| `outbound-oauth` | Outbound OAuth client (pulls `jwt`) |
| `federation` | Umbrella over all federation + adjacent features |
| `http-body` | Bounded reads of remote HTTP response bodies (`axess_factors::http_body`) |
| `egress` | The screen on where the server may connect for a URL it was handed (`axess_factors::egress`) |
| `bundled-roots` | The bundled web roots as a choice of trust anchors for the egress clients (`TrustAnchors::bundled`; pulls `egress`) |
| `testing` | Test doubles (`oauth::MockOAuthProvider`); refused in a release build without `allow-testing-in-release` |
| `allow-testing-in-release` | Named opt-out for the release-build guard on `testing` |

The generic `axess_factors::federation::workload::WorkloadResolver` is gated on `jwt` and covers every non-SPIFFE JWT-bearer workload-identity flow (GitHub Actions, k8s SA, GitLab CI, Okta, Azure AD, Auth0, `LocalIdP`, …) via an adopter-supplied claim parser + mapping closure. There are deliberately no per-company features; see `examples/workload-identity/` for ready-made recipes.

### Common feature combinations

| Use Case | Features |
|----------|----------|
| Minimal authn | `memory` |
| OAuth + FIDO2 | `memory`, `oauth`, `fido2` |
| Workload identity | `workload-id`, `local-idp` |
| Workload on a SPIRE node | `spire`, `outbound-mtls`, `jwt-svid` |
| OBO mailbox integration | `delegated-stored`, `delegated-stored-encrypted` |
| Testing/DST | `testing` (implies `memory`) |

### Choosing features (no `full` umbrella)

axess intentionally ships **no `full` feature**. Pick the features your deployment actually uses:

- **Exactly one session backend.** `sqlite`, `postgres`, `mysql`, or `valkey`; never two. They're mutually exclusive at the deployment level, so an umbrella that bundled them would compile dead code, balloon link size, and tempt accidental cross-backend coupling.
- **Capability features stack additively.** `oauth`, `fido2`, `ldap`, `mtls`, `ws`, `request-id`, `trace-context`, `workload-id` (which is itself an additive umbrella over `jwt + jwt-svid + mtls + outbound-oauth + outbound-mtls`), `delegated` (over `delegated-stored + delegated-exchange`). Enable what you use.
- **`testing` and `memory` stay out of production builds.** They live behind named features specifically so they can't sneak into a release.
- **For CI and local clippy:** use `cargo … --all-features`. That's the supported "compile everything" path and is what every workspace-wide script in `scripts/` does already. It switches `sqlite-unbundled` on, so the build needs libclang (bindgen); the CI jobs check the runner for it first, in `.github/actions/build-prerequisites`.
- **For docs.rs:** `all-features = true`, except in a crate with a feature docs.rs must not build (`sqlite-unbundled` in `axess-core` and `axess`), which lists its features one by one. `./scripts/check-docsrs-features.sh` fails on a feature that is in neither the list nor its named exclusions.

## Testing Expectations

```bash
./scripts/test-all.sh                            # full pipeline (lib+tests+doc+clippy+fmt)
cargo test --workspace --all-features            # all tests
cargo test --workspace --all-features --lib      # unit tests only
cargo test --workspace --all-features -- --ignored --skip wide_walks:: --skip instructions::  # integration tests (needs Valkey)
./scripts/walk-session-orders.sh                 # every order of two and three requests on the session layer
cargo test --doc --workspace --all-features      # doc-tests
cargo clippy --workspace --all-features --all-targets -- -D warnings
./scripts/mutants.sh [args]                      # cargo-mutants in isolated worktree
```

Integration tests require a running Valkey instance at `redis://localhost:6379`. Postgres / MySQL backends also have integration suites; CI spins up service containers for all three plus CockroachDB.

`./scripts/test-all.sh` runs every step regardless of prior failure (independent-verdict shape mirroring CI), prints per-step elapsed, and lists failed steps in the summary.

### Documentation gates

Seven of them, each covering something the others cannot see. All are
sub-second except the two documentation builds. All but the docs.rs build run in
`test-all.sh`, `release-preflight.sh` and CI; the docs.rs build needs the
dated nightly of `nightly-toolchain.toml` and runs in
`release-preflight.sh` and CI's Docs.rs Build job.

| script | reads | catches |
|---|---|---|
| `check-doc-links.sh` | rustdoc, `-D warnings` | broken intra-doc links in Rust source |
| `check-docsrs-build.sh` | each published crate's docs, built on the pinned nightly with its docs.rs features and `--cfg docsrs`, `-D warnings` | documentation that builds everywhere but on docs.rs: a `doc(cfg(..))` in a crate that does not switch `doc_cfg` on in its root, or a link only the nightly cannot resolve or reports as redundant |
| `check-doc-identifiers.sh` | the book's prose and its fenced blocks, every README, `SECURITY.md` and `CONTRIBUTING.md`, and for a name the release removes the library crates' doc comments | a page whose prose names a type, method, variant or feature the workspace does not have, which no compiler reads; and a removed name still taught outside the migration pages |
| `check-uncompiled-examples.sh` | the Rust blocks of the book and of every doc comment | a block marked `ignore` with no reason on the line before its fence (`<!-- not compiled: why -->`), beyond the count `scripts/uncompiled-examples-baseline.txt` keeps, which only goes down; and a chapter `checks/book` does not compile |
| `check-markdown-links.sh` | every tracked `.md` | a Markdown link, relative **or** an absolute `github.com/.../blob/...` URL into this repo, pointing at a file that does not exist |
| `check-doc-versions.sh` | version and MSRV snippets in prose | a documented `axess = { version = "..." }` that has drifted from the workspace |
| `check-prose-style.sh` | every tracked `.rs`, `.md`, `.toml`, `.sh`, `.yml` | an em dash. The house style elaborates with a colon and joins clauses with a semicolon. En dashes are fine in numeric ranges |

`check-markdown-links.sh` resolves github.com links into this repository
offline, by treating the URL as a repo path. That is deliberate: a link
checker that fetches URLs fails on a flaky network, which is how link
checkers get switched off. Links to other hosts are not checked.

**What none of them catch is prose that merely stopped being true.** A
chapter can describe behaviour the library no longer has, in sentences
whose every identifier resolves, and every gate stays green. That failure
mode is only caught by reading, and it is the common one after a
behavioural change.

### Test-module layout

Tests live beside the module they test, in a sibling file declared with `#[cfg(test)] mod <name>;` or in the crate's `tests/` directory. An inline `#[cfg(test)] mod <name> { ... }` block in a production file is allowed while its body is at most 200 lines.

A block that grows past the limit moves to a sibling file:

- For a leaf file `foo.rs` with one inline test mod, create `foo/tests.rs` and replace the inline block with `#[cfg(test)] mod tests;`.
- For multiple inline test mods (e.g. `mod foo_tests`, `mod bar_tests`), extract each to its own sibling under `foo/`: `foo/foo_tests.rs`, `foo/bar_tests.rs`.
- For integration-test binaries under `tests/`, prefer topic-named sibling files (one binary per topic) over deeply-nested inner mods. The gate does not measure files under `tests/`.
- Test support is used whole by every binary that compiles it, so nothing in it needs `#[allow(dead_code)]`. What many binaries share in parts is public in `axess_core::testing::fixtures`. A module under `tests/NAME/mod.rs` is for a helper every binary that declares it calls (`hotp_code`). Topics that share a larger fixture are one binary, a directory with a `main.rs` and a module per topic (`tests/impersonation/`), where the compiler reports a part of the fixture no topic uses.

Rationale: production-file size grows linearly with the feature coverage of its tests, drowning the actual logic. A 1000-LoC file with 700 LoC of inline tests is harder to navigate than 300 LoC of prod plus a separate test sibling.

Enforced, not remembered: `./scripts/check-inline-tests.sh` fails on any block over the limit, and on a copy of the rule (here or in `CONTRIBUTING.md`) that no longer reads as the gate states it; `./scripts/release-preflight.sh` runs it among its cheap early gates, ahead of clippy and the test run. Note it measures a **block**, not a file: `session/layer/signing.rs` is ~690 lines across three mods of 98/118/191 and is compliant. Files that already are test siblings (`tests.rs`, anything under `tests/`) are exempt: they are where tests were moved to, not production files drowning in them.

### File and function size

Production files stay under **800 lines** and production functions under **150 lines**. Test code (`tests.rs`, `tests/`, `benches/`, `examples/`, `testing/`, files reached only through `#[cfg(test)] mod name;`, and inline test blocks) is not counted. Every shell and Python script is held to the same limits, its crafted cases included: a gate's cases file grows with every form the gate learns, so it splits like any other file (`scripts/check-workflow-pins-cases/`).

Enforced against a baseline: `./scripts/check-file-sizes.sh` fails on any offender that is not listed in `scripts/file-size-baseline.txt` and on any listed offender that grew; `./scripts/release-preflight.sh` runs it beside the inline-test gate. The baseline lists the offenders that predate the gate, so split them rather than raise it: when one shrinks or goes under the limit, run `./scripts/check-file-sizes.sh --bless` so the recorded size only goes down. The gate prints how many files and functions it measured and refuses to report clean when it measured none. A split keeps every public path working with `pub use` at the old path.

## Key Design Decisions

1. **Explicit state machine** for authentication flow; typed `AuthState` transitions prevent invalid moves.
2. **Trait-based DST**; all non-determinism injectable, making every test deterministic and reproducible.
3. **Cedar Policy** for authorization; single policy language covers RBAC, ABAC, and ReBAC.
4. **Guards as named predicates**; factor verification is data-driven, not hard-coded.
5. **Session data versioning**; `SessionData` auto-migrates across schema changes without invalidating sessions.
6. **Refresh token families**; reuse of a rotated-out token revokes the entire family (theft detection).
7. **Three-tier scope hierarchy** (Global, Tenant, User); policies, factors, and methods configurable at each level.
8. **No unsafe in production paths**; `#![forbid(unsafe_code)]` on every published crate, `axess-strings` included.
9. **axess-core = orchestrator, axess-factors = verifiers** (boundary). OBO (on-behalf-of) lives under `axess-core/src/delegated/`. axess-cache = TTL caching. axess-clock / axess-rng = DST foundations.
10. **Defaults run zero-infra**; infra backends are opt-in features.

## Instruction File Policy

This repository intentionally keeps agent instruction files tracked.

Policy:

- `AGENTS.md` (this file) is the canonical project guidance.
- `.claude/CLAUDE.md` is a thin adapter for Claude-compatible tooling.
- `.github/copilot-instructions.md` is a thin adapter for Copilot-compatible tooling.
- Do not add these files to `.gitignore` unless the project explicitly decides to stop shipping agent guidance.
- Do not maintain multiple full copies of the same project instructions; update this file first and keep the adapters thin.

## Default Agent Behavior

When making changes in this repo:

- preserve the `axess-core = orchestrator, axess-factors = verifiers` boundary
- keep production code DST-friendly (depend on traits, inject mocks in tests)
- preserve zero-infra defaults; new infra-bound features stay opt-in
- prefer precise, minimal edits
- validate behavior after changes
- avoid speculative features that blur a crate boundary
- never weaken security defaults (constant-time, zeroize, HTTPS-on-OIDC, PKCE-on-OAuth)

License: MIT OR Apache-2.0. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
