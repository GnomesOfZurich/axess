# axess-core

[![Version](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/version.svg)](https://crates.io/crates/axess-core)
[![Status](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/status.svg)](https://github.com/GnomesOfZurich/axess)
[![License](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/license.svg)](https://github.com/GnomesOfZurich/axess#licence)

[crates.io](https://crates.io/crates/axess-core) · [docs.rs](https://docs.rs/axess-core) · [Book](https://gnomesofzurich.github.io/axess/) · [GitHub](https://github.com/GnomesOfZurich/axess)

Core of the [Axess](https://github.com/GnomesOfZurich/axess) authentication and authorization library: the session state machine, the multi-factor engine, Cedar Policy evaluation and the storage backends.

**Depend on the [`axess`](https://crates.io/crates/axess) facade instead**, unless you need an item it does not re-export.

## Module layout

| Module | Contents |
|---|---|
| `authn/` | `IdentityStore` / `FactorStore`, `AuthnService`, the factor pipeline, OAuth/OIDC login, audit |
| `federation/` | LDAP and OAuth providers, per-tenant OAuth providers, back- and front-channel logout, the `sid` map and store |
| `device/`, `device_key/` | Device identity and its stores; device keys (`device-keys`) |
| `delegated/` | On-behalf-of access (`delegated-*`) |
| `local_idp/` | The in-process IdP (`local-idp`) |
| `authz/` | Cedar Policy evaluation, `AuthzStore`, `PolicyStore`, entity caches |
| `session/` | `Sessions`, `SigningKey`, `AuthSession`, `ReadOnlySession`, `SessionStore`, `SessionRegistry`, binding, crypto, refresh tokens, storage backends |
| `stack/` | `AuthStack`, `Edge`, `Stacked`, the levels, the session assemblies (`GuardedAssembly`, `SessionOnlyAssembly`), `gate_fn` and the gate traits |
| `client_address/` | `ClientAddress`, `TrustedProxies`: the client address the edge resolves |
| `middleware/` | `RateLimiter` and the login limit, `RequestIdConfig` and `AssignedRequestId`, `TraceContextConfig` and `Traceparent`, CSRF |
| `principal/` | `Principal { Human, Workload }`, `PrincipalResolver`, Cedar entity bridge |
| `store/` | The key/value store with TTL (`Store<K, V>`); each backend holds its own value codec |
| `workload/` | Inbound workload-identity hub, outbound mTLS / OAuth clients, SPIRE Workload API client (`spire`) |
| `health/`, `metrics/` | `HealthCheck`, `CompositeHealthCheck`, `MetricSinks` and the metric traits |
| `testing/` | `MockIdentityStore`, `MockFactorStore`, `MockClock`, `MockRng`, `LocalIdpFixture` (gated by `testing` feature) |

## Usage

```rust,no_run
use axess_core::{AuthnService, SigningKey};
use axess_core::backends::sqlite::SessionStore as SqliteSessionStore;
use axess_core::session::SessionCrypto;
use std::{sync::Arc, time::Duration};

// SQLite-backed session store with AES-256-GCM at rest.
let key: [u8; 32] = load_key_from_secrets();
let store = SqliteSessionStore::new(pool, SessionCrypto::new(key));
store.init_schema().await?;

let authn = Arc::new(
    AuthnService::builder(identity_store, factor_store)
        .with_metrics(my_metrics)
        .with_registry(session_registry)
        .build(),
);

// A wrong length or a constant key is refused.
let signing_key = SigningKey::try_from(load_signing_key().as_slice())?;
// Built from the service: the sessions end a session its registry revoked,
// on every route, and its sink records each session they end by themselves.
// A session assembly of the stack applies them (`stack.guarded(routes)
// .csrf(csrf).sessions(sessions, SessionPrincipals::session())?`).
let sessions = authn
    .sessions(store, signing_key)?
    .with_ttl(Duration::from_secs(86400));
```

The [workspace README](https://github.com/GnomesOfZurich/axess#readme) has the full integration.

## Feature flags

The crate documentation on docs.rs has a row for every feature; [`Cargo.toml`](Cargo.toml) defines them. The facade's features are in the [workspace README](https://github.com/GnomesOfZurich/axess#feature-flags).

## Licence

Dual-licensed under [MIT](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-MIT) and [Apache-2.0](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-APACHE).
