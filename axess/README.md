# axess

[![CI](https://github.com/GnomesOfZurich/axess/actions/workflows/ci.yml/badge.svg)](https://github.com/GnomesOfZurich/axess/actions/workflows/ci.yml)
[![Version](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/version.svg)](https://crates.io/crates/axess)
[![Status](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/status.svg)](https://github.com/GnomesOfZurich/axess)
[![License](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/license.svg)](https://github.com/GnomesOfZurich/axess#licence)

[crates.io](https://crates.io/crates/axess) · [docs.rs](https://docs.rs/axess) · [Book](https://gnomesofzurich.github.io/axess/) · [GitHub](https://github.com/GnomesOfZurich/axess)

Public API facade for the [Axess](https://github.com/GnomesOfZurich/axess) authentication and authorization library for [Axum](https://github.com/tokio-rs/axum).

Depend on this crate. It re-exports the public API of `axess-core`, `axess-factors` and `axess-identity` under one module layout (`axess::backends::{sqlite, postgres, mysql, valkey, memory}`, `axess::session`, `axess::csrf`, `axess::federation` and the rest).

## What you get

- Multi-factor authentication (password, TOTP, HOTP, email OTP, FIDO2, OAuth/OIDC, LDAP bind)
- Cedar Policy authorization (RBAC, ABAC, ReBAC)
- Session management with HMAC-signed cookies and optional AES-256-GCM encryption at rest
- Session binding, concurrent-session limits, forced logout through the session registry
- Workload identity (SPIFFE, Kubernetes service accounts, GitHub Actions OIDC), with humans and workloads under one `Principal`
- Sliding-window rate limiting per client address, peer, user, tenant, header, login identifier and workload
- Metrics (one trait per concern, wired with `MetricSinks`) and health checks (`HealthCheck`, `CompositeHealthCheck`)
- Deterministic simulation testing: injected clock and RNG, in-memory stores

## Quick start

```toml
[dependencies]
axess = { version = "0.21.0", features = ["sqlite", "authz", "testing"] }
axum = "0.8"
sqlx = { version = "0.9", features = ["sqlite", "runtime-tokio"] }
tokio = { version = "1", features = ["full"] }
```

The `testing` feature brings `InMemoryBackend`, identity and factor stores
in memory, for prototyping. A production build supplies its own
`IdentityStore` and `FactorStore` and leaves `testing` off.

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

[`examples/sqlite`](https://github.com/GnomesOfZurich/axess/tree/main/examples/sqlite) is a complete application: login, signup, TOTP enrollment, route guards, rate limiting, health probes. [`examples/`](https://github.com/GnomesOfZurich/axess/tree/main/examples) has OAuth/OIDC, FAPI, FIDO2 and Cedar examples.

## Feature flags

The default features are `["authz", "device"]`. Storage backends, federation protocols and workload-identity resolvers are opt-in. The [workspace README](https://github.com/GnomesOfZurich/axess#feature-flags) lists every feature.

## Related crates

| Crate | Purpose |
|---|---|
| [axess-core](https://crates.io/crates/axess-core) | Orchestrator: session/authn/authz flow, the gates (`AuthGate`, `require_authz!`, `route_gate!`), device identity, workload hub, delegated/OBO, storage, middleware |
| [axess-factors](https://crates.io/crates/axess-factors) | Verifier and protocol primitives: password/TOTP/HOTP, FIDO2, LDAP, OAuth/OIDC/JWT, mTLS, bearer |
| [axess-identity](https://crates.io/crates/axess-identity) | Typed identifiers and the `Principal { Human, Workload }` model |
| [axess-clock](https://crates.io/crates/axess-clock) | `Clock` / `MockClock`, the time seam for deterministic simulation testing |
| [axess-rng](https://crates.io/crates/axess-rng) | `SecureRng` / `MockRng`, the entropy seam for deterministic simulation testing |
| [axess-cache](https://crates.io/crates/axess-cache) | TTL + LRU cache with single-flight, DST-friendly |
| [axess-events](https://crates.io/crates/axess-events) | A typed event envelope (`Event<P>`) and sink, serde and rkyv, for an application's own events |
| [axess-strings](https://crates.io/crates/axess-strings) | `ShortString`, an immutable identifier: inline, `&'static str`, or shared |
| [axess-testing](https://crates.io/crates/axess-testing) | Test fixtures, as a dev-dependency only: tracing capture, an OIDC provider over wiremock, edge-case durations and others |

## Licence

Dual-licensed under [MIT](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-MIT)
and [Apache-2.0](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-APACHE).

## Security

[SECURITY.md](https://github.com/GnomesOfZurich/axess/blob/main/SECURITY.md) has the production integration checklist and the private channel for reporting a vulnerability.
