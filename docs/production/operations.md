# Operations runbook

The pre-launch checklist, key rotation, running several instances,
shutdown, health checks and common failures. The second half is the
repository's
[`OPERATIONS.md`](https://github.com/GnomesOfZurich/axess/blob/main/OPERATIONS.md).

## Pre-launch checklist

The minimum before serving real traffic. Other chapters cover each item.

- **Session signing key** from the secrets manager: 32 random bytes,
  stable across restarts. It replaces the per-start random key from
  [Getting started](../intro/getting-started.md).
- **Session envelope key**, loaded the same way and independent of the
  signing key: one HMAC-signs the cookie, the other encrypts the payload
  at rest with AES-256-GCM ([Session lifecycle and crypto
  envelope](../sessions/lifecycle.md)).
- **Device fingerprint pepper** per tenant, returned by the
  application's `TenantPepperResolver`; axess stores none ([Device
  identity](../identity/device.md)). The session's own fingerprint
  binding has no pepper: it is keyed from the signing key.
- **`Secure` cookies.** TLS terminates at the edge and the session cookie
  has `Secure=true`. The CSRF cookie is `Secure` by default
  (`CsrfConfig`); only local development turns it off.
- **CSRF key**, persistent across restarts and instances and not the raw
  session key: derive it with `Sessions::derive_subkey` or load a
  separate key. `CsrfConfig::require_origin` names the public origins,
  so a state-changing request from another origin is refused before the
  token is checked.
- **Session registry**, wired with `AuthnServiceBuilder::with_registry`
  (Valkey for more than one instance), so a password reset or admin
  action can revoke live sessions. Build the sessions with
  `AuthnService::sessions`, which holds them to the same registry and
  refuses a service built without one. (`Sessions::without_registry_insecure`
  builds sessions that stay valid until they expire, and logs an error.)
  `AuthnService::sessions` also passes the service's
  `session_end_audit()`, so each session the layer ends by itself (an age
  cap, a registry entry gone, a rotation that could not be kept) gets its
  audit row before removal. `UnrecordedSessionEnds::insecure()` records
  none and logs an error.
- **Trusted proxies** on the stack's edge (`Edge::new(trusted)`). The
  edge reads `X-Forwarded-For` only when the immediate peer is trusted
  (the RFC 7239 `Forwarded` header is not read), and `X-Real-IP` only
  where `proxy_overwrites_real_ip()` says the proxy overwrites it.
  Without this, fingerprint and rate-limit keys can be spoofed.
- **Rate limits** on login, signup, password reset and other
  authentication endpoints. The [Rate limiting](rate-limiting.md)
  defaults are starting points.
- **Lockout policy**, configured or the default accepted, with all three
  levers set for the deployment's risk: the per-account lockout, the
  throttle per account and address, and the rate limiter in front
  ([Multi-tenancy, Lockout](../identity/tenancy.md#lockout)).
- **Audit pipeline.** The regulatory sink is the `IdentityAuthnLog` the
  lockout already uses; the analytics sink, if any, is the SIEM
  connector; the retention loop has the required retention period
  ([Audit pipeline](audit-pipeline.md)).
- **Health check** at `/healthz` (or similar), probing the session,
  identity and device stores. The public answer is the aggregate only;
  per-component detail and error text, which can carry connection
  strings and host names, go to the log or an internal listener.
- **Metrics**: the concern traits implemented and wired with
  `MetricSinks` ([Observability and metrics](observability.md)), exported
  to Prometheus or OpenTelemetry, with dashboards for the attempt,
  failure, rate-limit rejection and lockout rates.
- **Cedar policy set** loaded and validated against the schema. Start-up
  stops when validation fails ([Cedar policy
  fundamentals](../authorization/cedar-fundamentals.md)).
- **Cleanup tasks** scheduled by the application: session cleanup, the
  device retention sweep, the audit retention loop and the OAuth JWKS
  refresh ([Backends](../sessions/backends.md)).

### Behind nginx on a Unix socket

The edge is `Edge::unix(TrustedProxies::private_transport())`. A Unix
socket has no peer address, so the client is the chain the proxy
writes, and nginx must write it:

```nginx
location / {
    proxy_pass http://unix:/run/app/app.sock;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

A request with no address the proxy vouches for is refused with 400
before anything else runs, with a body naming the missing header; the
first refusal for each reason logs one error. An nginx that sets only
`proxy_set_header X-Real-IP $remote_addr;` gets that 400 until the edge
is built from `TrustedProxies::private_transport().proxy_overwrites_real_ip()`.

## Key rotation

Four secrets rotate on a schedule: the session signing key, the session
envelope key, the CSRF key and the per-tenant fingerprint pepper. The
signing and envelope keys rotate the same way: run the new key beside
the old one for a transition window, then remove the old one. The CSRF
key and the pepper have no previous-key fallback.

### Session signing key

The signing key HMAC-protects the session cookie. Keep the old key for
verification during the transition:

```rust
# use axess::{MemorySessionStore, testing::test_signing_key};
# use axess_check_book::setup::sessions::{Browser, application, backend, routes, serve};
# use std::time::Duration;
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (state, store) = (application(backend()), MemorySessionStore::new());
# let (authn, kept) = (state.authn.clone(), store.clone());
# let before = authn.sessions(store.clone(), test_signing_key(1))?;
# let (old_signing_key, new_signing_key) = (test_signing_key(1), test_signing_key(2));
# let session_ttl = Duration::from_secs(3600);
# let mut browser = Browser::new(serve(routes(), state.clone(), before)?);
# assert_eq!(browser.get("/sign-in").await?, "signed in");
let sessions = authn
    .sessions(store, new_signing_key)?
    .with_previous_signing_key(old_signing_key)?
    .with_ttl(session_ttl);
# browser.move_to(serve(routes(), state.clone(), sessions)?);
# assert_eq!(browser.get("/whoami").await?, "alice");
# browser.move_to(serve(routes(), state, authn.sessions(kept, test_signing_key(3))?)?);
# assert_eq!(browser.get("/whoami").await?, "guest", "a key nobody kept");
# Ok(())
# }
```

`with_previous_signing_key` refuses a key equal to the new one. Cookies
signed with the old key still validate; new cookies use the new key.

1. Generate a fresh 32-byte key and store it beside the current one.
2. Deploy with the fresh key as the signing key and the old one as the
   previous key.
3. Wait one session TTL plus a margin. Every old session has then expired
   or been refreshed, which re-signs its cookie.
4. Deploy without `with_previous_signing_key` (or call
   `remove_previous_signing_key` on the built sessions).
5. Remove the old key from the secrets manager.

### Session envelope key

The envelope key encrypts the session payload at rest with AES-256-GCM.
Sessions stored before the rotation stay readable; new writes use the
new key.

```rust
use axess::backends::sqlite::SessionStore;
use axess::session::SessionCrypto;
# use axess::testing::{test_key, test_signing_key};
# use axess_check_book::setup::sessions::{Browser, application, backend, routes, serve};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await?;
# let (old_envelope_key, new_envelope_key) = (test_key(1), test_key(2));
# let state = application(backend());
# let over = |store| Ok::<_, Box<dyn std::error::Error>>(
#     serve(routes(), state.clone(), state.authn.sessions(store, test_signing_key(3))?)?);
# let under = |key| SessionStore::new(pool.clone(), SessionCrypto::new(key));
# let (before, after, neither) = (under(test_key(1)), under(test_key(2)), under(test_key(9)));
# before.init_schema().await?;
# let mut browser = Browser::new(over(before)?);
# assert_eq!(browser.get("/sign-in").await?, "signed in");
let crypto = SessionCrypto::new(new_envelope_key)
    .with_previous_key(old_envelope_key);
let store = SessionStore::new(pool.clone(), crypto);
# let mut stranger = browser.clone();
# stranger.move_to(over(neither)?);
# assert_ne!(stranger.get("/whoami").await?, "alice", "a store without the old key");
# browser.move_to(over(store)?);
# assert_eq!(browser.get("/whoami").await?, "alice");
# browser.move_to(over(after)?);
# assert_eq!(browser.get("/whoami").await?, "alice", "re-sealed by the read");
# Ok(())
# }
```

The sequence is the signing key's, with a window of one session TTL. A
store re-seals a session under the new key when it reads it and on its
next write, so after the window every stored session is re-sealed or
expired. With a long TTL, finish sooner with the store's
`reseal_earlier_rows`, which reads every row and re-seals the ones that
need it (see [Re-sealing every row](#re-sealing-every-row)).

#### The envelope key has no write budget

AES-GCM under one key with random 96-bit nonces must stay under about
2^32 seals (NIST SP 800-38D, section 8.3). The stores do not draw on that
budget: each session, device row and device-bindings blob is sealed
under a key derived for that one record, from a fresh 16-byte salt and
the record's row identity, under an HMAC key that HKDF-Expand derives
from the envelope key (see `session::crypto`).
`SessionCrypto::encrypt_with_aad` seals under a second key derived the
same way under another label, so the envelope key itself is never an AES
or HMAC key. Each derived key encrypts one message; the salt adds 16
bytes per blob. Rotate on the compliance cycle, not to stay inside a
count.

Only a caller that seals with `SessionCrypto::encrypt_with_aad` directly
draws on the budget. `SessionCrypto::seals` counts those calls per
process: sum it across replicas and alert well before 2^32. After a
rotation, and before the previous key is dropped, such a caller passes each
blob it stored through `SessionCrypto::reseal_with_aad`, which answers the
blob to write in its place, or `None` for one that is under the current key
already.

**Older blob forms.**

- A device row or device-bindings blob that sealed with the key directly
  is a legacy blob. It is read only while the `LegacyBlobs` policy is
  `AcceptUntil` or `Accept` (the default `Reject` refuses it), and the
  read re-seals it in the current form: one extra write per row the first
  time it is read.
- A blob in the current form whose record key was derived under the
  envelope key itself, which 0.20.0 sealed, is refused as
  `CryptoError::EarlierForm`, for sessions, device rows and device-bindings
  blobs alike. The row is kept, and
  [`reseal_earlier_rows`](#re-sealing-every-row) writes it in the current
  form.
- A session in any older form is not read by the sweep either, whatever the policy; its user
  signs in again.

**No rollback from 0.21.0.** 0.20.0 cannot open what 0.21.0 seals, and a
read in 0.21.0 re-seals what it finds. After a 0.21.0 node has served
traffic, 0.20.0 reads those sessions as decryption failures (the user signs
in again) and those device rows and bindings blobs as device-store
decryption errors. Upgrade every node that shares a session or device store
together, and plan that upgrade as one that is not rolled back. 0.21.0 and
0.22.0 seal one form and read each other's rows.

#### Device store rows

Device rows outlive sessions: a device lives for its retention ladder
(by default ninety days trusted, thirty seen, seven revoked; an `Unknown`
device never expires on its own), and a sighting changes only
`last_seen_at`, not the encrypted part. One session TTL is **not** a safe
wait before dropping the previous key from a device store.

A row sealed under the previous key is read with it and written back
under the current key, by a conditional write of the exact bytes read,
so a concurrent save is not overwritten. A row nobody reads or writes
keeps the old key. The SQL stores (`SqliteDeviceStore`,
`PostgresDeviceStore`, `MysqlDeviceStore`) take the key in the
`SessionCrypto` they are built with; `ValkeyDeviceStore` takes it through
`ValkeyDeviceStore::with_crypto` or `with_previous_key`. In the facade
each is `DeviceStore` in its module of `axess::backends`:

```rust,no_run
use axess::backends::valkey::DeviceStore; // `ValkeyDeviceStore`
use axess::session::SessionCrypto;
# let (new_envelope_key, old_envelope_key) = ([1; 32], [2; 32]);
# let client = fred::clients::Client::default();

let crypto = SessionCrypto::new(new_envelope_key)
    .with_previous_key(old_envelope_key);
let devices = DeviceStore::with_crypto(client, crypto);
# drop(devices);
```

Drop the previous key only after every row has been re-sealed since the
rotation: run the store's `reseal_earlier_rows`, below.

Dropping it early makes unread rows fail to decode: a lookup of such a
device returns an error, the list of its user's devices leaves it out with a
warning, and on a SQL store a save of it overwrites its bindings blob.

#### Re-sealing every row

Every session and device store has `reseal_earlier_rows`, which reads each
row and writes the ones that are not in the current form under the current
key back in it. Run it after a rotation, before the previous key is dropped,
and before an upgrade whose migration page asks for it:

```rust
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess::{backends::sqlite::DeviceStore, session::SessionCrypto, testing::test_key};
# let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await?;
# let devices = DeviceStore::new(pool, SessionCrypto::new(test_key(2)).with_previous_key(test_key(1)));
# devices.init_schema().await?;
let report = devices.reseal_earlier_rows().await?;
tracing::info!(?report, "device rows re-sealed");
if report.resealed + report.changed + report.refused > 0 {
    // Not a last run yet: look into the refused rows, and run it again.
}
if report.legacy > 0 {
    // Keep the previous key: these rows can still be sealed under it.
}
# assert_eq!((report.resealed, report.refused, report.legacy), (0, 0, 0));
# Ok(())
# }
```

It runs beside serving nodes: each write is conditional on the bytes that
were read, keeps the row's expiry and is a statement (or a script) of its
own. It can be stopped at any row and run again, since a row already moved is
left alone. The report counts the rows it `resealed`, those that were
`current`, those that `changed` under it, those `legacy` ones that stay for
their next write, those it `refused`, each named in a warning with the
reason, and the session rows it `skipped`, whose id is no session key and
which no load asks for. A refused row is one the store cannot read: it was
sealed under a key that is no longer configured, copied from another row, or
damaged. The rows are all carried over when a run ends without an error and
counts none as `resealed`, `changed` or `refused`.

A previous key can be dropped only when that run counts no `legacy` row
either. Such a row is a SQL store's bindings blob from before row binding, or
an empty bindings column, read under the `LegacyBlobs` policy. The run does
not re-seal it and does not say which key it is sealed under, and without
that key the device no longer loads. The next write of the device's bindings
moves it; a device that is not used again is deleted.

On a Valkey cluster the run asks the cluster for its primaries and walks
each. When a slot moves to another primary meanwhile (a reshard, a failover)
the run may have missed a row, and it ends with an error that says so. Run it
again once the slots are in place, and keep the previous key until a run has
ended without an error.

### CSRF key

The CSRF key signs the double-submit token. A key derived with
`Sessions::derive_subkey` follows the current signing key only, so it
changes at once with a signing-key rotation. Tokens already rendered
into open forms then fail once and the page must be reloaded; schedule
the switch outside peak hours. A separately stored CSRF key rotates the
same way.

### Per-tenant fingerprint pepper

The pepper rotates per tenant. The application's `TenantPepperResolver`
maps a tenant id to 32 bytes; to rotate a tenant, change what it returns
(new secret, then redeploy or reload). axess has no rotation call and no
schedule.

The effect depends on how devices are found:

- Under the stock `LifecycleDeviceResolver` a device is found by its
  cookie token, so existing devices and sessions carry on; only devices
  created afterwards store a different hash.
- Under a resolver that looks devices up by fingerprint
  (`ensure_device`), stored hashes stop matching and each client
  registers as a new `Unknown` device.
- Either way, a refresh token issued with the fingerprint as its
  `device_info` stops matching what its client presents.

## Multi-instance considerations

- **Shared session store.** Postgres, MySQL or Valkey. SQLite is
  single-writer and suits one instance only
  ([Backends](../sessions/backends.md)).
- **Shared keys.** Every instance uses the same signing and envelope
  keys, pulled from the secrets manager at start; otherwise a cookie from
  one instance fails on the next.
- **Rate limits are per instance.** axess keeps buckets in process
  memory and has no distributed limiter, so N instances allow up to N
  times the limit. Enforce the shared limit at the gateway ([Rate
  limiting](rate-limiting.md)), or divide the per-instance limit by the
  instance count.
- **Session affinity** is optional: any instance can serve any session.
  Sticky sessions raise local cache hits and lower resilience to an
  instance failure.
- **Client address.** The load balancer forwards the client IP in
  `X-Forwarded-For` (or its own header), and the trusted-proxy list
  includes its range. Otherwise every request appears to come from the
  load balancer, and fingerprint and rate-limit keys are useless.

## Graceful shutdown

Axum's `with_graceful_shutdown` drains in-flight requests on SIGTERM:
new connections are refused, which tells the load balancer to route
elsewhere, and existing requests complete within a timeout (typically 30
seconds). Then the session store's pool closes and the process exits.

The audit trail needs no drain: axess awaits each
`IdentityAuthnLog::record_event` on the request path and buffers nothing.
The one buffer is the optional analytics stream. Once the server has
drained, call `shutdown()` on the `AuditLogWithAnalytics` the service was
built over (`authn.identity_store()`) and await the handle
`AnalyticsWorker::spawn` returned, both under one time limit of your own:
the worker sends what is queued and finishes. Events still queued when the
process exits are lost.

## Health checks and metrics

`/healthz` confirms the backends are reachable; `/metrics` exposes the
counters.

```rust
use axess::prelude::*;
use axess::{App, CompositeHealthCheck, HealthCheck, HealthStatus, Sessionless, Stacked};
use axum::{Json, Router, http::StatusCode, routing::get};
use std::{pin::Pin, sync::Arc, time::Duration};
# use axess::{AuthStack, testing::test_edge};
# use axess_check_book::setup::sessions::{Browser, PROXY};
# use axum::{body::Body, http::Request};

/// Your identity store: axess does not implement `HealthCheck` for it.
#[derive(Clone)]
struct IdentityStore {
    pool: sqlx::SqlitePool,
}

impl HealthCheck for IdentityStore {
    fn check(&self) -> Pin<Box<dyn Future<Output = HealthStatus> + Send + '_>> {
        Box::pin(async {
            let probe = sqlx::query("SELECT 1").execute(&self.pool);
            match tokio::time::timeout(Duration::from_secs(2), probe).await {
                Ok(Ok(_)) => HealthStatus::Healthy,
                Ok(Err(error)) => HealthStatus::Unhealthy(error.to_string()),
                Err(_) => HealthStatus::Unhealthy("no answer in two seconds".into()),
            }
        })
    }
}

#[derive(Clone)]
struct AppState {
    health: Arc<CompositeHealthCheck>,
}

async fn healthz(App(state): App<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let status = state.health.check_all().await;
    if status.is_healthy() {
        return (StatusCode::OK, Json(serde_json::json!({ "status": "healthy" })));
    }
    // Detail goes to the log, never to an unauthenticated caller.
    tracing::warn!(components = ?status.components, "health check failed");
    let body = serde_json::json!({ "status": "unhealthy" });
    (StatusCode::SERVICE_UNAVAILABLE, Json(body))
}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let pool = sqlx::SqlitePool::connect("sqlite::memory:").await?;
# let identity_store = IdentityStore { pool: pool.clone() };
# let (session_store, device_store) = (axess::MemorySessionStore::new(), axess::device::MemoryDeviceStore::new());
let health = CompositeHealthCheck::new()
    .add("session_store", session_store.clone())
    .add("identity_store", identity_store.clone())
    .add("device_store", device_store.clone());
let state = AppState { health: Arc::new(health) };
let open: Router<Stacked<Sessionless, AppState>> =
    Router::new().route("/healthz", get(healthz));
# let served = AuthStack::new(state, test_edge()).edge(open).serve();
# let mut probe = Browser::new(served.into_test_router(PROXY));
# assert_eq!(probe.get("/healthz").await?, r#"{"status":"healthy"}"#);
# pool.close().await;
# assert_eq!(probe.get("/healthz").await?, r#"{"status":"unhealthy"}"#);
# let answer = probe.send(Request::get("/healthz").body(Body::empty())?).await?;
# assert_eq!(answer.status(), 503);
# Ok(())
# }
```

Each backend that implements `HealthCheck` has its own probe (typically
a bounded `SELECT 1`, or `PING` on Valkey). The endpoint returns 200 when
all are healthy and 503 otherwise. Serve any detailed probe on an
internal listener only.

A metrics endpoint, here from the sqlite example's atomic counters. Serve it
on an internal listener or behind a network policy, never on the public port:
the counters tell a caller how a login just failed, and so which names exist.

```rust
use axess::App;
use axum::Json;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
# use axess::{AuthStack, Sessionless, Stacked, testing::test_edge};
# use axess_check_book::setup::sessions::{Browser, PROXY};
# use axum::{Router, routing::get};

/// The counters, which the exporter's trait methods add to.
#[derive(Default)]
struct Counters {
    auth_attempts: AtomicU64,
    auth_successes: AtomicU64,
    auth_failures: AtomicU64,
    rate_limit_rejections: AtomicU64,
}

/// `GET /metrics`, on the internal listener only.
async fn metrics_endpoint(App(metrics): App<Arc<Counters>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "auth_attempts": metrics.auth_attempts.load(Ordering::Relaxed),
        "auth_successes": metrics.auth_successes.load(Ordering::Relaxed),
        "auth_failures": metrics.auth_failures.load(Ordering::Relaxed),
        "rate_limit_rejections": metrics.rate_limit_rejections.load(Ordering::Relaxed),
    }))
}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let counters = Arc::new(Counters::default());
# let routes: Router<Stacked<Sessionless, _>> = Router::new().route("/metrics", get(metrics_endpoint));
# let served = AuthStack::new(counters.clone(), test_edge()).edge(routes).serve();
# let mut scraper = Browser::new(served.into_test_router(PROXY));
# assert!(scraper.get("/metrics").await?.contains(r#""auth_failures":0"#));
# counters.auth_failures.fetch_add(2, Ordering::Relaxed);
# assert!(scraper.get("/metrics").await?.contains(r#""auth_failures":2"#));
# Ok(())
# }
```

The endpoint serialises the counters in the format the metrics system
expects (Prometheus text, JSON, OpenMetrics). Dashboards combine them
with the audit-event volumes in the SIEM ([Audit events, SIEM query
patterns](audit-events.md#siem-query-patterns)).

## Common failures and remedies

**`auth_failures` spikes.** Usually credential stuffing or a leak
elsewhere. The rate limiter absorbs the bulk and the lockout the rest.
Look at the source IPs in the failure events: block a small set at the
WAF; a broad spread points to a leak.

**`rate_limit_rejections` spikes.** An attack being throttled, or a limit
too tight for legitimate traffic ([Rate limiting, Distinguishing attack
from misconfiguration](rate-limiting.md#distinguishing-attack-from-misconfiguration)).

**The health check fails on the session store.** The backend is
unreachable, and authenticated traffic cannot be served until it
returns. The load balancer routes around the 503.

**Known-good session cookies fail validation.** The signing key changed
without a previous-key transition. Add the previous key; sessions
validate again once the deployment picks it up.

**`session fingerprint mismatch` warnings spike** (with the
binding-mismatch metric). The binding's material changes under
legitimate users. The comparison is exact. The stock `UserAgentBinding`
diverges only on a browser update, so check a custom `SessionBinding`
that reads an address or a header a proxy rewrites ([Cookies,
fingerprinting, hijack detection](../sessions/security.md)).
`DeviceFingerprintMismatch` is written only by a custom
`DeviceResolver`.

**Logins slow with no change in traffic.** Check the audit sink:
`IdentityAuthnLog::record_event` is awaited on the login path, so a slow
SIEM behind a synchronous sink shows as login latency. Buffer inside the
sink ([Audit pipeline](audit-pipeline.md)).

**Logins fail in a burst with the store reachable.** Check
`AuditMetrics::audit_store_outage` before `auth_failure`: a failed audit
write fails the login. A rising `audit_event_shed` instead means the sink
is dropping events on purpose: nothing fails, but the trail has gaps and
something is driving volume.

## The repository's OPERATIONS.md

{{#include ../../OPERATIONS.md}}

## Further reading

- [Security posture](security-posture.md): the production posture and
  compliance touch-points.
- [Audit pipeline](audit-pipeline.md): audit retention and buffering.
- [Migration guide](migrating.md): upgrades and security-relevant
  breaking changes.
- [Backends](../sessions/backends.md): per-backend notes (CockroachDB,
  MySQL time zones, Valkey eviction).
