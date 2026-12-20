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
first refusal logs one error. An nginx that sets only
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

```rust,ignore
let sessions = authn
    .sessions(store, new_signing_key)?
    .with_previous_signing_key(old_signing_key)?
    .with_ttl(session_ttl);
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

```rust,ignore
let crypto = SessionCrypto::new(new_envelope_key)
    .with_previous_key(old_envelope_key);
let store = SessionStore::new(pool, crypto);
```

The sequence is the signing key's, with a window of one session TTL. A
store re-seals a session under the new key when it reads it and on its
next write, so after the window every stored session is re-sealed or
expired. With a long TTL, finish sooner with a background scan that
rewrites stored sessions.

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
process: sum it across replicas and alert well before 2^32.

**Older blob forms.**

- A device row or device-bindings blob that sealed with the key directly
  is a legacy blob. It is read only while the `LegacyBlobs` policy is
  `AcceptUntil` or `Accept` (the default `Reject` refuses it), and the
  read re-seals it in the current form: one extra write per row the first
  time it is read.
- A blob in the current form whose record key was derived under the
  envelope key itself is read and re-sealed by the read, for sessions,
  device rows and device-bindings blobs alike.
- A session in any older form is not read, whatever the policy; its user
  signs in again.

**No rollback.** 0.20.0 cannot open what 0.21.0 seals, and a read in
0.21.0 re-seals what it finds. After a 0.21.0 node has served traffic, the previous release reads those sessions as
decryption failures (the user signs in again) and those device rows and
bindings blobs as device-store decryption errors. Upgrade every node
that shares a session or device store together, and plan the upgrade as
one that is not rolled back.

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
`ValkeyDeviceStore::with_crypto` or `with_previous_key`:

```rust,ignore
let crypto = SessionCrypto::new(new_envelope_key)
    .with_previous_key(old_envelope_key);
let devices = ValkeyDeviceStore::with_crypto(client, crypto);
```

Drop the previous key only after every row has been read or written
since the rotation:

- On Valkey, `DeviceStore::sweep` reads every row of a tenant, so one
  full sweep of every tenant covers the rows still there.
- The SQL stores re-seal on the reads that find a row. Run a pass that
  lists each user's devices, or keep the previous key for the longest
  configured device retention.

Dropping it early makes unread rows fail to decode: lookups return an
error, and on a SQL store a save of such a device overwrites its bindings
blob.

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
The one buffer is the optional analytics stream. With
`AuditLogWithAnalytics`, call its `shutdown` and await the handle
`AnalyticsWorker::spawn` returned, with a bound of your own. Events still
queued when the process exits are lost.

## Health checks and metrics

`/healthz` confirms the backends are reachable; `/metrics` exposes the
counters.

```rust,ignore
let health = Arc::new(
    CompositeHealthCheck::new()
        .add("session_store", session_store.clone())
        .add("identity_store", identity_store.clone())
        .add("device_store", device_store.clone())
);
// `identity_store` here must implement `HealthCheck`. axess does not
// implement it for your identity backend; the sqlite example shows a
// bounded `SELECT 1`.

async fn healthz(State(state): State<AppState>) -> impl IntoResponse {
    let status = state.health.check_all().await;
    let code = if status.is_healthy() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    if !status.is_healthy() {
        // Detail goes to the log, never to an unauthenticated caller.
        tracing::warn!(components = ?status.components, "health check failed");
    }
    let body = serde_json::json!({
        "status": if status.is_healthy() { "healthy" } else { "unhealthy" },
    });
    (code, axum::Json(body))
}
```

Each backend that implements `HealthCheck` has its own probe (typically
a bounded `SELECT 1`, or `PING` on Valkey). The endpoint returns 200 when
all are healthy and 503 otherwise. Serve any detailed probe on an
internal listener only.

A metrics endpoint, here from the sqlite example's atomic counters:

```rust,ignore
async fn metrics_endpoint(State(state): State<AppState>) -> impl IntoResponse {
    let m = &state.metrics;
    axum::Json(serde_json::json!({
        "auth_attempts": m.auth_attempts.load(Ordering::Relaxed),
        "auth_successes": m.auth_successes.load(Ordering::Relaxed),
        "auth_failures": m.auth_failures.load(Ordering::Relaxed),
        "rate_limit_rejections": m.rate_limit_rejections.load(Ordering::Relaxed),
    }))
}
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
