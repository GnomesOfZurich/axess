# Axess operations guide

Deployment, key management and operational procedures for production.

## Key rotation (zero-downtime)

Signing keys and encryption keys rotate without ending active sessions.

### Signing key rotation

The signing key is the 32-byte master given to `Sessions::new(store, signing_key, registry, audit)` or `AuthnService::sessions(store, signing_key)` as a `SigningKey`, which refuses a wrong length and a constant key. HKDF-Expand derives two sub-keys from it: one for the session-cookie HMAC and one for the binding-fingerprint HMAC.

`Sessions::with_previous_signing_key(old_master)` adds the previous master. It refuses one equal to the current master (compared in constant time). A session signed under the previous master is accepted, and its cookie and stored fingerprint are reissued under the new one.

**Procedure:**
1. Generate a new 32-byte signing master in your secrets manager.
2. Deploy with both masters wired: new as current, old as previous.
   ```rust,ignore
   let sessions = authn
       .sessions(store, SigningKey::try_from(new_master.as_slice())?)?
       .with_previous_signing_key(SigningKey::try_from(old_master.as_slice())?)?;
   ```
3. Each request is verified under the current master first, then under the previous one. A match under the previous master:
   - sets a fresh cookie signed under the current master;
   - rewrites the stored fingerprint under the current master, so the next request needs no fallback.
4. Track progress with the `fingerprint_key_fallback` counter (`RotationMetrics`), or the `debug` events `"session cookie verified with previous (rotated) signing key"` and `"session fingerprint verified with previous (rotated) signing key"`.
5. After one session TTL, the longest an old cookie can stay valid, retire the previous master: drop the `with_previous_signing_key(...)` call, or call `Sessions::remove_previous_signing_key()` before the sessions are cloned. `Sessions::has_previous_signing_key()` then returns `false`.

**One previous slot.** A second rotation while the previous slot is filled overwrites it. Cookies signed under the oldest master then fail, and their sessions must sign in again. That is right for an emergency rotation, since a compromised master must stop working. Otherwise, wait one session TTL between rotations.

**Sub-keys from `derive_subkey`.** `Sessions::derive_subkey(info)` derives from the current master only, with no fallback to the previous one. A sub-key used for your own signing needs its own previous-key handling. axess's CSRF step uses the key it is given: a key derived this way changes with the session master (a token in an open form fails once and the page reloads); a separately stored key is unaffected. Never pass the session master itself as the CSRF key; derive one (`derive_subkey(b"axess.v1.csrf")`) or load an independent key.

### Encryption key rotation

`SessionCrypto` supports transparent key rotation via `with_previous_key()`:

```rust,ignore
let crypto = SessionCrypto::new(new_key)
    .with_previous_key(old_key);
```

**Procedure:**
1. Generate a new 32-byte encryption key in your secrets manager.
2. Deploy with both keys: new as current, old as previous.
3. A session encrypted with the old key is re-encrypted with the new key on its next access.
4. After one session TTL, remove the previous key.
5. Track progress with the `encryption_key_fallback` counter (`RotationMetrics`, attached with `SessionCrypto::with_metrics`). The `debug` message `"session decrypted with previous (rotated) key"` says the same; the default `info` filter drops it.

## Multi-instance deployment

### Shared state requirements

| Component | Sharing requirement |
|-----------|-------------------|
| Signing key | **Must be identical** across all instances |
| Encryption key | **Must be identical** across all instances |
| Session store | Valkey, PostgreSQL, or MySQL (shared). SQLite is single-instance only. |
| Session registry | `ValkeySessionRegistry`. In-memory is single-instance only. The prefix must not open a hash tag it does not close. The server must run scripts, and an ACL user needs [the rights of the registry](docs/sessions/backends.md#what-the-valkey-user-needs); the registry refuses to start without them. |
| OIDC sid_map | In-memory per instance by default: a back-channel logout works only when it reaches the instance that handled the login. With several instances, keep it in Valkey: `AuthnServiceBuilder::with_sid_store(ValkeySidStore)`, the logout handlers given `authn.sid_store()` with `with_sid_store`, and `with_replay_log(ValkeyReplayLog)`. The Valkey sid store wraps its whole prefix in a hash tag, so a cluster needs none of yours; `with_prefix` refuses a prefix that is empty or starts with `}`. An ACL user needs [the rights of both stores](docs/sessions/backends.md#what-the-valkey-user-needs). A login whose sid-store records cannot be written is refused: a sid-store outage stops federated sign-in. `back_channel_logout_unmatched` counts the misses. |
| Rate limit buckets | In-memory per instance. For a limit across instances, use an external one (for example a Valkey sliding window at the reverse proxy). |

### Health checks

Build a `/healthz` endpoint on `CompositeHealthCheck`, which runs every check added to it:

```rust,ignore
use axess::{CompositeHealthCheck, HealthStatus};

// let health = CompositeHealthCheck::new().add("sessions", session_store.clone());
async fn healthz(State(health): State<CompositeHealthCheck>) -> impl IntoResponse {
    match health.check_all().await.worst() {
        HealthStatus::Healthy => StatusCode::OK,
        HealthStatus::Degraded(_) => StatusCode::OK, // still serving
        HealthStatus::Unhealthy(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}
```

All session store implementations (`SqliteSessionStore`, `PostgresSessionStore`, `MysqlSessionStore`, `ValkeySessionStore`) implement `HealthCheck`.

## Session store migration

There is no built-in migration tool. Two ways to move between stores (for example SQLite to Valkey):

- **Switch and let sessions lapse.** Deploy the new store. Sessions on the old store end; their users sign in again. New sessions go to the new store.
- **Dual write.** Deploy a wrapper store that writes to both and reads the new store first, then the old one. After one session TTL (24 hours by default), read the new store only and remove the old one.

## Session cleanup

The SQLite, PostgreSQL and MySQL stores keep expired sessions until they are cleaned up:

```rust,ignore
let store = SqliteSessionStore::new(pool, crypto);
store.init_schema().await?;
let cleanup = store.spawn_cleanup_task(Duration::from_secs(3600));
```

`PostgresSessionStore::spawn_cleanup_task` and `MysqlSessionStore::spawn_cleanup_task` work the same way. Dropping the returned `JoinHandle` leaves the loop running; keep it for the shutdown path (below).

Valkey expires sessions by TTL and needs no cleanup.

## Graceful shutdown

Two axess calls spawn background tasks that run on a timer: `spawn_cleanup_task` (session cleanup) and `spawn_jwks_refresh` (JWKS refresh). Each returns a `JoinHandle`; the runtime drops the tasks when it stops.

An OAuth login that displaces another session's `sid` mapping (the same IdP session signing in again) ends the displaced session on a task of its own, so a client hanging up does not stop it. `AuthnService::drain_owed_ends(timeout)` waits for those tasks. Call it after `serve` returns; it returns how many were still running at the timeout (`0` when none). With a `ValkeySidStore`, an end cut off by the timeout or a crash is not lost: the store records it in the same script that displaces the mapping, and once the record is five minutes old the next login on any instance ends the session. With the in-process `sid_map`, the record is lost with the process.

The pattern is Axum's `with_graceful_shutdown`, then `drain_owed_ends`, then abort and await every `JoinHandle` axess returned:

```rust,ignore
use axum::serve;
use std::sync::Arc;
use tokio::signal;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // ── Build stores and spawn axess background tasks ─────────────
    let session_store = SqliteSessionStore::new(pool.clone(), crypto);
    session_store.init_schema().await?;

    let cleanup_handle = session_store.spawn_cleanup_task(
        std::time::Duration::from_secs(3600),
    );

    // `authn` is the AuthnService the routes are built with; it refreshes
    // the JWKS of every OAuth provider it holds.
    let jwks_handle = authn.spawn_jwks_refresh(
        std::time::Duration::from_secs(3600),
    );

    // ── Shared shutdown signal ────────────────────────────────────
    let shutdown = async {
        let ctrl_c = async { signal::ctrl_c().await.ok(); };
        let term = async {
            #[cfg(unix)]
            {
                use signal::unix::{SignalKind, signal};
                if let Ok(mut s) = signal(SignalKind::terminate()) {
                    s.recv().await;
                }
            }
        };
        tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    };

    // ── Serve until SIGTERM/SIGINT ────────────────────────────────
    // `served` is what the stack's edge returns:
    // `AuthStack::new(app_state, Edge::new(trusted)).edge(routes).serve()`.
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    serve(listener, served.into_make_service())
        .with_graceful_shutdown(shutdown)
        .await?;

    // ── Finish the session ends OAuth logins owe ──────────────────
    let still_running = authn.drain_owed_ends(std::time::Duration::from_secs(10)).await;
    if still_running > 0 {
        tracing::warn!(still_running, "session ends left to the next login");
    }

    // ── Stop background tasks ─────────────────────────────────────
    // Aborting is safe: a cut-off cleanup leaves expired rows for the
    // next run, and a cut-off JWKS refresh leaves the cached keys.
    cleanup_handle.abort();
    jwks_handle.abort();
    let _ = cleanup_handle.await;
    let _ = jwks_handle.await;

    Ok(())
}
```

### What survives shutdown vs what is lost

| State | Survives? | Notes |
|-------|-----------|-------|
| Persisted sessions (SQL / Valkey) | Yes | Stored in DB; new process re-reads. |
| `MemorySessionStore` contents | **No** | In-process only; everyone is logged out. |
| `MemorySessionRegistry` contents | **No** | Same; fresh registry on restart. |
| Refresh tokens (SQL / Valkey) | Yes | Hash + family in DB; rotation continues seamlessly. |
| JWKS cache | **No** (re-fetched) | First post-restart OAuth callback warms it. |
| `sid_map` (back-channel logout) | **No**, unless `with_sid_store(ValkeySidStore)` | OIDC `sid` → local session mapping is in-process by default. Sessions remain valid; only the `sid`-keyed lookup is lost, so a back-channel logout that arrives before re-login, or at another instance, is answered `200` and ends nothing (`back_channel_logout_unmatched` counts it). The session still expires on its TTL. A Valkey store keeps the mapping where every instance reads it. |
| In-flight HTTP request being served | Yes (via `with_graceful_shutdown`) | Axum waits for active connections to close before returning from `serve`. |
| In-flight `cleanup_expired` query | Aborted | The next scheduled cleanup picks up the slack. |
| In-flight `refresh_jwks` HTTP call | Aborted | The next request triggers a fresh fetch on demand. |
| Session ends an OAuth login owes | Yes with `drain_owed_ends`; through a crash only with `with_sid_store(ValkeySidStore)` | A displaced session's end runs on its own task. `drain_owed_ends` waits for it. One cut off is done by a login after the restart, once the store's record of it is five minutes old; the in-process `sid_map` loses the record with the process. |

### Background tasks after `serve` returns

`with_graceful_shutdown` drains in-flight HTTP requests only. The cleanup and JWKS tasks are independent of the server and run until they are aborted or the runtime is dropped. Abort and await them so shutdown runs in a known order.

## Monitoring and alerting

### Recommended SLOs and alert rules

Starting points for a single-region deployment of thousands to a few million users; tune them to your traffic. Alert on ratios and rates, not absolute counts, so a threshold holds as traffic grows.

#### Critical (page on-call)

| Signal | Threshold | Why it matters |
|--------|-----------|----------------|
| `auth_failure / (auth_success + auth_failure)` | `> 50%` for 5 min | Either a brute-force campaign is in progress or the IdP is down. Either way, real users are locked out. |
| `account_locked` rate | `> 10 / minute` for 5 min | Sustained password-spray; tens of accounts being locked per minute is well above any realistic legitimate spike. |
| `session_binding_mismatch` rate | `> 1 / minute` per tenant for 5 min | Either a stolen session cookie is being replayed across user agents, or a buggy client is rotating UAs mid-session. Investigate immediately. |
| Health check returns `Unhealthy` | for 2 consecutive checks | Session store / database is unreachable; users cannot log in. |
| `JWKS RwLock was poisoned` log | any occurrence | A panic happened while holding the JWKS lock; OAuth verification may be silently degraded. |

#### Warning (alert in chat / ticket queue)

| Signal | Threshold | Why it matters |
|--------|-----------|----------------|
| `factor_failure / factor_attempt` (per factor kind) | `> 30%` for 15 min | Targeted factor probe (e.g. TOTP guessing) or a regression in the factor verification code. |
| `rate_limit_rejected / (rate_limit_allowed + rate_limit_rejected)` | `> 5%` for 10 min | Either the rate limit is mis-tuned for legitimate traffic or an attacker is sustained-firing requests. |
| `sid_map_evicted` counter (`SessionMetrics`) | `> 1 / minute` | A day of federated logins and the older federated sessions in use on one instance exceed the configured `sid_map` cap (default 10 000, `DEFAULT_SID_MAP_CAPACITY`); back-channel logout precision degrades (some `sid` lookups will miss). Raise via `AuthnServiceBuilder::with_sid_map_capacity(N)` when the service is built. |
| `encryption_key_fallback` and `fingerprint_key_fallback` counters (`RotationMetrics`) | persists `> 7 days` after rotation | Long-lived sessions are still on the old key. The next rotation will invalidate them; communicate the cutover. |
| `account_locked` rate | `> 1 / minute` for 5 min | Background brute force or aggressive credential stuffing. Below paging threshold but worth watching. |
| `session custom data exceeds size limit` log | any occurrence | Application is writing too much to the session; investigate before users hit it in production. |

#### Info (dashboard only, no alert)

`auth_attempt`, `auth_success`, `factor_attempt`, `factor_success`, `session_created`, `session_invalidated`, `rate_limit_allowed`: for trend dashboards, capacity planning, and as denominators of the ratios above.

### Computing rates from counters

The metric traits expose counters; alerts live in your monitoring system. In Prometheus terms:

```promql
# Auth failure rate over 5 minutes
rate(axess_auth_failure_total[5m])
  / (rate(axess_auth_success_total[5m]) + rate(axess_auth_failure_total[5m]))
> 0.5
```

Implement the metric traits of [`axess::metrics`](https://docs.rs/axess) against your metrics client, wire them with `MetricSinks`, and name the counters `axess_<name>_total` so the queries above apply.

### Key log messages

| Message | Severity | Action |
|---------|----------|--------|
| `"session decrypted with previous (rotated) key"` | Debug | Key rotation in progress; off at the default `info` level, so watch the `encryption_key_fallback` counter, which carries the rate, until it stops |
| `"JWKS RwLock was poisoned"` | Warn | Investigate what panicked while holding the lock |
| `"sid_map capacity reached"` | Warn | Many OAuth logins; the `sid_map_evicted` counter carries the rate; consider increasing capacity |
| `"session custom data exceeds size limit"` | Warn | Application is writing too much to session |
| `"login rejected by tenant IP policy"` | Warn | Legitimate user from blocked IP, or attack |

## Emergency procedures

### Force-logout all users

One user, through the session registry:

```rust,ignore
registry.invalidate_user(&user_id).await?;
```

Every user: truncate the sessions table, or delete the session keys in Valkey. `cleanup_expired` removes expired sessions only.

### Encryption key compromise

1. Generate a new encryption key.
2. Deploy with the new key only, with no previous key. Every active session ends.
3. Rotate the signing key too if it was held where the encryption key leaked.
4. Review the audit log for session activity during the exposure.
