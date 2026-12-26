# Observability and metrics

What axess reports to an operator: which signals are metrics and which
are events, the metric traits, their names and labels, and how to wire one
exporter to all of them.

Metrics are split into one trait per concern. Each trait has default no-op
methods, and an exporter implements only the concerns it exports. A method
added to one concern does not affect an implementor of another. A signal an
operator would alert on (a CSRF refusal, a duplicate provider registration,
a signing-key fallback, a `sid` map eviction, a fingerprint fallback) has a
counter beside its `tracing` line.

## Where each signal fires

Paths are under `axess-core/src/`; `service/` is `authn/service/`. Each
site is named by the function that reports.

### The authentication, session and request counters

| Method | Trait | Fired from |
|--------|-------|------------|
| `auth_attempt` | `AuthFlowMetrics` | `service/login.rs` (`begin_login`) |
| `auth_success` | `AuthFlowMetrics` | `service/account.rs` (`complete_factor_step`) |
| `auth_failure` | `AuthFlowMetrics` | `service/login.rs` (`begin_login`, `find_loginnable_user`, `select_first_factor`, `reject_pre_user`), `service/fido2_service/discoverable.rs` (`refuse_cross_tenant`) |
| `account_locked` | `AuthFlowMetrics` | `service/login.rs` (`find_loginnable_user`), `service/account.rs` (`recheck_status_after_register`), `service/factor_pipeline.rs` (`enforce_account_status`, `record_factor_failure_after`), `service/factor_pipeline/reserve.rs` (`reserve_guess`), `service/fido2_service/enrolment_gate.rs` (`refuse_inactive_account`), `service/fido2_service/discoverable.rs` (`admit_discoverable_login`), `service/oauth_service/login/complete/register.rs` (`refuse_unless_active`) |
| `factor_attempt` | `FactorMetrics` | `service/login/local_factor.rs` (`verify_local_factor`), `service/ldap_service.rs` (`verify_ldap_factor`) |
| `factor_success` | `FactorMetrics` | `service/login/local_factor.rs` (`verify_local_factor`), `service/ldap_service.rs` (`ldap_bind_succeeded`) |
| `factor_failure` | `FactorMetrics` | `service/factor_pipeline.rs` (`record_factor_failure_after`), `service/ldap_service.rs` (`ldap_unavailable`) |
| `factor_counter_store_outage` | `FactorMetrics` | `service/factor_pipeline.rs` (`derived_lockout`, `record_factor_failure_after`), `service/factor_pipeline/reserve.rs` (`reserve_guess`), `service/factor_pipeline/throttle.rs` (`throttle_for`, `record_throttled_guess`) |
| `attempt_throttled` | `FactorMetrics` | `service/factor_pipeline.rs` (`enforce_account_status`) |
| `recovery_codes_under_previous_pepper` | `FactorMetrics` | `service/login/local_factor.rs` (`verify_local_factor`) |
| `session_created` | `SessionMetrics` | `session/layer/lifecycle/finalize.rs` (`finalize_session`) |
| `session_row_refused` | `SessionMetrics` | `session/layer/lifecycle/load.rs` (`load_stored_session`) |
| `session_row_too_large` | `SessionMetrics` | `session/layer/lost_write.rs` (`note_row_too_large`) |
| `session_invalidated` | `SessionMetrics` | `session/layer/lifecycle/registry.rs` (`make_room`), `service/login/logout.rs` (`logout`) |
| `session_binding_mismatch` | `SessionMetrics` | `session/layer/lifecycle.rs` (`check_binding`) |
| `rate_limit_allowed` | `RequestGuardMetrics` | `middleware/ratelimit/limiter.rs` (the limiter's draw) |
| `rate_limit_rejected` | `RequestGuardMetrics` | `middleware/ratelimit/limiter.rs` (the limiter's draw) |
| `authz_cache_hit`, `_miss`, `_eviction`, `_invalidation` and the four batched forms | `AuthzCacheMetrics` | `authz/cache/entity_cache.rs` (`flush_metrics`) |
| `authz_policy_reloaded`, `authz_policy_reload_refused` | `AuthzCacheMetrics` | `authz/reload.rs` (`run`, `count_refused`) |
| `provider_reloaded(ProviderCategory)`, `provider_removed(ProviderCategory)`, `provider_reload_refused(ProviderCategory)` | `ProviderRegistryMetrics` | `authn/service/provider_reload/install.rs` (`settle`) |
| `fido2_rp_id_changed` | `ProviderRegistryMetrics` | `authn/service/provider_reload/install.rs` (`note_id_change`) |
| `audit_store_outage` | `AuditMetrics` | `authn/service.rs` (`audit_outcome_at`), `authn/service/provider_reload/audited.rs` (`row_in_time`) |
| `audit_event_shed` | `AuditMetrics` | `authn/service.rs` (`audit_outcome_at`) |

### Log lines with a counter beside them

| Line | Logged in | What it counts | Counter |
|------|-----------|----------------|---------|
| `csrf: no session id on a state-changing request` (field `route`: the matched route template, `-` when none matched) | `middleware/csrf/presented.rs` (`validate_state_changing`) | CSRF refusal, no session | `csrf_rejected(NoSession)` |
| `csrf: Origin/Referer validation failed` (field `route`: the matched route template, `-` when none matched) | `middleware/csrf/presented.rs` (`validate_state_changing`) | CSRF refusal, origin | `csrf_rejected(OriginMismatch)` |
| `csrf: request rejected during token extraction` | `middleware/csrf/presented.rs` (`validate_state_changing`) | CSRF refusal, unreadable | `csrf_rejected(TokenUnreadable)` |
| `csrf: token validation failed` (field `route`: the matched route template, `-` when none matched) | `middleware/csrf/presented.rs` (`validate_state_changing`) | CSRF refusal, bad token | `csrf_rejected(TokenInvalid)` |
| `csrf: WebSocket upgrade refused` (field `route`: the matched route template, `-` when none matched) | `middleware/csrf.rs` (the CSRF step's `call`) | CSRF refusal, upgrade | `csrf_rejected(WebSocketOrigin)` |
| `session: WebSocket upgrade refused` (field `route`: the matched route template, `-` when none matched) | `session/layer/service.rs` (`websocket_admitted`) | the same refusal, made by the session layer | `csrf_rejected(WebSocketOrigin)` |
| `oauth: replacing existing provider registration` | `federation/oauth.rs` (`OAuthRegistrySlot::add`) | duplicate registration | `provider_duplicate_registration`, counted when the service is built (`report_duplicate_providers`) |
| `session decryption failed with current key; trying previous key` | `session/crypto.rs` (`open_direct`) | rotation fallback | `encryption_key_fallback` |
| `blob opened with the previous (rotated) key` | `session/crypto/bound.rs` (`open_subkeyed`) | rotation fallback | `encryption_key_fallback` |
| `session fingerprint verified with previous (rotated) signing key` | `session/layer/lifecycle.rs` (`check_binding`) | fingerprint fallback | `fingerprint_key_fallback` |
| `binding an authenticated session that stored no fingerprint` | `session/layer/lifecycle.rs` (`check_binding`) | fingerprint backfill | `session_fingerprint_backfilled` |
| `sid_map capacity reached; dropped oldest mapping` | `service/oauth_service/login/complete.rs` (`evict_for_capacity`) | capacity eviction | `sid_map_evicted(count)` |
| `a stored session below the current schema version was not served` (`warn`; fields `session`, `version`, `current`) | `session/layer/lifecycle/load.rs` (`load_stored_session`) | a stored row below `SESSION_DATA_VERSION`, refused | `session_row_refused`; alert on any count above zero after the upgrade window: something beside the library writes rows to the session store |
| `the session store refused a session for its size, which the limits of the session layer should have kept from it` (`error`; fields `size`, `max`) | `session/layer/lost_write.rs` (`note_row_too_large`) | a session not stored because its row is larger than the store takes | `session_row_too_large` |

These stay events only, with no counter: the prune of the `sid` map
(routine housekeeping), the stale re-seal failures of the stores (the
store error already surfaces as a request error), and build-time
configuration warnings such as `CsrfConfig::secure(false)`.

So do the lines about a stored row that cannot be read. Each names the row
and carries the reason in `error`:

| Line | Logged in | What it says |
|------|-----------|--------------|
| `session store load failed; falling back to empty session` (`warn`; field `session`, the first eight characters of the session's key) | `session/layer/lifecycle/load.rs` (`load_stored_session`) | the store refused the session, or did not answer, and the request ran as a guest's; when it did not answer, the gates answer 503 and not as signed out |
| `a device of a user cannot be read and is left out of the user's devices` (`warn`; fields `tenant_id`, `device_id`; on Valkey `cannot be decoded`, with `tenant` and `device`) | the device stores' `find_for_user` and `find_active_for_user` | the list is short of this device |
| `a device of the request cannot be read and is passed over` (`warn`; fields `tenant_id`, `device_id`) | `device/lifecycle/proof.rs` (`resolve_or_keep`) | the request is judged by the other devices it presents |
| `a request proof was refused: the device's row cannot be read` (`warn`; fields `tenant_id`, `device_id`) | `device_key/service/request.rs` (`prove_request`) | the request is judged without its proof, so a session bound to the device is not served; counted with the refused proofs |
| `the row of a device at the key paths cannot be read` (`warn`; fields `tenant_id`, `device_id`) | `device_key/erased.rs` (`erase`) | the browser is told that its registration has ended |
| `a device of a refresh family cannot be decoded; it is named by the index alone` (`warn`; fields `tenant`, `device`) | `device/storage/valkey/read.rs` | the family's cascade tries to revoke it all the same |

And the lines of a store's `reseal_earlier_rows`:

| Line | What it says |
|------|--------------|
| `rows in an earlier form re-sealed in the current one` (`info`; fields `store`, `resealed`, `current`, `changed`, `legacy`, `refused`, `skipped`) | a run has ended; it is the last one when `resealed`, `changed` and `refused` are zero, and a previous key can go when `legacy` is zero too |
| `a stored session could not be read and was not re-sealed` (`warn`; field `session_id`, the first eight characters of the session's key) | the row is counted as `refused` |
| `a stored device could not be read and was not re-sealed` (`warn`; fields `tenant_id`, `device_id`) | the row is counted as `refused` |

### Implementors in the tree

| Implementor | File | Notes |
|-------------|------|-------|
| `NoopMetrics` | `axess-core/src/metrics.rs` | implements every concern |
| the sqlite example newtype handle | `examples/sqlite/src/web/app.rs` | atomic counters behind `/metrics`; the only exporter in the examples (no Prometheus or OpenTelemetry adapter is carried) |
| `FactorCounts` | `axess-core/tests/authn_flow.rs` | test recorder |
| `FailureCount` | `axess-core/tests/fido2_login.rs` | test recorder |
| `BatchMetrics`, `PerEvent` | `axess-core/src/authz/cache/entity_cache/tests.rs` | test recorders |
| `CountingMetrics` | `axess-core/src/session/layer/lifecycle/helper_tests.rs` | test recorder |

Without a `with_metrics` call a component uses `MetricSinks::noop()` and
counts nothing (see [Wiring one exporter](#wiring-one-exporter)).

## The traits

| Trait | Concern | Fed by |
|-------|---------|--------|
| `AuthFlowMetrics` | logins and lockouts | `AuthnService` |
| `FactorMetrics` | factor verification, throttle, lockout counter store, recovery-code pepper, stored password hashes the deployment does not verify | `AuthnService` |
| `SessionMetrics` | session lifecycle, binding, the `sid` map, the device cascade of a refresh-token compromise | `AuthnService`, `Sessions` |
| `RotationMetrics` | use of a previous key during a rotation window; SVID and bundle rotation from a SPIRE agent | `SessionCrypto`, `Sessions`, `SpireClient` |
| `ProviderRegistryMetrics` | duplicate provider registrations; provider reloads, removals and refusals | `AuthnService` |
| `RequestGuardMetrics` | rate limiting and CSRF | `RateLimitConfig`, `CsrfConfig` |
| `AuthzCacheMetrics` | entity-cache hits, misses, evictions; policy reloads and refusals | `EntityCache::flush_metrics`, `AuthzStore::reload_policies` |
| `AuditMetrics` | audit store outage, audit shedding | `AuthnService` |
| `DeviceKeyMetrics` | device-key offers, registrations and proofs; request proofs; requests of a bound session that arrived without a proof and ran as a guest; unbound sessions `Require` ended | `DeviceKeyService` (`with_metrics`), and the `Sessions` it is given to |

Every method has a default empty body, so an implementor still compiles
when a later release adds a method. `NoopMetrics` implements every trait.

What to alert on:

| Method | Trait | Alert on |
|--------|-------|----------|
| `csrf_rejected(CsrfRefusal)` | `RequestGuardMetrics` | a rise in `token_invalid` after a deploy, any `no_session` (a mis-ordered layer stack) |
| `provider_duplicate_registration` | `ProviderRegistryMetrics` | any count: a provider was silently replaced |
| `encryption_key_fallback` | `RotationMetrics` | a rate that does not fall to zero after a rotation: the previous key is still needed |
| `fingerprint_key_fallback` | `RotationMetrics` | same, for the fingerprint signing key |
| `session_fingerprint_backfilled` | `SessionMetrics` | a rate that does not fall after binding was turned on |
| `sid_map_evicted(count)` | `SessionMetrics` | any steady count: the `sid` map capacity is too small |
| `sid_map_count_failed` | `SessionMetrics` | a steady count: the `sid` store cannot count its mappings, so logins skip the capacity check and the map is not held to its capacity |
| `device_cascade_shortfall(left_live)` | `SessionMetrics` | any count: a refresh-token compromise cascade left devices, or their refresh tokens, live |
| `password_hash_unusable` | `FactorMetrics` | any count: an account's stored password hash is not one the deployment verifies (another algorithm or version, unparseable, or an Argon2id version 19 cost not named), so the user cannot sign in with that password until the password is reset or, for an Argon2id version 19 hash, its cost is named |
| `session_row_refused` | `SessionMetrics` | any count above zero after the upgrade window: sessions of the earlier release are signed out once at the upgrade, so a row below the current schema version after that was written by something beside the library |
| `session_row_too_large` | `SessionMetrics` | any count: a session was not stored though the limits hold, so a name of the application's own is longer than the library counts with, the row was stored under a higher `with_max_payload`, or the store takes less than its `max_row_bytes` says |
| `back_channel_logout_unmatched` | `SessionMetrics` | a steady rate: logout tokens reach an instance that cannot find the session (instances that do not share a `sid` store), or arrive for sessions that already ended |
| `provider_reloaded(category)` | `ProviderRegistryMetrics` | a reload nobody ordered; compare the count across instances after one |
| `provider_removed(category)` | `ProviderRegistryMetrics` | a removal nobody ordered: a tenant lost its IdP |
| `provider_reload_refused(category)` | `ProviderRegistryMetrics` | any count: a provider that does not work was published and the previous one stays in force |
| `fido2_rp_id_changed` | `ProviderRegistryMetrics` | any count: an acknowledged reload changed the relying-party id and the passkeys under the old id stopped verifying |
| `authz_policy_reloaded` | `AuthzCacheMetrics` | a reload nobody ordered; compare the count across instances after one |
| `authz_policy_reload_refused` | `AuthzCacheMetrics` | any count: a bad policy set was published and the previous one stays in force |
| `workload_credential_rotated(kind)` | `RotationMetrics` | a rate of zero over an SVID's lifetime: the SPIRE agent is not rotating |
| `workload_credential_refresh_failed(kind)` | `RotationMetrics` | a rate that does not fall back to zero: the next expiry will not be met |
| `workload_credential_expired(kind)` | `RotationMetrics` | any count: the workload's SVID ran out with no replacement, a bundle set went stale and its peers are refused, or the SPIRE agent withdrew what it had issued |
| `workload_credential_withdrawal_deferred(kind)` | `RotationMetrics` | any count: the SPIRE agent refused the workload and a source serves what it held under the withdrawal grace |
| `workload_bundle_skipped(kind)` | `RotationMetrics` | any count: a federated trust domain's bundle did not read and its peers cannot be verified |

The policy reload counters sit on `AuthzCacheMetrics`, because the
`AuthzStore` that reloads also owns the cache the reload invalidates.
`AuthzStore::with_metrics` takes a `MetricSinks` and reads only that sink.

The workload counters sit on `RotationMetrics`.
`SpireClientBuilder::with_metrics` takes a `MetricSinks` and reads only
that sink. The SPIFFE ID, the expiry and the error are in the
`axess::workload::spire` event and in the `WorkloadApiEvent` a
`WorkloadApiListener` receives.

Each label is a closed enum with `as_str()`, which returns the snake_case
label value:

| Enum | Variants | Carried by |
|------|----------|------------|
| `WorkloadCredentialKind` | `X509Svid`, `JwtSvid`, `X509Bundles`, `JwtBundles` | the workload counters |
| `ProviderCategory` | `OAuth`, `Fido2`, `Ldap` | the provider counters |
| `CsrfRefusal` | `NoSession`, `OriginMismatch`, `WebSocketOrigin`, `TokenUnreadable`, `TokenInvalid` | `csrf_rejected` |

## Metric or event

A **metric** is a numeric aggregation an operator alerts on or graphs: a
count of something that happened, with no per-occurrence detail. An
**event** is one observation with structured fields: a `tracing` line, or an
`AuthEvent` in the audit trail.

The rule:

1. Anything an operator would count gets a metric. If a runbook says "watch
   the log for X" or "alert when X appears more than N times", X is a
   metric. The log line is not removed when it carries fields an operator
   reads while investigating (the issuer of a dropped `sid`, the provider
   name of a duplicate); it is demoted to the event that explains the
   counter.
2. A metric carries no identity. User ids, session ids, IPs and provider
   names do not go on a counter; they go on the event, where they can be
   redacted, sampled and retained under the audit rules.
3. The audit trail is not a metric source. It is complete and durable; a
   counter is lossy and cheap. A login failure has both.
4. A signal that is configuration, not behaviour (`CsrfConfig::secure(false)`),
   is a build-time event and has no metric.

## Naming

Exporters should use one prefix and one shape, so dashboards written for one
adopter read on another:

- the prefix is `axess_`, then the concern, then what was counted:
  `axess_auth_attempts_total`, `axess_csrf_rejected_total`;
- snake_case throughout, counters end in `_total`, durations in `_seconds`,
  sizes in `_bytes`, anything else is a bare noun;
- the metric name follows the method name: `auth_attempt` becomes
  `axess_auth_attempts_total`, `sid_map_evicted(count)` adds `count` to
  `axess_sid_map_evicted_total`.

The traits do not enforce the names (an exporter owns its registry), and the
sqlite example prints the scheme at `/metrics`.

## Labels

A label multiplies a series by the number of its values, so a label must be a
bounded set the library defines:

- allowed: a closed enum the trait passes (`CsrfRefusal::as_str()`), the
  factor kind (`FactorKind::as_str()`, a closed set) where a method gains it;
- not allowed on a counter: user id, session id, IP address, provider name,
  path, and **tenant** unless the deployment's tenant count is small and
  known. An unbounded tenant label grows with sign-ups, and a caller who
  can create tenants controls the size of the time-series database. For a
  breakdown by tenant, use the audit pipeline, which is built for
  unbounded keys;
- a per-method argument is added only when its type is a closed enum.

The methods take `&self` and no context. An exporter that wants a label
the method does not carry can read it from the surrounding span; the
library never supplies an unbounded label.

## Wiring one exporter

`MetricSinks` holds one sink per concern. Every component that reports takes
it through `with_metrics`, and reads only the concerns it feeds.

```rust
use axess::authn::AuthnService;
use axess::csrf::CsrfConfig;
use axess::session::SessionCrypto;
use axess::{MemorySessionRegistry, MetricSinks, RateLimitConfig, RateLimiter};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
# use axess::prelude::*;
# use axess::testing::{test_edge, test_key, test_signing_key};
# use axess::{AuthStack, MemorySessionStore, SessionPrincipals};
# use axess_check_book::setup::sessions::{AppState, Browser, PROXY, backend, routes};
# use axum::{body::Body, http::Request};

/// Counts what this deployment exports; every other concern keeps its no-op
/// methods.
#[derive(Default)]
struct Exporter {
    auth_attempts: AtomicU64,
    rate_limited: AtomicU64,
    csrf_rejected: AtomicU64,
    old_key_used: AtomicU64,
}

impl axess::AuthFlowMetrics for Exporter {
    fn auth_attempt(&self) {
        self.auth_attempts.fetch_add(1, Ordering::Relaxed);
    }
}
impl axess::RequestGuardMetrics for Exporter {
    fn rate_limit_rejected(&self) {
        self.rate_limited.fetch_add(1, Ordering::Relaxed);
    }
    fn csrf_rejected(&self, _: axess::CsrfRefusal) {
        self.csrf_rejected.fetch_add(1, Ordering::Relaxed);
    }
}
impl axess::RotationMetrics for Exporter {
    fn encryption_key_fallback(&self) {
        self.old_key_used.fetch_add(1, Ordering::Relaxed);
    }
}
impl axess::FactorMetrics for Exporter {}
impl axess::SessionMetrics for Exporter {}
impl axess::ProviderRegistryMetrics for Exporter {}
impl axess::AuthzCacheMetrics for Exporter {}
impl axess::AuditMetrics for Exporter {}
impl axess::DeviceKeyMetrics for Exporter {}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (identity, store) = (backend(), MemorySessionStore::new());
# let factors = identity.clone();
# let (signing_key, csrf_key) = (test_signing_key(1), [2; 32]);
# let (key, old_key) = (test_key(3), test_key(4));
let exporter = Arc::new(Exporter::default());       // implements all nine traits
let sinks = MetricSinks::all(exporter.clone());

let authn = AuthnService::builder(identity, factors)
    .with_registry(MemorySessionRegistry::new())
    .with_metrics(sinks.clone())
    .build();
let sessions = authn.sessions(store, signing_key)?
    .with_metrics(sinks.clone());
let two_a_minute = RateLimitConfig::builder().max_requests(2).window(Duration::from_secs(60)).build();
let limits = RateLimiter::by_client_address(two_a_minute.with_metrics(sinks.clone()));
let csrf = CsrfConfig::new(csrf_key).with_metrics(sinks.clone());
let crypto = SessionCrypto::new(key).with_metrics(sinks.rotation());
# let stack = AuthStack::new(AppState { authn: Arc::new(authn) }, test_edge());
# let app = stack
#     .guarded(routes().gate_routes(limits))
#     .csrf(csrf)
#     .sessions(sessions, SessionPrincipals::session())?;
# let mut browser = Browser::new(stack.edge(app).serve().into_test_router(PROXY));
# assert_eq!(browser.get("/sign-in").await?, "signed in");
# assert_eq!(browser.get("/whoami").await?, "alice");
# assert_eq!(browser.get("/whoami").await?, "", "the third request of the minute");
# let forged = Request::post("/sign-in").body(Body::empty())?;
# assert_eq!(browser.send(forged).await?.status(), 403);
# let sealed = SessionCrypto::new(old_key.clone()).encrypt_with_aad(b"row", b"session")?;
# crypto.with_previous_key(old_key).decrypt_with_aad(b"row", &sealed)?;
# let counted = [
#     &exporter.auth_attempts, &exporter.rate_limited, &exporter.csrf_rejected, &exporter.old_key_used,
# ];
# assert_eq!(counted.map(|counter| counter.load(Ordering::Relaxed)), [1, 1, 1, 1]);
# Ok(())
# }
```

An exporter for part of the surface wires part, and implements only the
traits of that part:

```rust
use axess::{AuthFlowMetrics, MetricSinks, RequestGuardMetrics};
# use std::sync::Arc;
# struct Exporter;
# impl AuthFlowMetrics for Exporter {}
# impl RequestGuardMetrics for Exporter {}
# let exporter = Arc::new(Exporter);
# let held = exporter.clone();

let sinks = MetricSinks::noop()
    .with_auth_flow(exporter.clone())
    .with_request_guard(exporter);
# assert_eq!(Arc::strong_count(&held), 3, "held here and by two sinks");
# drop(sinks);
# assert_eq!(Arc::strong_count(&held), 1);
```

`SessionCrypto` is built before the layers and shared with the stores, so it
takes the rotation sink directly.

`AxessMetrics` is the bound for `MetricSinks::all`: any type that implements
all nine traits has it, with no impl to write. A type that implements the
other eight adds an empty `impl DeviceKeyMetrics for Exporter {}`, or counts
what device keys report.
The device-key counters are `key_offered`, `key_registered`,
`key_registration_refused`, `key_proof_accepted`, `key_proof_challenged`,
`key_proof_refused`, `request_proof_accepted`, `request_proof_refused`,
`unbound_request_proof_refused`, `request_proof_unanswered`,
`bound_session_unproven`, `bound_session_refresh_skipped` and
`unbound_session_ended`. `key_offered` counts once per offer, and an offer
is made once per factor verification. `request_proof_unanswered` counts a
request proof that could not be judged because the device store or the
replay store did not answer; it is counted apart from the refusals.
`bound_session_refresh_skipped` counts, beside `bound_session_unproven` and
never in its place, the requests whose browser says why it sent no proof:
`unreachable` or `server_error` is an outage of the refresh path that signs
users out, and `quota_exceeded` a proof lifetime too short for the browser.
The reason is the caller's claim, so alert on `bound_session_unproven` and
read this one for the cause. Neither counts a request on the two key paths: a
browser refreshes once its proof has run out, so a refresh without a proof is
the healthy case, and `key_proof_challenged`, `key_proof_accepted` and
`key_proof_refused` say how it went.
`DeviceKeyService::with_metrics` gives the key service the sinks, and the key
service also counts what the session layer does with key-bound sessions.

## Failure modes

- The call is on the request path, so an exporter must not panic or
  block. The traits are synchronous: an exporter that does I/O queues the
  increment.
- A concern wired to nothing: the no-op sink. There is no state in which a
  component lacks a sink, so no call site checks for one.
- Duplicate registrations are reported when the service is built, once per
  duplicate, because the sinks may be attached after the providers. In a
  debug build, building the service then panics.
