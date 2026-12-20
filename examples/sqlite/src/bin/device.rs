//! End-to-end device-identity wiring example.
//!
//! Demonstrates the assembly recipe documented in
//! `axess_core::device` (see the axess-core docs): one `SqlitePool` shared between
//! `SqliteSessionStore` and `SqliteDeviceStore`, the
//! `DefaultFingerprintExtractor` with a per-tenant pepper, the
//! `CachedDeviceStore` decorator for hot-path latency, the
//! `DeviceLifecycleService` for `ensure_device` / `promote_on_authn`,
//! the `LifecycleDeviceResolver` the session layer drives on every request,
//! and a background task running the three-stage retention sweep.
//! Handlers read the device the session layer resolved from the session.
//!
//! Run with:
//!
//! ```bash
//! cargo run -p axess-example-sqlite --bin device
//! ```
//!
//! Then `curl -v http://localhost:3000/whoami` with a cookie jar
//! (`-c jar -b jar`) to see the device cookie find the same device again,
//! and without one to watch each request create a new device: the device
//! cookie finds a device, never the User-Agent. `GET /devices` lists the
//! devices of the demo user.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axess::authn::{FactorKind, LoginOutcome, TenantId, UserId};
use axess::client_address::TrustedProxies;
use axess::device::{
    CachedDeviceStore, DefaultFingerprintExtractor, DeviceCookieConfig, DeviceLifecycleService,
    DeviceStore, DeviceTrustLevel, LifecycleDeviceResolver, NoopDeviceEventSink, StepUpPolicy,
    TenantPepperResolver, TenantSource, decide_step_up_for_optional, decide_step_up_for_user,
};
use axess::session::SessionCrypto;
use axess::{
    ReadOnlySession, SecureRng, SessionOnly, Sessions, SigningKey, Stacked, SystemClock,
    backends::sqlite::{DeviceStore as SqliteDeviceStore, SessionStore as SqliteSessionStore},
};
use axum::{
    Json, Router,
    extract::Extension,
    http::StatusCode,
    response::{Html, IntoResponse},
    routing::get,
};
use serde_json::json;
use sqlx::sqlite::SqlitePoolOptions;

/// The one tenant and user this demo runs as. Fixed ids rather than
/// generated ones so restarts and log lines line up.
const DEMO_TENANT: TenantId = TenantId::from_bytes([0xd0; 16]);
const DEMO_USER: UserId = UserId::from_bytes([0xd1; 16]);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter("info,axess_core=debug")
        .init();

    // ── 1. shared persistence ────────────────────────────────────────────
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect("sqlite::memory:")
        .await?;

    // Fresh random keys per start (the database is in memory, so nothing
    // outlives the process anyway). The at-rest envelope key shared by the
    // session and device stores and the cookie-signing key are different
    // secrets and must stay different. In production both come from a KMS
    // or vault and are stable across restarts.
    let mut envelope_key = [0u8; 32];
    let mut signing_key = [0u8; 32];
    let mut pepper = [0u8; 32];
    axess::SystemRng.fill_bytes(&mut envelope_key);
    axess::SystemRng.fill_bytes(&mut signing_key);
    axess::SystemRng.fill_bytes(&mut pepper);
    let crypto = SessionCrypto::new(envelope_key);

    // ── 2. session + device stores on the SAME pool ──────────────────────
    let sessions = SqliteSessionStore::new(pool.clone(), crypto.clone());
    let devices = SqliteDeviceStore::new(pool.clone(), crypto.clone());
    sessions.init_schema().await?;
    devices.init_schema().await?;

    // ── 3. cache decorator on the hot path ───────────────────────────────
    let cached_devices = CachedDeviceStore::with_options(
        devices.clone(),
        4096,                    // capacity
        Duration::from_secs(60), // TTL
        Arc::new(SystemClock),
    );

    // ── 4. fingerprint extractor + lifecycle service ─────────────────────
    //
    // Per-tenant HMAC pepper. The pepper must be secret: derived from public
    // values such as the tenant id, it would let anyone who knows a device's
    // attributes recompute its fingerprint. This demo draws one random pepper
    // per start; in production derive a per-tenant secret from a vault or a
    // KDF over a master key, stable across restarts.
    let pepper_resolver: TenantPepperResolver = Arc::new(move |_: &TenantId| pepper);
    let extractor = DefaultFingerprintExtractor::new(pepper_resolver);
    let lifecycle =
        DeviceLifecycleService::new(cached_devices.clone()).with_event_sink(NoopDeviceEventSink);

    // ── 5. resolver, scoped to the single demo tenant ────────────────────
    //
    // An application that signs its users in passes `TenantSource::Session`:
    // the device lives in the tenant the session signed in to. This demo
    // signs nobody in, so its source answers the demo tenant for every
    // request, and every request runs as the demo user: devices are created
    // for a user. A deployment leaves the user hook alone, so a device is
    // created only for the person signed in to the session.
    let demo_tenant = DEMO_TENANT;
    let resolver = LifecycleDeviceResolver::new(
        extractor,
        lifecycle,
        SystemClock,
        TenantSource::from_fn(move |_| Box::pin(async move { Some(demo_tenant) })),
    )
    .with_user_fn(|_| Some(DEMO_USER));
    // The device cookie follows the session cookie: without `Secure` and the
    // `__Host-` prefix only where the demo runs on plain HTTP.
    // `Secure` unless `AXESS_DEV_INSECURE_COOKIES=1` in a debug build.
    let secure = axess_example_dev_env::secure_cookies();
    let resolver = if secure {
        resolver
    } else {
        resolver.with_cookie(DeviceCookieConfig::insecure_for_local_development())
    };

    // ── 6. background sweep task driving the retention ladder ────────────
    //
    // 90-day Trusted-idle / 30-day Seen-idle / 7-day Revoked-grace
    // (default), at a one-minute cadence for the demo. Real deployments
    // typically run sweep every 6–24h.
    let sweep_store = devices.clone();
    let sweep_tenant = demo_tenant;
    // Reuse the same `SystemClock` the resolver was built with so wall-clock
    // reads route through the foundation crate's clock abstraction. In a DST
    // simulation the adopter swaps both call sites for a `MockClock`.
    let sweep_clock = SystemClock;
    // The handle is kept: the loop is served beside the server below.
    let sweep = tokio::spawn(async move {
        use axess::Clock;
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        // A stall makes ticks late; Delay runs one sweep then, not one per
        // missed tick.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match sweep_store.sweep(&sweep_tenant, sweep_clock.now()).await {
                Ok(counts) => tracing::info!(
                    trusted_to_seen = counts.trusted_to_seen,
                    seen_to_revoked = counts.seen_to_revoked,
                    revoked_purged = counts.revoked_purged,
                    skipped = counts.skipped,
                    "device-sweep tick"
                ),
                Err(e) => tracing::warn!(error = %e, "device-sweep tick failed"),
            }
        }
    });

    // ── 7. Axum router ───────────────────────────────────────────────────
    let routes: Router<Stacked<SessionOnly>> = Router::new()
        .route("/", get(index))
        .route("/whoami", get(whoami))
        .route("/devices", get(list_devices))
        .route("/step-up-check", get(step_up_check))
        .layer(Extension(devices.clone()))
        .layer(Extension(demo_tenant));
    // This demo never signs anyone in, so its registry stays empty and the
    // sessions have no session to end or to record the end of; a deployment
    // that does builds them from its authentication service
    // (`AuthnService::sessions`).
    let sessions = Sessions::new(
        sessions,
        SigningKey::try_from(signing_key)?,
        axess::MemorySessionRegistry::new().handle(),
        axess::session::UnrecordedSessionEnds::insecure(),
    )
    .with_secure(secure)
    .with_ttl(Duration::from_secs(3600))
    .with_device_resolver(resolver);

    // The client address is part of the device fingerprint, and the edge
    // of the stack resolves it for every request it serves. This demo
    // trusts no proxy but loopback: the peer address is the client. Every
    // route is a `GET` and nothing writes the session, so the routes stand
    // inside the sessions without a CSRF step, as their assembly's name
    // says.
    let stack = axess::AuthStack::new((), axess::Edge::new(TrustedProxies::loopback_only()));
    let app = stack
        .session_without_csrf(routes)
        .sessions(sessions, axess::SessionPrincipals::session())?;
    let served = stack.edge(app).serve();

    let addr: SocketAddr = "127.0.0.1:3000".parse()?;
    tracing::info!(%addr, "device example listening");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    // The served stack's make service hands the edge the peer address of
    // every connection. Served beside the sweep: a sweep that ends (a panic)
    // stops the process, with the reason, rather than leave the retention
    // ladder unrun.
    axess_example_dev_env::serve_beside(
        axum::serve(listener, served.into_make_service()),
        "device sweep",
        sweep,
    )
    .await?;
    Ok(())
}

/// Browser-friendly landing page. The example exposes JSON endpoints
/// meant for curl; without this, hitting `/` 404s to a blank page.
async fn index() -> Html<&'static str> {
    Html(
        r#"<!doctype html>
<html><head><title>axess device identity</title>
<style>
body{font-family:system-ui,sans-serif;max-width:780px;margin:2em auto;padding:0 1em;color:#222}
code{background:#f4f4f4;padding:.1em .35em;border-radius:3px}
li{margin:.3em 0}
section{margin-bottom:1.6em}
.method{display:inline-block;min-width:3.5em;font-weight:600;color:#0a5}
</style></head><body>
<h1>axess device identity</h1>
<p>End-to-end device-identity wiring demo. Each request is fingerprinted
(<code>DefaultFingerprintExtractor</code>), resolved to a stored device, and
optionally promoted on authentication. Devices accumulate across requests
in an in-memory SQLite store; the background sweep runs every few seconds.</p>

<section>
<h2>How to drive it</h2>
<p>Hit <code>/whoami</code> with a cookie jar and the device cookie finds
the same device again; without one (plain curl, a fresh browser profile)
each request creates a new device. The User-Agent never finds a device.
<code>/devices</code> lists everything the tenant has seen so far.
<code>/step-up-check</code> reports whether the resolved device would
satisfy the sample step-up policy.</p>
</section>

<section>
<h2>GET endpoints</h2>
<ul>
  <li><span class="method">GET</span> <a href="/whoami">/whoami</a>; resolve + summarise this request's device</li>
  <li><span class="method">GET</span> <a href="/devices">/devices</a>; list all devices the demo tenant currently knows</li>
  <li><span class="method">GET</span> <a href="/step-up-check">/step-up-check</a>; would this device pass the step-up policy?</li>
</ul>
</section>

<section>
<h2>Try it with curl</h2>
<pre><code>curl -v -c jar -b jar http://localhost:3000/whoami
curl -v http://localhost:3000/whoami
curl http://localhost:3000/devices | jq .
</code></pre>
</section>

</body></html>"#,
    )
}

/// The device the session layer resolved for this request, as a JSON
/// summary.
async fn whoami(
    session: ReadOnlySession,
    Extension(devices): Extension<SqliteDeviceStore>,
    Extension(tenant): Extension<TenantId>,
) -> impl IntoResponse {
    let Some(device_id) = session.device_id().await else {
        return (
            StatusCode::OK,
            Json(json!({"device": null, "reason": "no device resolved for this request"})),
        );
    };
    let device = match devices.load(&tenant, &device_id).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "device load failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "device load failed"})),
            );
        }
    };
    let payload = match device {
        Some(d) => json!({
            "device_id": d.id,
            "trust_level": trust_str(d.trust_level),
            "first_seen_at": d.first_seen_at,
            "last_seen_at": d.last_seen_at,
            "bindings": d.bindings.len(),
        }),
        None => json!({"device": null, "reason": "resolved id did not load"}),
    };
    (StatusCode::OK, Json(payload))
}

/// List every (non-revoked) device for the demo user in the demo tenant.
async fn list_devices(
    Extension(devices): Extension<SqliteDeviceStore>,
    Extension(tenant): Extension<TenantId>,
) -> impl IntoResponse {
    let demo_user = DEMO_USER;
    match devices.find_active_for_user(&tenant, &demo_user, 100).await {
        Ok(list) => {
            let summary: Vec<_> = list
                .into_iter()
                .map(|d| {
                    json!({
                        "device_id": d.id,
                        "trust_level": trust_str(d.trust_level),
                        "last_seen_at": d.last_seen_at,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!({"devices": summary}))).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "find_active_for_user failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "find_active_for_user failed"})),
            )
                .into_response()
        }
    }
}

/// reference flow: read the device the session layer resolved, apply the
/// default
/// [`StepUpPolicy`], and surface the decision in a shape that mirrors
/// what an application would substitute for a
/// [`LoginOutcome::FactorRequired`] coming back from
/// `AuthnService::begin_login`. When `decide_step_up_for_user` returns
/// `Some(factors)`, the application emits
/// `LoginOutcome::StepUpRequired { device_id, allowed_factors: factors }`
/// instead of the standard `FactorRequired`.
///
/// This route does not perform a real login; it just shows the
/// device → policy → outcome wiring. Drive it with a cookie jar, so
/// each visit finds the same device, to see how the trust level changes
/// as the device moves through `Unknown` → `Seen` over repeated visits.
async fn step_up_check(
    session: ReadOnlySession,
    Extension(devices): Extension<SqliteDeviceStore>,
    Extension(tenant): Extension<TenantId>,
) -> impl IntoResponse {
    let Some(device_id) = session.device_id().await else {
        return unknown_device_outcome("no device resolved for this request");
    };
    let device = match devices.load(&tenant, &device_id).await {
        Ok(Some(d)) => d,
        Ok(None) => return unknown_device_outcome("resolved id did not load"),
        Err(e) => {
            tracing::error!(error = %e, "device load failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "device load failed"})),
            );
        }
    };
    // A revoked device is refused outright: the step-up policy decides what
    // a factor is worth on a device that is trusted to some degree, and a
    // revoked one is not.
    if device.trust_level == DeviceTrustLevel::Revoked {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "outcome": "refused",
                "device_id": device.id,
                "trust_level": trust_str(device.trust_level),
            })),
        );
    }
    let policy = StepUpPolicy::default();
    match decide_step_up_for_user(&device, &DEMO_USER, &policy) {
        Some(allowed_factors) => {
            // This is the substitution the application's login handler
            // would make on top of `begin_login`'s result. Constructed
            // here only so the JSON response carries a typed payload
            // shape adopters can pattern-match against.
            let outcome = LoginOutcome::StepUpRequired {
                device_id: device.id,
                allowed_factors: allowed_factors.clone(),
            };
            let factor_names: Vec<String> = allowed_factors.iter().map(factor_kind_str).collect();
            (
                StatusCode::OK,
                Json(json!({
                    "outcome": "step-up-required",
                    "device_id": device.id,
                    "trust_level": trust_str(device.trust_level),
                    "allowed_factors": factor_names,
                    "outcome_debug": format!("{outcome:?}"),
                })),
            )
        }
        None => (
            StatusCode::OK,
            Json(json!({
                "outcome": "no-step-up",
                "device_id": device.id,
                "trust_level": trust_str(device.trust_level),
            })),
        ),
    }
}

fn factor_kind_str(k: &FactorKind) -> String {
    // FactorKind::as_str() already covers the stable wire tag used in
    // audit logs and metrics; reuse it so this helper does not have
    // to maintain a parallel match arm per variant.
    k.as_str().to_string()
}

fn trust_str(level: DeviceTrustLevel) -> &'static str {
    match level {
        DeviceTrustLevel::Unknown => "unknown",
        DeviceTrustLevel::Seen => "seen",
        DeviceTrustLevel::Trusted => "trusted",
        DeviceTrustLevel::Revoked => "revoked",
    }
}

/// The outcome for a request with no resolved device. A client chooses
/// whether to send the headers a fingerprint needs, so a request without a
/// device is judged as an `Unknown` one, with the policy's `unknown`
/// factors, and not waved through.
fn unknown_device_outcome(reason: &str) -> (StatusCode, Json<serde_json::Value>) {
    let policy = StepUpPolicy::default();
    match decide_step_up_for_optional(None, &DEMO_USER, &policy) {
        Some(allowed_factors) => {
            let factor_names: Vec<String> = allowed_factors.iter().map(factor_kind_str).collect();
            (
                StatusCode::OK,
                Json(json!({
                    "outcome": "step-up-required",
                    "reason": reason,
                    "allowed_factors": factor_names,
                })),
            )
        }
        None => (
            StatusCode::OK,
            Json(json!({"outcome": "no-step-up", "reason": reason})),
        ),
    }
}
