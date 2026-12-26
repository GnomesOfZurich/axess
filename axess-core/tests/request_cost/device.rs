//! A request of a session bound to a device's key.

use std::sync::Arc;

use axess_clock::Clock;
use axess_clock::testing::MockClock;
use axess_core::authn::ids::TenantId;
use axess_core::device_key::{DeviceKeyConfig, DeviceKeyService};
use axess_core::session::store::MemorySessionStore;
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures::{serve_session_only_with_keys, test_clock, test_tenant, uid};
use axess_core::testing::{AuthSessionTestExt, MockRng, test_signing_key};
use axess_core::{
    AuthSession, DefaultFingerprintExtractor, DeviceLifecycleService, LifecycleDeviceResolver,
    MemoryDeviceStore, TenantSource,
};
use axess_factors::key_proof::testing::SoftwareKey;
use axess_factors::key_proof::{KeyProofShape, ProofTarget, browser_draft as draft};
use axum::Router;
use axum::routing::get;
use tokio::runtime::Runtime;

use crate::client::{Client, ORIGIN, runtime, text};
use crate::count::{Calls, Counted};

async fn bound(session: AuthSession) -> &'static str {
    if session.data().await.key_binding.is_some() {
        "bound"
    } else {
        "unbound"
    }
}

fn app(clock: &MockClock, config: &DeviceKeyConfig) -> (Router, Calls) {
    let devices = MemoryDeviceStore::new();
    let keys = DeviceKeyService::new(devices.clone(), config.clone())
        .expect("the default configuration")
        .with_rng(MockRng::new(77));
    let resolver = LifecycleDeviceResolver::new(
        DefaultFingerprintExtractor::new(Arc::new(|_: &TenantId| [9; 32])),
        DeviceLifecycleService::new(devices),
        clock.clone(),
        TenantSource::Session,
    )
    .with_rng(MockRng::new(78));
    let (store, calls) =
        Counted::new(MemorySessionStore::new().with_clock(Arc::new(clock.clone())));
    let sessions = Sessions::without_registry_insecure(
        store,
        test_signing_key(42),
        UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_rng(MockRng::new(79))
    .with_device_resolver(resolver);
    let now = clock.now();
    let routes = Router::new()
        .route(
            "/login",
            get(move |session: AuthSession| async move {
                session
                    .set_authenticated(uid("u1"), test_tenant().id, now)
                    .await;
                "in"
            }),
        )
        .route("/bound", get(bound));
    (serve_session_only_with_keys(routes, keys, sessions), calls)
}

/// A client whose session is bound to a key it registered.
fn bound_client(runtime: &Runtime, app: &Router, config: &DeviceKeyConfig) -> Client {
    let mut client = Client::default();
    let login = client.request("GET", "/login", &[]);
    client.send(runtime, app, login);
    let first = client.request("GET", "/bound", &[]);
    let answer = client.send(runtime, app, first);
    // `(ES256);path="<path>";challenge="<offer>"`
    let offer = answer
        .headers()
        .get(draft::REGISTRATION_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split('"').nth(3))
        .expect("a keyless device is offered a key")
        .to_owned();
    let proof = SoftwareKey::from_seed([7; 32]).sign(
        KeyProofShape::Browser,
        ProofTarget {
            method: "POST",
            url: &config.registration_url(ORIGIN),
        },
        &offer,
        true,
    );
    let register = client.request(
        "POST",
        config.registration_path(),
        &[(draft::RESPONSE_HEADER, &proof)],
    );
    client.send(runtime, app, register);
    let settled = client.request("GET", "/bound", &[]);
    let answer = client.send(runtime, app, settled);
    assert_eq!(text(runtime, answer), "bound");
    client
}

#[test]
fn a_request_of_a_session_bound_to_a_device_key() {
    let runtime = runtime();
    let clock = test_clock();
    let config = DeviceKeyConfig::new(ORIGIN);
    let (app, calls) = app(&clock, &config);
    let client = bound_client(&runtime, &app, &config);
    calls.take();
    let cost = client.cost(&runtime, &app, "GET", "/bound", &[]);
    assert_eq!(calls.take().1, 0, "nothing to write");
    cost.at_most(
        "a request of a device-bound session, memory store",
        47,
        17_300,
    );
}
