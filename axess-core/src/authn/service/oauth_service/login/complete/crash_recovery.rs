//! A session end a login owes survives the death of the process that owed
//! it: the `sid` store keeps it until the end is done, and a login on the
//! restarted service ends it.
//!
//! Each test runs two processes in turn, each a runtime of its own over the
//! same `sid` store and session registry, which stand for the shared stores
//! a restart keeps. The first process stops in the middle of a drain of the
//! ends it owes, and dies (its runtime is dropped, and with it every task it
//! ran) while the end of a displaced session is in flight.

use super::super::helpers::compute_claim_lock;
use crate::authn::service::AuthnService;
use crate::federation::sid_store::SidStore;
use crate::session::id::SessionKey;
use crate::session::{MemorySessionRegistry, store::SessionRegistry};
use crate::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use crate::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    tenant_record_at, test_session, user_record_at,
};
use axess_clock::testing::MockClock;
use axess_factors::oauth::{OAuthClaims, types::keys as oauth_keys};
use axess_testing::stall::Gate;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

type Service = AuthnService<MockIdentityStore, MockFactorStore>;

fn user() -> crate::authn::types::User {
    user_record_at("u1", "t1", MockClock::reference_time())
}

fn service(registry: RegistryDouble, store: Arc<dyn SidStore>, clock: &MockClock) -> Service {
    let identity = MockIdentityStore::new()
        .with_tenant(tenant_record_at("t1", MockClock::reference_time()))
        .with_user(user());
    AuthnService::builder(identity, MockFactorStore::new())
        .with_registry(registry)
        .with_clock(clock.clone())
        .with_sid_store(store)
        .build()
}

async fn login(svc: &Service, sid: &str) -> SessionKey {
    let claims = OAuthClaims {
        provider: "test".into(),
        subject: "external-sub".into(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: Some(sid.to_string()),
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    };
    let session = test_session();
    let lock = compute_claim_lock("test", &claims.subject, &session).await;
    session
        .set_custom(oauth_keys::CLAIM_LOCK, serde_json::Value::String(lock))
        .await;
    svc.with_audit_context(crate::authn::RequestAudit::for_test(
        crate::authn::event::AuditContext::default(),
    ))
    .complete_oauth_login(&user(), &claims, &session)
    .await
    .expect("login");
    session.session_key().await
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

/// The first process: a login establishes S under `sid-1`, a second login
/// with the same `sid` displaces it, and the process dies while the end of S
/// is in flight. Returns S.
fn first_process<F, Fut>(
    store: F,
    sessions: &MemorySessionRegistry,
    clock: &MockClock,
) -> SessionKey
where
    F: Fn() -> Fut,
    Fut: Future<Output = Arc<dyn SidStore>>,
{
    let gate = Gate::new();
    let parked = gate.clone();
    let registry = RegistryDouble::over(sessions.clone()).before(move |call, _| {
        let parked = parked.clone();
        async move {
            if call.op() == RegistryOp::InvalidateSession {
                parked.wait().await;
            }
            Step::Forward
        }
    });
    let rt = runtime();
    let displaced = rt.block_on(async {
        let svc = service(registry, store().await, clock);
        let displaced = login(&svc, "sid-1").await;
        let second = svc.clone();
        drop(tokio::spawn(async move { login(&second, "sid-1").await }));
        gate.until_entered().await;
        // The process is stopped mid-drain: the end of S is still running.
        assert_eq!(svc.drain_owed_ends(Duration::from_millis(50)).await, 1);
        displaced
    });
    drop(rt);
    displaced
}

/// The restarted process: past the time a live login takes to settle what it
/// owes, the next login ends what the dead process owed.
fn second_process<F, Fut>(
    store: F,
    sessions: &MemorySessionRegistry,
    clock: &MockClock,
    displaced: SessionKey,
) where
    F: Fn() -> Fut,
    Fut: Future<Output = Arc<dyn SidStore>>,
{
    clock.advance_secs(3600);
    runtime().block_on(async {
        let user = user();
        assert!(
            sessions.is_valid(&user.id, &displaced).await.unwrap(),
            "the first process died before it ended S"
        );
        let svc = service(RegistryDouble::over(sessions.clone()), store().await, clock);
        login(&svc, "sid-2").await;
        assert!(
            !sessions.is_valid(&user.id, &displaced).await.unwrap(),
            "the end the dead process owed S was forgotten: S stays live, \
             and a logout for sid-1 reaches only the session that displaced it"
        );
    });
}

#[test]
fn an_end_owed_when_the_process_dies_takes_effect_after_the_restart() {
    let map = crate::federation::sid_map::SidMap::new();
    let store = || {
        let map = map.clone();
        async move { Arc::new(map) as Arc<dyn SidStore> }
    };
    let sessions = MemorySessionRegistry::new();
    let clock = MockClock::at_reference();
    let displaced = first_process(store, &sessions, &clock);
    second_process(store, &sessions, &clock, displaced);
}

/// The same against the Valkey store, each process with a client of its own.
#[cfg(feature = "valkey")]
#[test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
fn valkey_an_end_owed_when_the_process_dies_takes_effect_after_the_restart() {
    use crate::federation::valkey_logout::ValkeySidStore;
    use fred::prelude::*;

    let sweep = crate::testing::valkey_sweep::on_node("owed_crash");
    let prefix = sweep.prefix().to_string();
    // Each process connects a client of its own.
    let store = || {
        let prefix = prefix.clone();
        async move {
            let url = crate::testing::valkey_sweep::node_url();
            let client = Client::new(Config::from_url(&url).expect("url"), None, None, None);
            client.init().await.expect("connect");
            Arc::new(
                ValkeySidStore::new(client)
                    .with_prefix(prefix)
                    .expect("a prefix with a tag"),
            ) as Arc<dyn SidStore>
        }
    };
    let sessions = MemorySessionRegistry::new();
    let clock = MockClock::at_reference();
    let displaced = first_process(store, &sessions, &clock);
    second_process(store, &sessions, &clock, displaced);
    drop(sweep);
}
