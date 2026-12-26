//! A client built with a reconnect policy sends a call again whose answer was
//! lost with the connection, though the server ran it. Each request of a
//! person comes out as it does when nothing is lost, whichever of its calls
//! ran twice, and so does each write of the stores.

#![cfg(all(
    feature = "testing",
    feature = "valkey",
    feature = "oauth",
    feature = "device"
))]

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU16, Ordering};
use std::time::Duration;

use axess_clock::Clock;
use axess_core::authn::service::AuthnService;
use axess_core::authn::{AuditContext, FederatedProvider, RequestAudit};
use axess_core::device::storage::ValkeyDeviceStore;
use axess_core::device::{Device, DeviceStore, DeviceTrustLevel, FingerprintHash};
use axess_core::federation::replay_log::{LogoutReplayLog, Recorded};
use axess_core::federation::sid_map::RestoreOutcome;
use axess_core::federation::sid_store::SidStore;
use axess_core::federation::valkey_logout::{ValkeyReplayLog, ValkeySidStore};
use axess_core::replay::ValkeyJtiReplayStore;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{SessionRegistry, SessionRegistryAdapter};
use axess_core::session::{SessionId, SessionKey, Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_core::testing::valkey_sweep::{KeySweep, PREFIX_START};
use axess_core::testing::{MockClock, MockRng, test_signing_key};
use axess_core::{Admission, ValkeySessionRegistry, ValkeySessionStore};
use axess_factors::jwt::verifier::JtiReplayStore;
use axess_factors::oauth::OAuthClaims;
use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{Request, header},
    routing::get,
};
use fred::prelude::{Client, ClientLike, Config, ReconnectPolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

fn url() -> String {
    std::env::var("VALKEY_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into())
}

/// A key that is not one byte over and over, which the stores refuse.
fn row_key() -> [u8; 32] {
    std::array::from_fn(|n| u8::try_from(n * 7 + 3).unwrap())
}

/// A relay to the server that loses the answer of one call and the connection
/// with it: the call whose number `cut` counts down to.
#[derive(Clone)]
struct Relay {
    cut: Arc<AtomicI64>,
    lost: Arc<AtomicU16>,
    port: u16,
}

const NEVER: i64 = i64::MAX;

impl Relay {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = Self {
            cut: Arc::new(AtomicI64::new(NEVER)),
            lost: Arc::default(),
            port: listener.local_addr().unwrap().port(),
        };
        let shared = relay.clone();
        let server = url().trim_start_matches("redis://").to_owned();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let there = TcpStream::connect(&server).await.unwrap();
                tokio::spawn(shared.clone().carry(client, there));
            }
        });
        relay
    }

    async fn carry(self, mut client: TcpStream, mut server: TcpStream) {
        let (mut sent, mut answered) = (vec![0; 1 << 16], vec![0; 1 << 16]);
        loop {
            tokio::select! {
                read = client.read(&mut sent) => {
                    let Ok(n @ 1..) = read else { return };
                    let call = String::from_utf8_lossy(&sent[..n]).into_owned();
                    server.write_all(&sent[..n]).await.unwrap();
                    let counts = call.contains(PREFIX_START) && !call.contains("SUBSCRIBE");
                    if counts && self.cut.fetch_sub(1, Ordering::SeqCst) == 0 {
                        let n = server.read(&mut answered).await.unwrap();
                        assert_ne!(answered[0], b'-', "{:?}", &answered[..n]);
                        self.lost.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                }
                read = server.read(&mut answered) => {
                    let Ok(n @ 1..) = read else { return };
                    if client.write_all(&answered[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// Lose the answer of the call after the next `n`.
    fn lose(&self, n: i64) {
        self.lost.store(0, Ordering::SeqCst);
        self.cut.store(n, Ordering::SeqCst);
    }

    /// Lose nothing more, and say whether an answer was lost.
    fn rest(&self) -> bool {
        self.cut.store(NEVER, Ordering::SeqCst);
        self.lost.load(Ordering::SeqCst) == 1
    }

    async fn client(&self) -> Client {
        let config = Config::from_url(&format!("redis://127.0.0.1:{}", self.port)).unwrap();
        let policy = ReconnectPolicy::new_constant(0, 5);
        let client = Client::new(config, None, None, Some(policy));
        client.init().await.expect("connect");
        client
    }
}

fn claims() -> OAuthClaims {
    OAuthClaims {
        provider: Arc::from("idp"),
        subject: "idp-alice".to_owned(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: Some("s1".to_owned()),
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    }
}

struct World {
    app: Router,
    relay: Relay,
    registry: ValkeySessionRegistry,
    clock: MockClock,
    sweep: KeySweep,
}

async fn world(tag: &str) -> World {
    let relay = Relay::start().await;
    let client = relay.client().await;
    let sweep = KeySweep::node(url(), tag).hash_tagged();
    let prefix = sweep.prefix().to_owned();
    let clock = common::test_clock();
    let hour = Duration::from_secs(3600);
    let registry =
        ValkeySessionRegistry::with_options(client.clone(), format!("{prefix}:registry"), hour)
            .await
            .expect("a registry")
            .with_clock(Arc::new(clock.clone()));
    let sids = ValkeySidStore::new(client.clone())
        .with_prefix(format!("{prefix}:logout"))
        .expect("a prefix");
    let rows = ValkeySessionStore::new(client, row_key()).with_prefix(format!("{prefix}:rows"));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"))
        .with_user(common::test_user("u2", "bob"));
    let factors = MockFactorStore::new()
        .with_factor(common::user_scope(), common::password_config("Sample2+"))
        .with_method(&common::uid("u1"), common::password_method());
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_sid_store(Arc::new(sids))
        .allow_plaintext_factor_secrets()
        .build();
    let service =
        Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
    let sessions = Sessions::new(
        rows,
        test_signing_key(61),
        Arc::new(SessionRegistryAdapter(registry.clone())),
        UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_secure(false);
    let time = clock.clone();
    let act = move |Path(what): Path<String>, session: AuthSession| async move {
        let (alice, bob) = (
            common::test_user("u1", "alice"),
            common::test_user("u2", "bob"),
        );
        let done = match what.as_str() {
            "login" => {
                let done = service.login_with_password("alice", "default", "Sample2+", &session);
                done.await.map(drop)
            }
            "provider" => {
                let claims = claims();
                let login = FinishedLogin {
                    claims: &claims,
                    at: clock.now(),
                    issuer: Some("https://idp.example.org"),
                    kind: FederatedProvider::Custom("idp".to_owned()),
                    begun_for: BegunFor::NoTenant,
                };
                leave_finished_login(&session, login).await;
                service
                    .complete_oauth_login(&alice, &claims, &session)
                    .await
            }
            "rotate" => service.rotate_session(&session).await,
            "impersonate" => service.begin_impersonation(&alice, &bob, &session).await,
            "logout" => service.logout(&session).await.map(drop),
            _ => Ok(()),
        };
        let who = session.user_id().await;
        let who = who.map_or("nobody", |id| if id == alice.id { "alice" } else { "bob" });
        match done {
            Ok(()) => format!("done, {who}"),
            Err(error) => format!("refused ({error}), {who}"),
        }
    };
    let routes = Router::new().route("/{what}", get(act));
    World {
        app: common::serve_session_only(routes, sessions),
        relay,
        registry,
        clock: time,
        sweep,
    }
}

impl World {
    async fn open(&self, jar: &mut Option<String>, path: &str) -> String {
        let mut request = Request::get(path);
        if let Some(cookie) = jar.as_deref() {
            request = request.header(header::COOKIE, cookie);
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        if let Some(set) = answer.headers().get(header::SET_COOKIE) {
            let pair = set.to_str().unwrap().split(';').next().unwrap();
            *jar = Some(pair.to_owned());
        }
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await;
        format!("{status} {}", String::from_utf8_lossy(&body.unwrap()))
    }

    /// What `path` comes to with the answer of its call `n` lost: its answer,
    /// who is signed in afterwards, and how many sessions either user has.
    /// `None` when it made fewer calls.
    async fn outcome(&self, path: &str, n: i64) -> (bool, String) {
        for user in ["u1", "u2"] {
            self.registry
                .invalidate_user(&common::uid(user))
                .await
                .unwrap();
        }
        // A login in the second of an ending is one it ended.
        self.clock.advance_secs(1);
        let mut jar = None;
        if path != "/login" && path != "/provider" {
            assert_eq!(self.open(&mut jar, "/login").await, "200 done, alice");
            self.clock.advance_secs(1);
        }
        self.relay.lose(n);
        let request = self.open(&mut jar, path);
        let answer = tokio::time::timeout(Duration::from_secs(20), request)
            .await
            .unwrap_or_else(|_| "no answer".to_owned());
        tokio::time::sleep(Duration::from_millis(30)).await;
        let lost = self.relay.rest();
        let after = self.open(&mut jar, "/who").await;
        let mut held = [0; 2];
        for (held, user) in held.iter_mut().zip(["u1", "u2"]) {
            let sessions = self.registry.active_sessions(&common::uid(user)).await;
            *held = sessions.unwrap().len();
        }
        (lost, format!("{answer}; then {after}; entries {held:?}"))
    }
}

/// Whichever answer of a request is lost, it comes out as without a loss.
async fn every_loss(world: World, path: &str) {
    assert!(world.sweep.prefix().contains(PREFIX_START));
    let (_, whole) = world.outcome(path, NEVER).await;
    assert!(whole.starts_with("200 done"), "{path}: {whole}");
    let mut wrong = Vec::new();
    let mut n = 0;
    loop {
        let (lost, came) = world.outcome(path, n).await;
        if !lost {
            break;
        }
        if came != whole {
            wrong.push(format!("call {n}: {came}"));
        }
        n += 1;
    }
    assert!(n > 1, "{path} makes calls");
    println!("{path}: {n} calls, whole: {whole}");
    assert!(
        wrong.is_empty(),
        "{path}, whole: {whole}\n{}",
        wrong.join("\n")
    );
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_password_login_with_a_call_run_twice() {
    every_loss(world("login").await, "/login").await;
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_provider_login_with_a_call_run_twice() {
    every_loss(world("provider").await, "/provider").await;
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_rotation_with_a_call_run_twice() {
    every_loss(world("rotate").await, "/rotate").await;
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_an_impersonation_with_a_call_run_twice() {
    every_loss(world("impersonate").await, "/impersonate").await;
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_logout_with_a_call_run_twice() {
    every_loss(world("logout").await, "/logout").await;
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_token_whose_record_was_written_twice_is_not_a_replay() {
    let relay = Relay::start().await;
    let sweep = KeySweep::node(url(), "jti").hash_tagged();
    let store =
        ValkeyJtiReplayStore::assuming_noeviction(relay.client().await).with_prefix(sweep.prefix());
    relay.lose(0);
    let minute = Duration::from_secs(60);
    let first = store
        .check_and_record("https://idp.example.org", "j1", minute)
        .await;
    assert!(relay.rest(), "an answer was lost");
    assert!(first.is_ok(), "{first:?}");
    let second = store
        .check_and_record("https://idp.example.org", "j1", minute)
        .await;
    assert!(second.is_err(), "a replay");
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_logout_token_whose_record_was_written_twice_is_new() {
    let relay = Relay::start().await;
    let sweep = KeySweep::node(url(), "logout_jti").hash_tagged();
    let log = ValkeyReplayLog::new(relay.client().await).with_prefix(sweep.prefix());
    relay.lose(0);
    let now = common::test_clock().now();
    let first = log
        .record("https://idp.example.org", "j1", now)
        .await
        .unwrap();
    assert!(relay.rest(), "an answer was lost");
    assert!(matches!(first, Recorded::New), "{first:?}");
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_sid_mapping_written_twice_still_names_what_it_displaced() {
    let relay = Relay::start().await;
    let sweep = KeySweep::node(url(), "sid").hash_tagged();
    let store = ValkeySidStore::new(relay.client().await)
        .with_prefix(sweep.prefix())
        .expect("a prefix");
    let [old, new] = [1, 2].map(|n| SessionKey::of(&SessionId::new(&MockRng::new(n))));
    let key = ("https://idp.example.org".to_owned(), "s1".to_owned());
    let (alice, now) = (common::uid("u1"), common::test_clock().now());
    let insert = |session| store.insert_displacing(key.clone(), "alice", None, alice, session, now);
    assert!(insert(old).await.unwrap().is_none());
    relay.lose(0);
    let displaced = insert(new).await.unwrap();
    assert!(relay.rest(), "an answer was lost");
    assert_eq!(displaced.map(|one| one.session), Some(old));
}

/// The mapping a login took is put back once, though the write ran twice.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_sid_mapping_put_back_twice_is_put_back() {
    let relay = Relay::start().await;
    let sweep = KeySweep::node(url(), "sid_back").hash_tagged();
    let store = ValkeySidStore::new(relay.client().await)
        .with_prefix(sweep.prefix())
        .expect("a prefix");
    let [old, new] = [1, 2].map(|n| SessionKey::of(&SessionId::new(&MockRng::new(n))));
    let (issuer, sid) = ("https://idp.example.org", "s1");
    let key = (issuer.to_owned(), sid.to_owned());
    let (alice, now) = (common::uid("u1"), common::test_clock().now());
    let insert = |session| store.insert_displacing(key.clone(), "alice", None, alice, session, now);
    store
        .register_subject_session(issuer, "alice", Some(sid), None, alice, old)
        .await
        .unwrap();
    insert(old).await.unwrap();
    let displaced = insert(new).await.unwrap().expect("the first login");
    store.remove_session(&new).await.unwrap();
    relay.lose(0);
    let back = store.restore_if_vacant(key.clone(), displaced).await;
    assert!(relay.rest(), "an answer was lost");
    assert_eq!(back.unwrap(), RestoreOutcome::Restored);
    let held = store.get(&key, None).await.unwrap();
    assert_eq!(held.map(|(_, session, _)| session), Some(old));
}

/// The three writes of the registry that say what they ended or moved.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_registry_call_made_twice_answers_as_once() {
    let relay = Relay::start().await;
    let hour = Duration::from_secs(3600);
    let clock = common::test_clock();
    let mut wrong = Vec::new();
    for what in [
        "move",
        "end one",
        "end by a former key",
        "end others",
        "end all",
    ] {
        let sweep = KeySweep::node(url(), "registry").hash_tagged();
        let registry =
            ValkeySessionRegistry::with_options(relay.client().await, sweep.prefix(), hour)
                .await
                .expect("a registry")
                .with_clock(Arc::new(clock.clone()));
        let alice = common::uid("u1");
        let [one, two, three, former] =
            [1, 2, 3, 4].map(|n| SessionKey::of(&SessionId::new(&MockRng::new(n))));
        let mut whole = None;
        for n in [NEVER].into_iter().chain(0..) {
            registry.invalidate_user(&alice).await.unwrap();
            // A registration in the moment of an ending is one it ended.
            clock.advance_secs(1);
            for key in [&one, &two] {
                let admission = Admission::immediate();
                registry.register(&alice, key, admission).await.unwrap();
            }
            if what == "end by a former key" {
                let admission = Admission::immediate();
                registry.register(&alice, &former, admission).await.unwrap();
                let moved = registry.move_session(&alice, &former, &three).await;
                assert_eq!(moved.unwrap(), axess_core::MoveOutcome::Moved);
            }
            // What the calls above left to a task of their own comes first.
            tokio::time::sleep(Duration::from_millis(30)).await;
            relay.lose(n);
            let answer = match what {
                "move" => format!("{:?}", registry.move_session(&alice, &one, &three).await),
                "end by a former key" => {
                    format!("{:?}", registry.invalidate_session(&alice, &former).await)
                }
                "end one" => format!("{:?}", registry.invalidate_session(&alice, &one).await),
                "end others" => {
                    format!(
                        "{:?}",
                        registry.invalidate_other_sessions(&alice, &one).await
                    )
                }
                _ => format!("{:?}", registry.invalidate_user(&alice).await),
            };
            tokio::time::sleep(Duration::from_millis(30)).await;
            let lost = relay.rest();
            if n != NEVER && !lost {
                break;
            }
            let whole = whole.get_or_insert_with(|| answer.clone());
            if answer != *whole {
                wrong.push(format!("{what}, call {n}: {whole} but {answer}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_device_write_made_twice_answers_as_once() {
    let relay = Relay::start().await;
    let now = common::test_clock().now();
    let mut wrong = Vec::new();
    for what in ["create", "save", "trust", "trust if", "sighting"] {
        let mut answers = Vec::new();
        let mut n = NEVER;
        loop {
            let sweep = KeySweep::node(url(), "device").hash_tagged();
            let store =
                ValkeyDeviceStore::new(relay.client().await, row_key()).with_prefix(sweep.prefix());
            let mut device = Device {
                id: axess_identity::testing::device("dev-1"),
                tenant_id: common::tid("t1"),
                user_id: Some(common::uid("u1")),
                trust_level: DeviceTrustLevel::Seen,
                fingerprint_hash: FingerprintHash::from_bytes([0xaa; 32]),
                first_seen_at: now,
                last_seen_at: now,
                revoked_at: None,
                demoted_at: None,
                bindings: Vec::new(),
            };
            let (tenant, id) = (device.tenant_id, device.id);
            if what != "create" {
                store.create_or_find(&device, now).await.unwrap();
            }
            relay.lose(n);
            let trusted = DeviceTrustLevel::Trusted;
            let answer = match what {
                "create" => format!("{:?}", store.create_or_find(&device, now).await),
                "save" => {
                    device.trust_level = trusted;
                    format!("{:?}", store.save(&device, now).await)
                }
                "trust" => format!(
                    "{:?}",
                    store.set_trust_level(&tenant, &id, trusted, now).await
                ),
                "trust if" => {
                    let seen = DeviceTrustLevel::Seen;
                    let done = store.set_trust_level_if(&tenant, &id, seen, trusted, now);
                    format!("{:?}", done.await)
                }
                _ => format!("{:?}", store.record_sighting(&tenant, &id, now).await),
            };
            let lost = relay.rest();
            if n != NEVER && !lost {
                break;
            }
            let row = store.load(&tenant, &id).await.unwrap();
            answers.push(format!(
                "{answer}, row {:?}",
                row.map(|row| row.trust_level)
            ));
            n = if n == NEVER { 0 } else { n + 1 };
        }
        for (n, answer) in answers.iter().enumerate().skip(1) {
            if *answer != answers[0] {
                wrong.push(format!(
                    "{what}, call {}: {} but {answer}",
                    n - 1,
                    answers[0]
                ));
            }
        }
        println!("{what}: {} calls", answers.len() - 1);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
