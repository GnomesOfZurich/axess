//! A registry whose Valkey user is restricted by command and by key, against
//! a live server: the rights that are enough, and what is said and done where
//! one is missing. [`COMMANDS`] and [`KEYS`] are the lists of the chapter on
//! the backends (`docs/sessions/backends.md`): change both together.
//!
//! Run with `VALKEY_URL=redis://127.0.0.1:6399 cargo test --features valkey
//! -- --ignored valkey_rights`.

use super::SUBSCRIBER_TESTS;
use super::internal::{ValkeyStoreError, revocation_session_channel};
use super::registry::ValkeySessionRegistry;
use super::registry_tests::connect;
use super::store::ValkeySessionStore;
use super::watch_tests::{eventually, registered, user, watch};
use crate::authn::ids::UserId;
use crate::health::{HealthCheck, HealthStatus};
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::{CutOff, MoveOutcome, SessionRegistry};
use crate::testing::valkey_server::AclUser;
use axess_rng::SystemRng;
use axess_testing::mock_tracing::TracingCapture;
use fred::prelude::*;
use std::collections::BTreeSet;
use std::time::Duration;

const TTL: Duration = Duration::from_secs(60);

/// The commands the registry's scripts and its single commands send.
const COMMANDS: [&str; 17] = [
    "del",
    "eval",
    "expire",
    "get",
    "hdel",
    "hget",
    "hgetall",
    "hset",
    "set",
    "time",
    "zadd",
    "zmscore",
    "zrange",
    "zrangebyscore",
    "zrem",
    "zremrangebyscore",
    "zscore",
];

/// The connection's own check, and what the pushed revocations need.
const PUB_SUB: [&str; 3] = ["ping", "psubscribe", "publish"];

/// The registry's keys: their names between the prefix and the user.
const KEYS: [&str; 5] = ["reg", "reg-at", "fwd", "fwd-at", "ended-at"];

/// The rules of a user of the registry under `prefix`, but for the command
/// `without`.
fn rules(prefix: &str, without: &str) -> Vec<String> {
    let commands = COMMANDS.iter().chain(&PUB_SUB);
    commands
        .filter(|command| **command != without)
        .map(|command| format!("+{command}"))
        .chain(KEYS.map(|name| format!("~{prefix}:{name}:*")))
        .chain(["session", "user"].map(|kind| format!("&{prefix}:revoked-{kind}:*")))
        .collect()
}

/// The rules of a user that may do everything but send `command`.
fn all_but(command: &str) -> Vec<String> {
    ["~*", "&*", "+@all"]
        .map(str::to_owned)
        .into_iter()
        .chain([format!("-{command}")])
        .collect()
}

fn key() -> SessionKey {
    SessionKey::of(&SessionId::new(&SystemRng))
}

/// The registry under `prefix` on `client`, built past the constructors'
/// checks: the state of a server whose rules changed since it was built.
fn since_built(client: Client, prefix: &str) -> ValkeySessionRegistry {
    ValkeySessionRegistry::assembled(client, prefix.into(), TTL)
}

/// Every message published to the sessions' channels under `prefix`, as the
/// session keys they name.
struct Told {
    client: Client,
    messages: tokio::sync::broadcast::Receiver<fred::types::Message>,
    prefix: String,
}

impl Told {
    async fn listen(prefix: &str) -> Self {
        let client = connect().await;
        let messages = client.message_rx();
        client
            .subscribe(revocation_session_channel(prefix, "last"))
            .await
            .expect("SUBSCRIBE");
        client
            .psubscribe(revocation_session_channel(prefix, "*"))
            .await
            .expect("PSUBSCRIBE");
        // The subscriptions stand once one message has come over each.
        let mut told = Self {
            client,
            messages,
            prefix: prefix.to_owned(),
        };
        told.so_far().await;
        told
    }

    /// The keys told since the last call.
    async fn so_far(&mut self) -> BTreeSet<String> {
        let (admin, last) = (
            connect().await,
            revocation_session_channel(&self.prefix, "last"),
        );
        let mut keys = BTreeSet::new();
        let mut heard = 0;
        let all = async {
            loop {
                // Published again until both subscriptions carry it.
                let to: i64 = admin.publish(last.as_str(), "").await.expect("PUBLISH");
                while let Ok(Ok(message)) =
                    tokio::time::timeout(Duration::from_millis(200), self.messages.recv()).await
                {
                    let channel = message.channel.to_string();
                    if channel == last {
                        heard += 1;
                    } else if let Some(key) = channel.rsplit(':').next() {
                        keys.insert(key.to_owned());
                    }
                }
                if to == 2 && heard >= 2 {
                    return;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), all)
            .await
            .expect("both subscriptions stand");
        keys
    }

    async fn close(self) {
        self.client.quit().await.expect("QUIT");
    }
}

/// The user of the chapter: the registry keeps its whole contract, its health
/// check passes, and a revocation is pushed to a watcher.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_rights_of_the_chapter_are_enough_for_the_registry() {
    let serial = SUBSCRIBER_TESTS.lock().await;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("rights");
    let (allowed, client) = AclUser::signed_in(&admin, &rules(sweep.prefix(), "")).await;
    let registry = ValkeySessionRegistry::with_options(client, sweep.prefix(), TTL)
        .await
        .expect("a registry");
    crate::testing::registry_contract::assert_registry_contract(&registry).await;
    let health = registry.check().await;
    assert!(matches!(health, HealthStatus::Healthy), "{health:?}");

    let user = user();
    let session = registered(&registry, &user).await;
    let watcher = watch(&registry, user, session);
    eventually("the watcher has a connection", || async {
        registry.subscriber.is_subscribed()
    })
    .await;
    registry.invalidate_session(&user, &session).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), watcher)
        .await
        .expect("the revocation is pushed")
        .unwrap();
    allowed.remove(&admin).await;
    drop(serial);
}

/// The session store on the user of the chapter: the contracts every store
/// runs, the re-seal, which is what `SCAN` is for, and the health check.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_rights_of_the_chapter_are_enough_for_the_session_store() {
    use crate::testing::store_contract;
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("rights_store");
    let commands = "+eval +get +set +del +exists +ping +scan";
    let mut rules: Vec<String> = commands.split_whitespace().map(str::to_owned).collect();
    rules.push(format!("~{}:sess:*", sweep.prefix()));
    let (allowed, client) = AclUser::signed_in(&admin, &rules).await;
    let store =
        ValkeySessionStore::new(client, crate::testing::test_key(5)).with_prefix(sweep.prefix());
    store_contract::assert_update_if_revision_contract(&store).await;
    store_contract::assert_key_binding_contract(&store).await;
    store_contract::assert_key_addressing_contract(&store).await;
    store_contract::assert_stored_state_contract(&store).await;
    let resealed = store.reseal_earlier_rows().await.expect("a walk");
    assert_eq!(resealed.refused, 0, "{resealed:?}");
    let health = store.check().await;
    assert!(matches!(health, HealthStatus::Healthy), "{health:?}");
    allowed.remove(&admin).await;
}

/// A right that is missing is reported where the registry is built and by its
/// health check, by the name of the command, and not by the first ending.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_rights_that_are_missing_are_named_at_the_start() {
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("rights_missing");
    let prefix = sweep.prefix();
    // A rule that ends at the user leaves out the key of an ending's answer.
    let mut narrow = rules(prefix, "");
    for rule in &mut narrow {
        if *rule == format!("~{prefix}:reg:*") {
            *rule = format!("~{prefix}:reg:{{*}}");
        }
    }
    let missing = COMMANDS.map(|command| (rules(prefix, command), format!("the '{command}'")));
    let cases = missing
        .into_iter()
        .chain([(narrow, "access a key".to_owned())]);
    for (rules, named) in cases {
        let (user, client) = AclUser::signed_in(&admin, &rules).await;
        let built = ValkeySessionRegistry::with_options(client.clone(), prefix, TTL).await;
        let health = since_built(client, prefix).check().await;
        user.remove(&admin).await;
        let Err(ValkeyStoreError::ScriptsRefused(error)) = built else {
            panic!("{named}: {:?}", built.map(|_| ()));
        };
        assert!(error.details().contains(&named), "{named}: {error}");
        assert!(
            matches!(&health, HealthStatus::Unhealthy(text) if text.contains(&named)),
            "{named}: {health:?}"
        );
    }
}

/// Where the script of an ending by key is refused a command, the session is
/// ended by single commands, under a former key too: the answer names the key
/// it was under, and both keys' watchers are told.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_rights_taken_from_a_running_registry_do_not_stop_an_ending_by_key() {
    let capture = TracingCapture::install();
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("rights_key");
    let prefix = sweep.prefix();
    let sound = ValkeySessionRegistry::with_options(admin.clone(), prefix, TTL)
        .await
        .expect("a registry");
    let mut told = Told::listen(prefix).await;
    for denied in ["get", "hdel", "hgetall"] {
        let user = user();
        let (former, now) = (registered(&sound, &user).await, key());
        let outcome = sound.move_session(&user, &former, &now).await.unwrap();
        assert_eq!(outcome, MoveOutcome::Moved);
        let (restricted, client) = AclUser::signed_in(&admin, &all_but(denied)).await;

        let ended = since_built(client, prefix)
            .invalidate_session(&user, &former)
            .await;
        restricted.remove(&admin).await;

        assert_eq!(ended.expect(denied), Some(now), "-{denied}");
        assert!(!sound.is_valid(&user, &now).await.unwrap(), "-{denied}");
        assert_eq!(
            told.so_far().await,
            BTreeSet::from([former.to_string(), now.to_string()]),
            "-{denied}"
        );
    }
    told.close().await;
    let by_commands = capture
        .events()
        .iter()
        .filter(|e| e.message.contains("ended by separate commands"))
        .count();
    assert_eq!(by_commands, 3, "{:#?}", capture.events());
}

/// The sessions of `user` that `registry` holds valid among `sessions`.
async fn valid_of(
    registry: &ValkeySessionRegistry,
    user: &UserId,
    sessions: &[SessionKey],
) -> Vec<SessionKey> {
    let mut valid = Vec::new();
    for session in sessions {
        if registry.is_valid(user, session).await.unwrap() {
            valid.push(*session);
        }
    }
    valid
}

/// An ending whose answer cannot be kept for the same call sent again is
/// answered all the same: the keys it ended are named and their watchers told.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_rights_to_keep_the_answer_are_not_needed_to_give_it() {
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("rights_set");
    let prefix = sweep.prefix();
    let (restricted, client) = AclUser::signed_in(&admin, &all_but("set")).await;
    let registry = since_built(client, prefix);
    let mut told = Told::listen(prefix).await;
    let user = user();
    let [keep, other, last] = [
        registered(&registry, &user).await,
        registered(&registry, &user).await,
        registered(&registry, &user).await,
    ];

    let one = registry.invalidate_session(&user, &last).await;
    assert_eq!(one.expect("an ending"), Some(last));
    assert_eq!(told.so_far().await, BTreeSet::from([last.to_string()]));

    let cut = registry.invalidate_other_sessions(&user, &keep).await;
    let ended = vec![other];
    assert_eq!(
        cut.expect("a cut-off"),
        CutOff::KeptOne {
            ended,
            missed: None
        }
    );
    assert_eq!(told.so_far().await, BTreeSet::from([other.to_string()]));

    // The key to keep was moved away from: every session ends.
    let moved = key();
    let outcome = registry.move_session(&user, &keep, &moved).await.unwrap();
    assert_eq!(outcome, MoveOutcome::Moved);
    let cut = registry.invalidate_other_sessions(&user, &keep).await;
    let ended = vec![moved];
    assert_eq!(
        cut.expect("a cut-off"),
        CutOff::KeptNone {
            ended,
            missed: None
        }
    );
    assert_eq!(told.so_far().await, BTreeSet::from([moved.to_string()]));
    told.close().await;
    restricted.remove(&admin).await;
}

/// A cut-off that is refused a command ends nothing, whichever command it is
/// and whether or not the key to keep was moved, and its error names the
/// command.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_rights_missing_in_a_cut_off_end_no_session() {
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("rights_cut");
    let prefix = sweep.prefix();
    let sound = ValkeySessionRegistry::with_options(admin.clone(), prefix, TTL)
        .await
        .expect("a registry");
    let user = user();
    let (former, other) = (
        registered(&sound, &user).await,
        registered(&sound, &user).await,
    );
    let now = key();
    let outcome = sound.move_session(&user, &former, &now).await.unwrap();
    assert_eq!(outcome, MoveOutcome::Moved);
    for (keep, needs) in [
        (
            now,
            ["get", "del", "zrem", "hdel", "zadd", "expire", "hgetall"],
        ),
        (
            former,
            ["get", "del", "zrem", "hdel", "zadd", "expire", "hget"],
        ),
    ] {
        for denied in needs {
            let (restricted, client) = AclUser::signed_in(&admin, &all_but(denied)).await;
            let cut = since_built(client, prefix)
                .invalidate_other_sessions(&user, &keep)
                .await;
            restricted.remove(&admin).await;
            assert!(
                matches!(&cut, Err(ValkeyStoreError::Connection(e)) if e.details().contains(denied)),
                "-{denied}: {cut:?}"
            );
            assert_eq!(
                valid_of(&sound, &user, &[now, other]).await,
                [now, other],
                "-{denied}"
            );
        }
    }
}

/// A move that is refused a command leaves the session under its key,
/// whichever command it is, and its error names the command.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_rights_missing_in_a_move_leave_the_session_under_its_key() {
    let admin = connect().await;
    let sweep = crate::testing::valkey_sweep::on_node("rights_move");
    let prefix = sweep.prefix();
    let sound = ValkeySessionRegistry::with_options(admin.clone(), prefix, TTL)
        .await
        .expect("a registry");
    let user = user();
    let (former, now) = (registered(&sound, &user).await, key());
    let outcome = sound.move_session(&user, &former, &now).await.unwrap();
    assert_eq!(outcome, MoveOutcome::Moved);
    for denied in [
        "zscore", "zrem", "hdel", "zadd", "expire", "hgetall", "zrange", "hset",
    ] {
        let (restricted, client) = AclUser::signed_in(&admin, &all_but(denied)).await;
        let moved = since_built(client, prefix)
            .move_session(&user, &now, &key())
            .await;
        restricted.remove(&admin).await;
        assert!(
            matches!(&moved, Err(ValkeyStoreError::Connection(e)) if e.details().contains(denied)),
            "-{denied}: {moved:?}"
        );
        assert!(sound.is_valid(&user, &now).await.unwrap(), "-{denied}");
        let current = sound.current_key(&user, &former).await.unwrap();
        assert_eq!(current, Some(now), "-{denied}");
    }
}
