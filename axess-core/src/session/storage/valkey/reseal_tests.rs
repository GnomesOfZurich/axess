//! The sweep that re-seals every stored session, against a live server
//! (`VALKEY_URL`) and a live cluster (`VALKEY_CLUSTER_URL`), ignored by
//! default. Every test works under a prefix of its own and removes what it
//! wrote, also when it fails.

use super::internal::session_row_key;
use super::layout_tests::names_under;
use super::store::ValkeySessionStore;
use super::watch_tests::connect;
use crate::session::crypto::{BoundFormat, SessionCrypto};
use crate::session::data::SessionData;
use crate::session::id::{SessionId, SessionKey};
use crate::session::storage::row_reseal::RowResealReport;
use crate::session::store::SessionStore;
use axess_rng::SystemRng;
use fred::bytes::Bytes;
use fred::prelude::*;

const KEY: [u8; 32] = crate::testing::test_key(0x41);
const PREVIOUS: [u8; 32] = crate::testing::test_key(0x42);
const TTL: i64 = 600;

fn store_under(client: Client, prefix: &str) -> ValkeySessionStore {
    ValkeySessionStore::encrypted_with_rotation(client, KEY, PREVIOUS)
        .with_prefix(prefix.to_owned())
}

fn new_key() -> SessionKey {
    SessionKey::of(&SessionId::new(&SystemRng))
}

fn session() -> SessionData {
    SessionData {
        custom: serde_json::json!({"role": "admin"}),
        ..SessionData::default()
    }
}

/// The session as the release before 0.21 sealed it for `key`.
fn sealed_by_0_20(sealing: [u8; 32], key: &SessionKey) -> Vec<u8> {
    SessionCrypto::new(sealing)
        .seal_bound_as_earlier_release(
            BoundFormat::SESSION,
            key.as_bytes(),
            &rmp_serde::to_vec_named(&session()).expect("MessagePack"),
        )
        .expect("seals")
}

async fn plant(client: &Client, name: &str, value: &[u8]) {
    let value = Value::Bytes(Bytes::from(value.to_vec()));
    client
        .set::<(), _, _>(name, value, Some(Expiration::EX(TTL)), None, false)
        .await
        .expect("planted");
}

async fn value(client: &Client, name: &str) -> Vec<u8> {
    client.get(name).await.expect("a value")
}

/// Every session that opens is moved to the current form with its expiry,
/// every other key is left as it is, and a second run moves none. Until the
/// run, a load refuses a session of the earlier form with an error that
/// names the sweep, and leaves it as it is. The prefix
/// holds the characters a glob reads, and a store under a prefix the glob
/// would match is not touched.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn the_sweep_moves_every_session_once() {
    let sweep = crate::testing::valkey_sweep::on_node("sweep");
    let (prefix, neighbour) = (
        format!("{}[a]*", sweep.prefix()),
        format!("{}a", sweep.prefix()),
    );
    let client = connect().await;
    let store = store_under(client.clone(), &prefix);

    let moved = [KEY, PREVIOUS, KEY].map(|sealing| (new_key(), sealing));
    for (key, sealing) in &moved {
        let name = session_row_key(&prefix, key);
        plant(&client, &name, &sealed_by_0_20(*sealing, key)).await;
    }
    let current = new_key();
    store
        .save(&current, &session(), std::time::Duration::from_secs(600))
        .await
        .expect("saved");
    let (copied, beside) = (new_key(), new_key());
    let left = [
        (
            session_row_key(&prefix, &copied),
            sealed_by_0_20(KEY, &moved[0].0),
        ),
        (
            session_row_key(&neighbour, &beside),
            sealed_by_0_20(KEY, &beside),
        ),
        (format!("{prefix}:sess:no-key"), b"other".to_vec()),
        (
            session_row_key(&prefix, &current),
            value(&client, &session_row_key(&prefix, &current)).await,
        ),
    ];
    for (name, bytes) in &left {
        plant(&client, name, bytes).await;
    }

    for (key, _) in &moved {
        let name = session_row_key(&prefix, key);
        let planted = value(&client, &name).await;
        let error = store.load(key).await.expect_err("refused").to_string();
        assert!(error.contains("reseal_earlier_rows"), "{error}");
        assert_eq!(value(&client, &name).await, planted, "it is kept");
    }

    let report = store.reseal_earlier_rows().await.expect("runs");
    report.assert_met(RowResealReport {
        resealed: 3,
        current: 1,
        refused: 1,
        skipped: 1,
        ..RowResealReport::default()
    });
    for (key, _) in &moved {
        let name = session_row_key(&prefix, key);
        let opened = SessionCrypto::new(KEY)
            .open_current(
                BoundFormat::SESSION,
                key.as_bytes(),
                &value(&client, &name).await,
            )
            .expect("the current key alone opens it");
        assert!(!opened.stale, "at rest in the current form");
        let ttl: i64 = client.ttl(&name).await.expect("a TTL");
        assert!(ttl > TTL - 60 && ttl <= TTL, "the expiry is kept: {ttl}");
        let loaded = store.load(key).await.expect("loads").expect("a session");
        assert_eq!(loaded.custom, session().custom);
    }
    for (name, bytes) in &left {
        assert_eq!(value(&client, name).await, *bytes, "{name}");
    }

    let again = store.reseal_earlier_rows().await.expect("runs again");
    again.assert_met(RowResealReport {
        current: 4,
        refused: 1,
        skipped: 1,
        ..RowResealReport::default()
    });
}

/// A run stopped part of the way leaves the sessions it did not reach as they
/// were, and the next run moves them. The first is dropped at its
/// first wait after it has moved a session.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn the_sweep_goes_on_after_an_interruption() {
    let sweep = crate::testing::valkey_sweep::on_node("sweep_stop");
    let client = connect().await;
    let store = store_under(client.clone(), sweep.prefix());
    let keys: Vec<SessionKey> = (0..200).map(|_| new_key()).collect();
    for key in &keys {
        let name = session_row_key(sweep.prefix(), key);
        plant(&client, &name, &sealed_by_0_20(KEY, key)).await;
    }

    let moved = async || {
        let mut moved = 0;
        for name in names_under(&client, sweep.prefix()).await {
            moved += u64::from(value(&client, &name).await.starts_with(b"AXS\xc2"));
        }
        moved
    };
    tokio::select! {
        biased;
        () = async { while moved().await == 0 {} } => {}
        report = store.reseal_earlier_rows() => panic!("ran to its end: {report:?}"),
    }
    let before = moved().await;
    assert!(before > 0 && before < 200, "stopped at {before} of 200");

    let report = store.reseal_earlier_rows().await.expect("runs again");
    report.assert_met(RowResealReport {
        resealed: 200 - before,
        current: before,
        ..RowResealReport::default()
    });
    for key in &keys {
        assert!(store.load(key).await.expect("loads").is_some());
    }
}

/// A plaintext store has nothing sealed and reads nothing: the client is
/// never connected.
#[tokio::test]
async fn a_plaintext_store_has_nothing_to_move() {
    let store = ValkeySessionStore::plaintext_insecure(Client::default());
    let report = store.reseal_earlier_rows().await.expect("runs");
    assert_eq!(report, RowResealReport::default());
}

mod valkey_cluster {
    use super::*;
    use crate::testing::valkey_cluster::{cluster_client, cluster_config, primaries};
    use fred::util::redis_keyslot;

    /// On a cluster the sessions lie on every primary, and the sweep reaches
    /// them all.
    #[tokio::test]
    #[ignore = "requires a running Valkey cluster (VALKEY_CLUSTER_URL)"]
    async fn the_sweep_reaches_every_primary() {
        let sweep = crate::testing::valkey_sweep::on_cluster("sweep_all");
        let client = cluster_client().await;
        let store = store_under(client.clone(), sweep.prefix());
        let keys: Vec<SessionKey> = (0..60).map(|_| new_key()).collect();
        for key in &keys {
            let name = session_row_key(sweep.prefix(), key);
            plant(&client, &name, &sealed_by_0_20(KEY, key)).await;
        }
        for node in primaries(&client).await {
            let holds = keys.iter().any(|key| {
                node.serves(redis_keyslot(
                    session_row_key(sweep.prefix(), key).as_bytes(),
                ))
            });
            assert!(holds, "the case: {} holds a session", node.addr);
        }

        let report = store.reseal_earlier_rows().await.expect("runs");
        report.assert_met(RowResealReport {
            resealed: 60,
            ..RowResealReport::default()
        });
        let again = store.reseal_earlier_rows().await.expect("runs again");
        again.assert_met(RowResealReport {
            current: 60,
            ..RowResealReport::default()
        });
    }

    /// A client still connecting names no server yet. The sweep waits for it,
    /// as every other call does, and does not report an empty store.
    #[tokio::test]
    #[ignore = "requires a running Valkey cluster (VALKEY_CLUSTER_URL)"]
    async fn a_sweep_begun_while_the_client_connects_moves_every_session() {
        let sweep = crate::testing::valkey_sweep::on_cluster("sweep_connecting");
        let connected = cluster_client().await;
        for _ in 0..60 {
            let key = new_key();
            let name = session_row_key(sweep.prefix(), &key);
            plant(&connected, &name, &sealed_by_0_20(KEY, &key)).await;
        }

        let connecting = Client::new(cluster_config(), None, None, None);
        let connection = connecting.connect();
        let store = store_under(connecting.clone(), sweep.prefix());
        let report = store.reseal_earlier_rows().await.expect("runs");
        report.assert_met(RowResealReport {
            resealed: 60,
            ..RowResealReport::default()
        });
        connecting.quit().await.expect("quits");
        connection
            .await
            .expect("joins")
            .expect("ends without an error");
    }
}
