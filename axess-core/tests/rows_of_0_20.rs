//! Rows axess 0.20.0 itself wrote, carried over: a session, a device and its
//! device key, a blob an application sealed and a DPoP key it exported. Each
//! is refused by name as it is and read as what it was after its sweep.
//!
//! `fixtures/rows-0.20/rows.json` was written once by the program beside it,
//! run against axess 0.20.0; its header holds the manifest and the command.

#![cfg(all(
    any(feature = "sqlite", feature = "sqlite-unbundled"),
    feature = "device",
    feature = "testing"
))]

use axess_clock::Timestamp;
use axess_clock::testing::MockClock;
use axess_core::authn::ids::{DeviceId, TenantId, UserId};
use axess_core::device::storage::sqlite::SqliteDeviceStore;
use axess_core::device::{Device, DeviceBinding, DeviceStore, DeviceTrustLevel, FingerprintHash};
use axess_core::device_key::{DevicePublicKey, KeyChallenge, KeyProofShape, KeyThumbprint};
use axess_core::session::crypto::CryptoError;
use axess_core::session::storage::sqlite::SqliteSessionStore;
use axess_core::session::{AuthState, RowResealReport, SessionCrypto, SessionKey, SessionStore};
use sqlx::sqlite::{SqlitePool, SqlitePoolOptions};
use std::sync::Arc;

const ROWS: &str = include_str!("fixtures/rows-0.20/rows.json");

fn rows() -> serde_json::Value {
    serde_json::from_str(ROWS).expect("the fixture is JSON")
}

fn text(value: &serde_json::Value) -> &str {
    value.as_str().expect("a text")
}

fn bytes(value: &serde_json::Value) -> Vec<u8> {
    let hex = text(value);
    let mut out = vec![0; hex.len() / 2];
    axess_rng::hex::decode_to_slice(hex, &mut out).expect("hex");
    out
}

/// The crypto the rows were sealed with, on `clock`.
fn crypto(clock: &MockClock) -> SessionCrypto {
    let key = bytes(&rows()["configured_key"]);
    SessionCrypto::new(key.try_into().expect("32 bytes")).with_clock(Arc::new(clock.clone()))
}

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_seconds(1_764_000_000 + seconds).expect("a time")
}

async fn database() -> SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("a database")
}

/// What a first run over the one row reports, and a second.
const MOVED: RowResealReport = RowResealReport {
    resealed: 1,
    current: 0,
    changed: 0,
    legacy: 0,
    refused: 0,
    skipped: 0,
};
const SETTLED: RowResealReport = RowResealReport {
    resealed: 0,
    current: 1,
    ..MOVED
};

#[tokio::test]
async fn a_session_0_20_stored_is_carried_over_whole() {
    let rows = rows();
    let (clock, pool) = (MockClock::at_reference(), database().await);
    let store =
        SqliteSessionStore::new(pool.clone(), crypto(&clock)).with_clock(Arc::new(clock.clone()));
    store.init_schema().await.expect("a schema");
    let key: SessionKey = text(&rows["session"]["key"]).parse().expect("a key");
    sqlx::query("INSERT INTO sessions (id, data, data_bin, expires_at) VALUES (?1, '', ?2, ?3)")
        .bind(key.to_string())
        .bind(bytes(&rows["session"]["data_bin"]))
        .bind(i64::MAX)
        .execute(&pool)
        .await
        .expect("planted");

    let refused = store.load(&key).await.expect_err("refused").to_string();
    assert!(refused.contains("reseal_earlier_rows"), "{refused}");
    assert_eq!(store.reseal_earlier_rows().await.expect("runs"), MOVED);
    assert_eq!(store.reseal_earlier_rows().await.expect("runs"), SETTLED);

    let session = store.load(&key).await.expect("loads").expect("a session");
    assert_eq!(
        session.custom,
        serde_json::json!({ "cart": ["one", "two"] })
    );
    assert_eq!(session.revision, 7);
    assert_eq!(session.touched_at, Some(at(5)));
    let AuthState::Authenticated {
        user_id,
        tenant_id,
        signed_in_at,
        ..
    } = &session.auth_state
    else {
        panic!("signed in: {:?}", session.auth_state);
    };
    assert_eq!(user_id.to_string(), text(&rows["user"]));
    assert_eq!(tenant_id.to_string(), text(&rows["tenant"]));
    assert_eq!(*signed_in_at, at(0));
}

/// The device the generator stored, its key's curve named.
fn device() -> Device {
    let rows = rows();
    Device {
        id: DeviceId::try_new(text(&rows["device"])).expect("a device id"),
        tenant_id: TenantId::try_new(text(&rows["tenant"])).expect("a tenant id"),
        user_id: Some(UserId::try_new(text(&rows["user"])).expect("a user id")),
        trust_level: DeviceTrustLevel::Trusted,
        fingerprint_hash: FingerprintHash::from_bytes([0xf1; 32]),
        first_seen_at: at(0),
        last_seen_at: at(10),
        revoked_at: None,
        demoted_at: None,
        bindings: vec![
            DeviceBinding::Key {
                thumbprint: KeyThumbprint::from_bytes([0x11; 32]),
                public_key: DevicePublicKey::P256 {
                    x: [0x22; 32],
                    y: [0x33; 32],
                },
                shape: KeyProofShape::Browser,
                bound_at: at(1),
                proven_at: at(2),
                challenge: KeyChallenge::from_bytes([0x44; 32]),
                challenge_issued_at: at(2),
            },
            DeviceBinding::Refresh {
                family_id: "family-1".to_owned(),
                issued_at: at(0),
                last_used_at: at(3),
            },
        ],
    }
}

/// Put `bindings`, a column 0.20 wrote, under the device in `store`, and see
/// it refused with `reason`, carried over and read.
async fn device_is_carried_over(
    store: SqliteDeviceStore,
    pool: SqlitePool,
    bindings: &str,
    reason: &str,
) {
    store.init_schema().await.expect("a schema");
    let device = device();
    store.save(&device, at(10)).await.expect("saved");
    sqlx::query("UPDATE devices SET bindings = ?1")
        .bind(bindings)
        .execute(&pool)
        .await
        .expect("planted");

    let refused = store.load(&device.tenant_id, &device.id).await;
    let refused = refused.expect_err("refused").to_string();
    assert!(refused.contains(reason), "{refused}");
    assert_eq!(store.reseal_earlier_rows().await.expect("runs"), MOVED);
    assert_eq!(store.reseal_earlier_rows().await.expect("runs"), SETTLED);
    let read = store.load(&device.tenant_id, &device.id).await;
    assert_eq!(read.expect("loads"), Some(device));
}

#[tokio::test]
async fn a_device_0_20_stored_is_carried_over_with_its_curve_named() {
    let rows = rows();
    let pool = database().await;
    let store = SqliteDeviceStore::new(pool.clone(), crypto(&MockClock::at_reference()));
    let bindings = text(&rows["device_bindings"]);
    device_is_carried_over(store, pool, bindings, "an earlier release sealed").await;

    let pool = database().await;
    let store = SqliteDeviceStore::plaintext_insecure(pool.clone());
    let bindings = text(&rows["device_bindings_plaintext"]);
    device_is_carried_over(store, pool, bindings, "names no curve").await;
}

#[test]
fn a_blob_an_application_sealed_with_0_20_is_carried_over() {
    let rows = rows();
    let crypto = crypto(&MockClock::at_reference());
    let sealed = &rows["application_blob"];
    let (aad, blob) = (text(&sealed["aad"]).as_bytes(), bytes(&sealed["blob"]));
    assert_eq!(
        crypto.decrypt_with_aad(aad, &blob),
        Err(CryptoError::EarlierForm)
    );
    let moved = crypto.reseal_with_aad(aad, &blob).expect("opens");
    let moved = moved.expect("is not at rest in the current form");
    assert_eq!(
        crypto.decrypt_with_aad(aad, &moved).expect("opens"),
        b"an application's data"
    );
    assert_eq!(crypto.reseal_with_aad(aad, &moved), Ok(None));
}

#[cfg(feature = "oauth")]
#[test]
fn a_dpop_key_0_20_exported_is_carried_over_as_the_same_key() {
    use axess_core::{DpopKey, StoredDpopKeyError};
    let rows = rows();
    let seed = bytes(&rows["dpop_key"]["seed"]);
    assert_eq!(
        DpopKey::from_bytes(&seed).err(),
        Some(StoredDpopKeyError::Untagged)
    );
    let tagged = DpopKey::tag_stored_seed(&seed).expect("a seed");
    let key = DpopKey::from_bytes(&tagged.expect("untagged")).expect("reads");
    assert_eq!(
        key.thumbprint().expect("a thumbprint"),
        text(&rows["dpop_key"]["thumbprint"])
    );
}
