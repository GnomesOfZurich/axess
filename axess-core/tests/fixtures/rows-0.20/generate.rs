//! Writes `rows.json` beside it with axess 0.20.0, the release whose stored
//! rows it holds: a session and a device as its SQLite stores keep them, the
//! device again from a store without encryption and from the Valkey store,
//! the output of `SessionCrypto::encrypt_with_aad`, and a DPoP key in the
//! bytes that release exported. `tests/rows_of_0_20.rs` and the Valkey device
//! store's own tests read it.
//!
//! It is not built with the workspace. It was run once, from an empty
//! directory holding this file as `src/main.rs` and this manifest as
//! `Cargo.toml`:
//!
//! ```toml
//! [package]
//! name = "rows-fixtures"
//! version = "0.0.0"
//! edition = "2024"
//! publish = false
//!
//! [workspace]
//!
//! [dependencies]
//! axess-clock = { version = "=0.20.0", features = ["testing"] }
//! axess-core = { version = "=0.20.0", default-features = false, features = ["device", "serde", "sqlite", "valkey"] }
//! axess-factors = { version = "=0.20.0", default-features = false, features = ["jwt-aws-lc", "oauth"] }
//! fred = { version = "10.1.0", default-features = false, features = ["i-std"] }
//! serde_json = "1"
//! sqlx = { version = "0.9.0", default-features = false, features = ["runtime-tokio", "sqlite"] }
//! tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
//! ```
//!
//! with a Valkey server at `VALKEY_URL`, on which it writes under a prefix of
//! its own and removes what it wrote, and the command:
//!
//! ```text
//! cargo run --offline -- <this directory>
//! ```

use axess_clock::Timestamp;
use axess_clock::testing::MockClock;
use axess_core::authn::factor::FactorKind;
use axess_core::authn::ids::{DeviceId, TenantId, UserId};
use axess_core::device::storage::sqlite::SqliteDeviceStore;
use axess_core::device::storage::valkey::ValkeyDeviceStore;
use axess_core::device::{Device, DeviceBinding, DeviceStore, DeviceTrustLevel, FingerprintHash};
use axess_core::device_key::{KeyChallenge, KeyProofShape, KeyThumbprint, P256PublicKey};
use axess_core::session::storage::sqlite::SqliteSessionStore;
use axess_core::session::{AuthState, SessionCrypto, SessionData, SessionKey, SessionStore};
use axess_factors::oauth::DpopKey;
use fred::prelude::*;
use sqlx::sqlite::{SqlitePool, SqlitePoolOptions};
use std::fmt::Write as _;
use std::sync::Arc;

const KEY: [u8; 32] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
];
const TENANT: &str = "7c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5";
const USER: &str = "0b4f0a52-6d1e-4c8a-9f43-1f3f2b6c7d81";
const DEVICE: &str = "5d0a9c1e-2b3f-4d6a-8c7b-e1f203142536";

fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").expect("a string takes it");
    }
    text
}

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_seconds(1_764_000_000 + seconds).expect("a time")
}

fn crypto(clock: &MockClock) -> SessionCrypto {
    SessionCrypto::new(KEY).with_clock(Arc::new(clock.clone()))
}

fn session() -> SessionData {
    SessionData {
        auth_state: AuthState::Authenticated {
            user_id: UserId::try_new(USER).expect("a user id"),
            tenant_id: TenantId::try_new(TENANT).expect("a tenant id"),
            authn_time: at(0),
            signed_in_at: at(0),
            factors_completed: vec![(FactorKind::Password, at(0))],
            impersonator: None,
            ldap_groups: None,
            assurance: Vec::new(),
        },
        custom: serde_json::json!({ "cart": ["one", "two"] }),
        revision: 7,
        touched_at: Some(at(5)),
        ..SessionData::default()
    }
}

fn device() -> Device {
    Device {
        id: DeviceId::try_new(DEVICE).expect("a device id"),
        tenant_id: TenantId::try_new(TENANT).expect("a tenant id"),
        user_id: Some(UserId::try_new(USER).expect("a user id")),
        trust_level: DeviceTrustLevel::Trusted,
        fingerprint_hash: FingerprintHash::from_bytes([0xf1; 32]),
        first_seen_at: at(0),
        last_seen_at: at(10),
        revoked_at: None,
        demoted_at: None,
        bindings: vec![
            DeviceBinding::Key {
                thumbprint: KeyThumbprint::from_bytes([0x11; 32]),
                public_key: P256PublicKey {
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

async fn database() -> SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("a database")
}

async fn session_row(clock: &MockClock) -> String {
    let pool = database().await;
    let store =
        SqliteSessionStore::new(pool.clone(), crypto(clock)).with_clock(Arc::new(clock.clone()));
    store.init_schema().await.expect("a schema");
    let key = SessionKey::from_bytes([0x5e; 32]);
    let hour = std::time::Duration::from_secs(3600);
    store.save(&key, &session(), hour).await.expect("saved");
    let blob: Vec<u8> = sqlx::query_scalar("SELECT data_bin FROM sessions")
        .fetch_one(&pool)
        .await
        .expect("a row");
    hex(&blob)
}

async fn bindings_column(crypto: Option<SessionCrypto>) -> String {
    let pool = database().await;
    let store = match crypto {
        Some(crypto) => SqliteDeviceStore::new(pool.clone(), crypto),
        None => SqliteDeviceStore::plaintext_insecure(pool.clone()),
    };
    store.init_schema().await.expect("a schema");
    store.save(&device(), at(10)).await.expect("saved");
    sqlx::query_scalar("SELECT bindings FROM devices")
        .fetch_one(&pool)
        .await
        .expect("a row")
}

async fn valkey_row(clock: &MockClock) -> String {
    let url = std::env::var("VALKEY_URL").expect("VALKEY_URL");
    let config = Config::from_url(&url).expect("a URL");
    let client = Client::new(config, None, None, None);
    client.init().await.expect("a server");
    let prefix = format!("{{axess-rows-0.20-{}}}", std::process::id());
    let store =
        ValkeyDeviceStore::with_crypto(client.clone(), crypto(clock)).with_prefix(prefix.clone());
    let device = device();
    store.save(&device, at(10)).await.expect("saved");
    let row: Vec<u8> = client
        .get(format!("{prefix}:dev:{TENANT}:{DEVICE}"))
        .await
        .expect("a row");
    store
        .delete(&device.tenant_id, &device.id)
        .await
        .expect("removed");
    hex(&row)
}

#[tokio::main]
async fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).expect("an output directory"));
    let clock = MockClock::at(at(10));
    let sealed = crypto(&clock)
        .encrypt_with_aad(b"app.v1", b"an application's data")
        .expect("seals");
    let dpop = DpopKey::from_seed([0x07; 32]);
    let rows = serde_json::json!({
        "configured_key": hex(&KEY),
        "tenant": TENANT,
        "user": USER,
        "device": DEVICE,
        "session": { "key": hex(&[0x5e; 32]), "data_bin": session_row(&clock).await },
        "device_bindings": bindings_column(Some(crypto(&clock))).await,
        "device_bindings_plaintext": bindings_column(None).await,
        "device_row_valkey": valkey_row(&clock).await,
        "application_blob": { "aad": "app.v1", "blob": hex(&sealed) },
        "dpop_key": {
            "seed": hex(dpop.to_seed_bytes().as_slice()),
            "thumbprint": dpop.thumbprint().expect("a thumbprint"),
        },
    });
    let mut text = serde_json::to_string_pretty(&rows).expect("serialises");
    text.push('\n');
    std::fs::write(out.join("rows.json"), text).expect("written");
}
