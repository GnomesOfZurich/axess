//! Benchmarks for the session layer; the per-request cost every handler pays.
//!
//! Gated via `required-features = ["memory", "sqlite"]` in
//! `axess-core/Cargo.toml`: `session::crypto` is compiled only with a store
//! feature, so cargo skips this bench cleanly when either is off.

use axess_core::session::{
    crypto::SessionCrypto,
    data::SessionData,
    id::{SessionId, SessionKey},
    store::{MemorySessionStore, SessionStore},
};
use axess_core::{SqliteSessionStore, SystemRng};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::time::Duration;

/// The session encryption key of every sealing case: 32 distinct bytes, so
/// `SessionCrypto::new` takes it, built here because the crate's own test
/// key is compiled only under the `testing` feature, which the bench does
/// not require.
fn bench_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    for (byte, value) in key.iter_mut().zip(42u8..) {
        *byte = value;
    }
    key
}

/// HMAC-SHA256 cookie signing + verification roundtrip.
fn bench_hmac_sign_verify(c: &mut Criterion) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    use subtle::ConstantTimeEq;

    type HmacSha256 = Hmac<Sha256>;

    let key = [42u8; 32];
    let session_id = SessionId::new(&SystemRng);
    let id_bytes = session_id.as_bytes();

    c.bench_function("hmac_sign_cookie", |b| {
        b.iter(|| {
            let mut mac = HmacSha256::new_from_slice(&key).unwrap();
            mac.update(black_box(id_bytes));
            let tag = mac.finalize().into_bytes();
            let id_b64 = URL_SAFE_NO_PAD.encode(id_bytes);
            let tag_b64 = URL_SAFE_NO_PAD.encode(tag);
            black_box(format!("{id_b64}.{tag_b64}"));
        })
    });

    // Pre-sign a cookie for the verify benchmark.
    let mut mac = HmacSha256::new_from_slice(&key).unwrap();
    mac.update(id_bytes);
    let tag = mac.finalize().into_bytes();
    let expected_tag = tag.to_vec();

    c.bench_function("hmac_verify_cookie", |b| {
        b.iter(|| {
            let mut mac = HmacSha256::new_from_slice(&key).unwrap();
            mac.update(black_box(id_bytes));
            let computed = mac.finalize().into_bytes();
            let valid: bool = computed.as_slice().ct_eq(black_box(&expected_tag)).into();
            black_box(valid);
        })
    });
}

/// Session fingerprint computation (HMAC-SHA256 of User-Agent).
fn bench_fingerprint(c: &mut Criterion) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    type HmacSha256 = Hmac<Sha256>;

    let key = [42u8; 32];
    let user_agent = b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36";

    c.bench_function("fingerprint_hmac_sha256", |b| {
        b.iter(|| {
            let mut mac = HmacSha256::new_from_slice(&key).unwrap();
            mac.update(black_box(user_agent));
            let result = mac.finalize();
            black_box(URL_SAFE_NO_PAD.encode(result.into_bytes()));
        })
    });
}

/// Session data MessagePack encoding and decoding: the encoding every
/// session store writes and the only one it reads.
fn bench_session_msgpack_serde(c: &mut Criterion) {
    let data = SessionData::default();

    c.bench_function("session_msgpack_serialize", |b| {
        b.iter(|| {
            black_box(rmp_serde::to_vec_named(black_box(&data)).unwrap());
        })
    });

    let bytes = rmp_serde::to_vec_named(&data).unwrap();

    c.bench_function("session_msgpack_deserialize", |b| {
        b.iter(|| {
            black_box(rmp_serde::from_slice::<SessionData>(black_box(&bytes)).unwrap());
        })
    });
}

/// The decode of a stored session row, in the form the stores read it in
/// and in the form they read it in before, side by side in one run.
///
/// A store decodes the whole row once and checks its version after; only
/// when that decode fails does it read the version alone, to tell a row
/// below the version from a damaged one. Before, every load read the
/// version alone first and then decoded the whole row. Each pair of cases
/// decodes the same row both ways, so what lies between the two figures of
/// a pair is the cost of the version read every load used to pay. The pair
/// is run within one process because two runs of one source on a busy
/// machine have differed by up to two times, more than the change itself.
///
/// The row is MessagePack with field names, as the stores write it: once
/// with no custom state and once carrying a 2 KiB value, as in
/// `bench_sqlite_store_sealed`, since the version read skips that value.
///
/// Both forms are a model written out here, not a call into the stores:
/// the codec's decode and its version read are crate-private. The test
/// `tests/session_layer_bench_model.rs` fails when the codec stops decoding
/// the full row before it reads the version alone.
fn bench_stored_row_decode(c: &mut Criterion) {
    use axess_core::session::data::SESSION_DATA_VERSION;

    /// The version member of a row and nothing else, read as the stores
    /// read it when the full decode fails; a row with none reads as 1.
    #[derive(serde::Deserialize)]
    struct StoredVersion {
        #[serde(default = "first_version")]
        version: u8,
    }

    fn first_version() -> u8 {
        1
    }

    let rows = [
        ("small", SessionData::default()),
        (
            "2k",
            SessionData {
                custom: serde_json::json!({ "payload": "x".repeat(2048) }),
                ..SessionData::default()
            },
        ),
    ];

    for (name, data) in rows {
        let row = rmp_serde::to_vec_named(&data).unwrap();

        c.bench_function(
            &format!("stored_row_decode_{name}_version_then_full"),
            |b| {
                b.iter(|| {
                    let row = black_box(row.as_slice());
                    let probe = rmp_serde::from_slice::<StoredVersion>(row).unwrap();
                    if probe.version >= SESSION_DATA_VERSION {
                        black_box(rmp_serde::from_slice::<SessionData>(row).unwrap());
                    }
                })
            },
        );

        c.bench_function(&format!("stored_row_decode_{name}_once"), |b| {
            b.iter(|| {
                let data = rmp_serde::from_slice::<SessionData>(black_box(row.as_slice())).unwrap();
                if data.version >= SESSION_DATA_VERSION {
                    black_box(data);
                }
            })
        });
    }
}

/// The derivation of one record's subkey, keyed per record as the stores
/// did before and from a kept keyed state as they do now, side by side in
/// one run.
///
/// An encrypting store seals every session row under a subkey derived for
/// that record: HMAC-SHA256 under the derivation key, over the domain
/// label, a zero byte, the record's 16-byte salt and its AAD (the session
/// format's label, a zero byte and the 32 bytes of the session's key). Each
/// `SessionCrypto` key now keeps that HMAC keyed and clones the state for a
/// record; before, every record keyed a new HMAC from the 32-byte key, two
/// more SHA-256 compressions. What lies between the two figures is the cost
/// of that keying on every save and every load of a sealed row. The pair is
/// run within one process for the reason given at
/// `bench_stored_row_decode`.
///
/// The output is finished into a buffer zeroed on drop and the HMAC output
/// is wiped, in both cases, as the library finishes a derived key.
///
/// Both forms are a model written out here, not a call into the library:
/// the derivation, its domain label and the session format's label are
/// crate-private. The test `tests/session_layer_bench_model.rs` fails when
/// `derive` here is not the library's derivation statement for statement,
/// when the library's domain or session label differs from the ones used
/// here, when its AAD stops being the label, a zero byte and the session's
/// key, or when its derivation stops starting from a kept keyed state.
fn bench_subkey_derivation(c: &mut Criterion) {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    use zeroize::{Zeroize, Zeroizing};

    type HmacSha256 = Hmac<Sha256>;

    fn derive(mut mac: HmacSha256, salt: &[u8], aad: &[u8]) -> Zeroizing<[u8; 32]> {
        mac.update(b"axess.subkey.v1");
        mac.update(&[0]);
        mac.update(salt);
        mac.update(aad);
        let mut tag = mac.finalize().into_bytes();
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&tag);
        tag.as_mut_slice().zeroize();
        key
    }

    let derivation_key = [42u8; 32];
    let salt = [7u8; 16];
    let session_key = SessionKey::of(&SessionId::new(&SystemRng));
    let mut aad = b"axess.session.v2\0".to_vec();
    aad.extend_from_slice(session_key.as_bytes());

    c.bench_function("subkey_derive_keyed_per_record", |b| {
        b.iter(|| {
            let mac = HmacSha256::new_from_slice(black_box(&derivation_key)).unwrap();
            black_box(derive(mac, black_box(&salt), black_box(&aad)));
        })
    });

    let keyed = HmacSha256::new_from_slice(&derivation_key).unwrap();

    c.bench_function("subkey_derive_from_kept_state", |b| {
        b.iter(|| {
            let mac = black_box(&keyed).clone();
            black_box(derive(mac, black_box(&salt), black_box(&aad)));
        })
    });
}

/// AES-256-GCM encrypt/decrypt roundtrip (encrypted SQLite/Valkey store path).
fn bench_session_crypto(c: &mut Criterion) {
    let crypto = SessionCrypto::new(bench_key());
    let data = SessionData::default();
    let plaintext = rmp_serde::to_vec_named(&data).unwrap();

    c.bench_function("session_encrypt_aes256gcm", |b| {
        b.iter(|| {
            black_box(
                crypto
                    .encrypt_with_aad(b"bench", black_box(&plaintext))
                    .unwrap(),
            );
        })
    });

    let encrypted = crypto.encrypt_with_aad(b"bench", &plaintext).unwrap();

    c.bench_function("session_decrypt_aes256gcm", |b| {
        b.iter(|| {
            black_box(
                crypto
                    .decrypt_with_aad(b"bench", black_box(&encrypted))
                    .unwrap(),
            );
        })
    });
}

/// In-memory session store load/save (baseline; no I/O).
fn bench_memory_store(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let store = MemorySessionStore::new();
    let rng = SystemRng;
    let id = SessionKey::of(&SessionId::new(&rng));
    let data = SessionData::default();
    let ttl = Duration::from_secs(3600);

    // Pre-populate.
    rt.block_on(store.save(&id, &data, ttl)).unwrap();

    c.bench_function("memory_store_load", |b| {
        b.to_async(&rt).iter(|| async {
            black_box(store.load(black_box(&id)).await.unwrap());
        })
    });

    c.bench_function("memory_store_save", |b| {
        b.to_async(&rt).iter(|| async {
            store
                .save(black_box(&id), black_box(&data), ttl)
                .await
                .unwrap();
        })
    });

    c.bench_function("memory_store_cycle", |b| {
        b.to_async(&rt).iter(|| async {
            // Cycle deletes the old ID and inserts under the new one; measures
            // the full session fixation prevention cost.
            let new_id = SessionKey::of(&SessionId::new(&SystemRng));
            let outcome = store
                .cycle(
                    black_box(&id),
                    black_box(&new_id),
                    black_box(&data),
                    ttl,
                    false,
                )
                .await
                .unwrap();
            assert_eq!(outcome, axess_core::session::CycleOutcome::Rotated);
            black_box(new_id);
        })
    });
}

/// A session carrying a 2 KiB value, saved to and loaded from SQLite in
/// memory by a store that keeps it in plaintext and by one that encrypts
/// it. The encrypting store seals each row under a subkey derived for that
/// record, so what lies between the two `save` figures is the cost of that
/// seal on the path a request takes, and between the two `load` figures the
/// cost of the open.
fn bench_sqlite_store_sealed(c: &mut Criterion) {
    use sqlx::sqlite::SqlitePoolOptions;

    let rt = tokio::runtime::Runtime::new().unwrap();
    let pool = || async {
        SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap()
    };
    let (plain, sealed) = rt.block_on(async {
        let plain = SqliteSessionStore::plaintext_insecure(pool().await);
        plain.init_schema().await.unwrap();
        let crypto = SessionCrypto::new(bench_key());
        let sealed = SqliteSessionStore::new(pool().await, crypto);
        sealed.init_schema().await.unwrap();
        (plain, sealed)
    });

    let id = SessionKey::of(&SessionId::new(&SystemRng));
    let data = SessionData {
        custom: serde_json::json!({ "payload": "x".repeat(2048) }),
        ..SessionData::default()
    };
    let ttl = Duration::from_secs(3600);

    for (name, store) in [("plaintext", &plain), ("sealed", &sealed)] {
        c.bench_function(&format!("sqlite_store_save_2k_{name}"), |b| {
            b.to_async(&rt).iter(|| async {
                store
                    .save(black_box(&id), black_box(&data), ttl)
                    .await
                    .unwrap();
            })
        });
        c.bench_function(&format!("sqlite_store_load_2k_{name}"), |b| {
            b.to_async(&rt).iter(|| async {
                black_box(store.load(black_box(&id)).await.unwrap());
            })
        });
    }
}

criterion_group!(
    benches,
    bench_hmac_sign_verify,
    bench_fingerprint,
    bench_session_msgpack_serde,
    bench_stored_row_decode,
    bench_subkey_derivation,
    bench_session_crypto,
    bench_memory_store,
    bench_sqlite_store_sealed,
);
criterion_main!(benches);
