//! Pin every inherent and `SessionStore` body for
//! `SqliteSessionStore`. Uses a real in-memory SQLite pool so we
//! observe round-trip behaviour, then assert that a save → load
//! cycle returns the same payload (and an absent key returns None).
//! Body-replacement mutations on `load`, `save`, `delete`, `cycle`,
//! `prune_expired`, `cleanup_expired`, and `init_schema` are caught
//! because the mutated body either returns a wrong value or fails
//! to apply the real side effect (so a follow-up observation
//! disagrees with the original).
use super::*;
use crate::session::data::SessionData;
use crate::session::id::{SessionId, SessionKey};
use axess_rng::SystemRng;
use sqlx::sqlite::SqlitePoolOptions;

async fn memory_pool() -> SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("in-memory sqlite must connect")
}

async fn store() -> SqliteSessionStore {
    let pool = memory_pool().await;
    let store = SqliteSessionStore::plaintext_insecure(pool);
    store.init_schema().await.expect("init_schema");
    store
}

/// The store as production builds it: every row sealed.
async fn sealed_store() -> SqliteSessionStore {
    let store = SqliteSessionStore::new(
        memory_pool().await,
        crate::session::crypto::SessionCrypto::new(crate::testing::test_key(9)),
    );
    store.init_schema().await.expect("init_schema");
    store
}

fn sample_id() -> SessionKey {
    SessionKey::of(&SessionId::new(&SystemRng))
}

fn payload_with_custom() -> SessionData {
    SessionData {
        custom: serde_json::json!({"k": "v"}),
        ..SessionData::default()
    }
}

/// A zero TTL stores nothing, so `update` must say the session was not
/// kept; a sub-second TTL is raised to one second and the session stays
/// loadable. The store reads its clock in whole seconds, so the save and
/// the load must see the same second: a fixed clock, not the wall.
#[tokio::test]
async fn zero_ttl_update_reports_false_and_sub_second_ttl_stays_loadable() {
    let clock = Arc::new(axess_clock::testing::MockClock::at_reference());
    let pool = memory_pool().await;
    let store = SqliteSessionStore::plaintext_insecure(pool).with_clock(clock);
    store.init_schema().await.expect("init_schema");
    let id = sample_id();
    store
        .save(&id, &payload_with_custom(), Duration::from_secs(60))
        .await
        .unwrap();
    let kept = store
        .update(&id, &payload_with_custom(), Duration::ZERO)
        .await
        .unwrap();
    assert!(
        !kept,
        "an update that expires the row at once is not a keep"
    );
    assert!(store.load(&id).await.unwrap().is_none());

    let id2 = sample_id();
    store
        .save(&id2, &payload_with_custom(), Duration::from_millis(500))
        .await
        .unwrap();
    assert!(
        store.load(&id2).await.unwrap().is_some(),
        "a sub-second TTL must not produce a row that can never load"
    );
}

async fn rows_under(store: &SqliteSessionStore, id: &SessionKey) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sessions WHERE id = ?1")
        .bind(id.to_string())
        .fetch_one(&store.pool)
        .await
        .unwrap()
}

/// A zero TTL stores nothing: `update` removes the row instead of leaving an
/// unloadable one behind, and reports the session not kept.
#[tokio::test]
async fn zero_ttl_update_removes_the_row() {
    let store = store().await;
    let id = sample_id();
    store
        .save(&id, &payload_with_custom(), Duration::from_secs(60))
        .await
        .unwrap();
    let kept = store
        .update(&id, &payload_with_custom(), Duration::ZERO)
        .await
        .unwrap();
    assert!(!kept);
    assert_eq!(rows_under(&store, &id).await, 0, "no row is left behind");
}

/// A zero TTL stores nothing: a conditional write against the stored revision
/// removes the row and reports the session gone; against another revision it
/// conflicts and removes nothing.
#[tokio::test]
async fn zero_ttl_update_if_revision_removes_the_row_and_reports_gone() {
    let store = store().await;
    let id = sample_id();
    let stored = SessionData {
        revision: 3,
        ..payload_with_custom()
    };
    store
        .save(&id, &stored, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(
        store
            .update_if_revision(&id, 9, &stored, Duration::ZERO)
            .await
            .unwrap(),
        ConditionalUpdate::Conflict
    );
    assert_eq!(
        rows_under(&store, &id).await,
        1,
        "a conflict removes nothing"
    );
    assert_eq!(
        store
            .update_if_revision(&id, 3, &stored, Duration::ZERO)
            .await
            .unwrap(),
        ConditionalUpdate::Gone
    );
    assert_eq!(rows_under(&store, &id).await, 0, "no row is left behind");
}

/// A zero TTL stores nothing: `save` removes the row it would have expired at
/// once, instead of upserting it and reporting a success.
#[tokio::test]
async fn zero_ttl_save_removes_the_row() {
    let store = store().await;
    let id = sample_id();
    store
        .save(&id, &payload_with_custom(), Duration::from_secs(60))
        .await
        .unwrap();
    store
        .save(&id, &payload_with_custom(), Duration::ZERO)
        .await
        .unwrap();
    assert!(store.load(&id).await.unwrap().is_none());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sessions WHERE id = ?1")
            .bind(id.to_string())
            .fetch_one(&store.pool)
            .await
            .unwrap(),
        0,
        "no row is left behind"
    );
}

/// A zero TTL rotation removes both rows and reports the session gone, with
/// and without the old row being required.
#[tokio::test]
async fn zero_ttl_cycle_removes_both_rows_and_reports_the_session_gone() {
    for require_old in [false, true] {
        let store = store().await;
        let (old, new) = (sample_id(), sample_id());
        store
            .save(&old, &payload_with_custom(), Duration::from_secs(60))
            .await
            .unwrap();
        let outcome = store
            .cycle(
                &old,
                &new,
                &payload_with_custom(),
                Duration::ZERO,
                require_old,
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            CycleOutcome::SessionGone,
            "require_old={require_old}: nothing is stored, so nothing rotated"
        );
        assert!(store.load(&old).await.unwrap().is_none());
        assert!(store.load(&new).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn init_schema_creates_sessions_table() {
    // Pins the body against `Ok(())`. After init_schema, an
    // INSERT into `sessions` succeeds; if the body was replaced
    // by `Ok(())`, the table would not exist and the save below
    // would fail.
    let store = store().await;
    let result = store
        .save(
            &sample_id(),
            &SessionData::default(),
            Duration::from_secs(60),
        )
        .await;
    assert!(
        result.is_ok(),
        "save after init_schema must succeed: {result:?}"
    );
}

#[tokio::test]
async fn save_then_load_returns_persisted_payload() {
    // Pins the bodies of `load` and `save` against
    // `Ok(None)`, `Ok(Some(Default::default()))`, and `Ok(())`.
    // The mutations would either drop the persisted row or
    // return a default; the round-trip catches both.
    let store = store().await;
    let id = sample_id();
    let data = payload_with_custom();

    store
        .save(&id, &data, Duration::from_secs(60))
        .await
        .expect("save");

    let loaded = store.load(&id).await.expect("load").expect("Some");
    assert_eq!(
        serde_json::to_string(&data).unwrap(),
        serde_json::to_string(&loaded).unwrap(),
        "load must return what save persisted; kills Ok(None) AND Ok(Some(Default))"
    );
}

#[tokio::test]
async fn load_of_absent_key_returns_none() {
    // Kill `Ok(Some(Default::default()))` mutation on load;
    // a row that was never saved must come back as None, not
    // a default-constructed SessionData.
    let store = store().await;
    let loaded = store.load(&sample_id()).await.expect("load");
    assert!(
        loaded.is_none(),
        "absent key must yield None, not Some(Default)"
    );
}

#[tokio::test]
async fn delete_actually_removes_row() {
    // Pins the body against `Ok(())`. With the mutation,
    // delete still returns Ok(()), but the row remains;
    // load() afterwards would still find it.
    let store = store().await;
    let id = sample_id();
    let data = payload_with_custom();
    store
        .save(&id, &data, Duration::from_secs(60))
        .await
        .expect("save");
    assert!(store.load(&id).await.expect("load before delete").is_some());

    store.delete(&id).await.expect("delete");
    let after = store.load(&id).await.expect("load after delete");
    assert!(
        after.is_none(),
        "delete must remove the row; mutated body would leave it"
    );
}

#[tokio::test]
async fn cycle_atomically_swaps_session_ids() {
    // Pins the body against `Ok(())`. Real cycle replaces
    // old_id row with new_id row; mutated cycle returns Ok(())
    // without doing the swap; so old row stays and new row
    // never appears.
    let store = store().await;
    let old = sample_id();
    let new = sample_id();
    let data = payload_with_custom();
    store
        .save(&old, &data, Duration::from_secs(60))
        .await
        .expect("save");

    assert_eq!(
        store
            .cycle(&old, &new, &data, Duration::from_secs(60), true)
            .await
            .expect("cycle"),
        CycleOutcome::Rotated
    );

    assert!(
        store.load(&old).await.expect("load old").is_none(),
        "old id must be gone after cycle"
    );
    assert!(
        store.load(&new).await.expect("load new").is_some(),
        "new id must exist after cycle; kills cycle->Ok(()) mutant"
    );
}

#[tokio::test]
async fn cleanup_expired_returns_real_row_count() {
    // Pins `cleanup_expired` against `Ok(0)` and `Ok(1)` mutations.
    // Save two sessions with negative TTL (already expired);
    // cleanup_expired must return 2, not 0 or 1.
    let store = store().await;
    let id1 = sample_id();
    let id2 = sample_id();

    // Insert directly with an expires_at in the past; the
    // `save` helper would use the configured clock, so reach
    // into the SQL layer with a hand-rolled INSERT instead.
    for id in [&id1, &id2] {
        sqlx::query("INSERT INTO sessions (id, data, expires_at) VALUES (?1, '{}', 0)")
            .bind(id.to_string())
            .execute(&store.pool)
            .await
            .expect("manual insert");
    }

    let removed = store.cleanup_expired().await.expect("cleanup_expired");
    assert_eq!(
        removed, 2,
        "cleanup_expired must report the real row-count; kills Ok(0) and Ok(1)"
    );
}

#[tokio::test]
async fn prune_expired_trait_surface_matches_inherent() {
    // Pins the body against `Ok(0)` and `Ok(1)`. After
    // inserting three expired rows, prune_expired must
    // delegate to cleanup_expired and return 3.
    let store = store().await;
    for _ in 0..3 {
        sqlx::query("INSERT INTO sessions (id, data, expires_at) VALUES (?1, '{}', 0)")
            .bind(SessionKey::of(&SessionId::new(&SystemRng)).to_string())
            .execute(&store.pool)
            .await
            .expect("manual insert");
    }
    let removed = store.prune_expired().await.expect("prune_expired");
    assert_eq!(removed, 3);
}

// log_cleanup_outcome is now shared in `sql_helpers` and pinned by tests
// there; the per-backend duplicates were dropped to keep one source of
// truth. The cleanup-pipeline shape (label propagation, debug-only-on-
// positive, warn-on-err) is unchanged.

/// A row is gone for `load` at the second it expires, so the sweep removes
/// it at that same second rather than one sweep later.
#[tokio::test]
async fn the_sweep_removes_a_row_at_the_second_it_expires() {
    let clock = Arc::new(axess_clock::testing::MockClock::at_reference());
    let pool = memory_pool().await;
    let store = SqliteSessionStore::plaintext_insecure(pool).with_clock(clock.clone());
    store.init_schema().await.expect("init_schema");
    let id = sample_id();
    store
        .save(&id, &payload_with_custom(), Duration::from_secs(10))
        .await
        .unwrap();

    clock.advance_secs(10);

    assert!(store.load(&id).await.unwrap().is_none(), "load: expired");
    assert_eq!(
        store.cleanup_expired().await.unwrap(),
        1,
        "the sweep must remove a row that load already treats as expired"
    );
}

fn oversized() -> SessionData {
    SessionData {
        custom: serde_json::json!({"blob": "x".repeat(300 * 1024)}),
        ..SessionData::default()
    }
}

/// The store refuses a payload over its cap (256 KiB by default) on every
/// write path, as the Valkey store does, instead of writing session data that
/// grows without bound.
#[tokio::test]
async fn an_oversized_payload_is_refused_on_every_write_path() {
    let store = store().await;
    let (id, other) = (sample_id(), sample_id());
    let ttl = Duration::from_secs(60);

    let saved = store.save(&id, &oversized(), ttl).await;
    assert!(
        matches!(
            saved,
            Err(SqlStoreError::PayloadTooLarge { max: 262_144, .. })
        ),
        "save wrote 300 KiB: {saved:?}"
    );
    store.save(&id, &payload_with_custom(), ttl).await.unwrap();
    let updated = store.update(&id, &oversized(), ttl).await;
    assert!(updated.is_err(), "update wrote an oversized payload");
    let cycled = store.cycle(&id, &other, &oversized(), ttl, true).await;
    assert!(cycled.is_err(), "cycle wrote an oversized payload");
    assert!(
        store.load(&id).await.unwrap().is_some(),
        "the old row is kept"
    );
}

/// The cap is configurable and strict: a payload of exactly the cap is kept,
/// one byte under it is refused.
#[tokio::test]
async fn the_payload_cap_is_configurable_and_strict() {
    let data = payload_with_custom();
    let size = SessionCodec::plaintext()
        .encode_bytes(&sample_id(), &data)
        .unwrap()
        .len();
    let ttl = Duration::from_secs(60);
    let at_cap = store().await.with_max_payload(size);
    at_cap.save(&sample_id(), &data, ttl).await.unwrap();
    let under = store().await.with_max_payload(size - 1);
    assert!(matches!(
        under.save(&sample_id(), &data, ttl).await,
        Err(SqlStoreError::PayloadTooLarge { .. })
    ));
}

/// A store that cannot list sessions by user says so, instead of answering
/// that the user has none.
#[tokio::test]
async fn listing_sessions_by_user_is_reported_unsupported() {
    let store = store().await;
    let user = axess_identity::testing::user("alice");
    assert!(matches!(
        store.find_sessions_for_user(&user, 10).await,
        Err(SqlStoreError::Unsupported("find_sessions_for_user"))
    ));
}

/// An encrypted SQLite store returns a session's assurance record as it
/// was saved.
#[tokio::test]
async fn a_session_carrying_assurance_round_trips() {
    let store = sealed_store().await;
    let id = sample_id();
    let data = crate::session::data::assured_fixture::assured_session();
    store
        .save(&id, &data, std::time::Duration::from_secs(60))
        .await
        .unwrap();
    let back = store.load(&id).await.unwrap().expect("stored");
    assert_eq!(back.auth_state, data.auth_state);
}

/// A zero cleanup interval is refused by name where the task is spawned,
/// not by a panic inside the task that nobody sees.
#[tokio::test]
#[should_panic(expected = "the cleanup interval must be greater than zero")]
async fn spawn_cleanup_task_refuses_a_zero_interval_by_name() {
    let s = store().await;
    drop(s.spawn_cleanup_task(Duration::ZERO));
}

/// A non-zero interval spawns a task that keeps running.
#[tokio::test]
async fn spawn_cleanup_task_keeps_running_with_a_small_interval() {
    let s = store().await;
    let handle = s.spawn_cleanup_task(Duration::from_millis(5));
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!handle.is_finished());
    handle.abort();
}

/// The health check answers `Healthy` from an open database.
#[tokio::test]
async fn an_open_database_is_healthy() {
    assert_eq!(store().await.check().await, HealthStatus::Healthy);
}

/// A crash between the two statements of `init_schema` leaves the table
/// without its expiry index; the next `init_schema` creates it.
#[tokio::test]
async fn init_schema_finishes_a_schema_a_crash_left_partial() {
    use crate::testing::schema_repair::{SqliteCatalog, init_finishes_every_partial_schema};
    let store = SqliteSessionStore::plaintext_insecure(memory_pool().await);
    init_finishes_every_partial_schema(
        &SqliteCatalog(&store.pool),
        &["sessions", "idx_sessions_expires_at"],
        || store.init_schema(),
    )
    .await;
}

/// A rotation that cannot write the new row leaves the old one: the session
/// the request loaded is still there for the layer to end and record. The
/// new row is refused once for its size and once by the database.
#[tokio::test]
async fn a_rotation_by_revision_that_cannot_write_keeps_the_old_row() {
    let ttl = Duration::from_secs(60);
    let seen = SessionData {
        revision: 3,
        ..payload_with_custom()
    };
    let large = SessionData {
        custom: serde_json::json!({ "k": "v".repeat(8192) }),
        ..seen.clone()
    };

    let store = store().await.with_max_payload(4096);
    let (old, new) = (sample_id(), sample_id());
    store.save(&old, &seen, ttl).await.unwrap();
    let refused = store
        .cycle_if_revision(&old, &new, &large, ttl, true, 3)
        .await;
    assert!(
        matches!(refused, Err(SqlStoreError::PayloadTooLarge { .. })),
        "{refused:?}"
    );
    assert!(store.load(&old).await.unwrap().is_some(), "too large");

    sqlx::query(
        "CREATE TRIGGER refuse BEFORE INSERT ON sessions \
         BEGIN SELECT RAISE(ABORT, 'refused'); END",
    )
    .execute(&store.pool)
    .await
    .unwrap();
    let refused = store
        .cycle_if_revision(&old, &new, &seen, ttl, true, 3)
        .await;
    assert!(refused.is_err(), "{refused:?}");
    assert!(store.load(&old).await.unwrap().is_some(), "refused insert");
    assert!(store.load(&new).await.unwrap().is_none());
}

/// What a session accepts as custom data, this store holds.
#[tokio::test]
async fn it_holds_what_a_session_accepts() {
    crate::session::storage::storable_tests::assert_accepted_is_stored(
        sealed_store().await,
        Some(crate::session::storage::session_codec::DEFAULT_MAX_PAYLOAD_BYTES),
    )
    .await;
}
