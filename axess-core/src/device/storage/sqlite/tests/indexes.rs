//! The queries the request path and the sweep run are served by indexes in
//! the order they need, not by a sort over every matching row.

use super::*;

async fn plan(store: &SqliteDeviceStore, sql: &str) -> String {
    // `sql` is one of the literal statements below, never input.
    let rows: Vec<(i64, i64, i64, String)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")))
            .bind("t")
            .bind(vec![0u8; 32])
            .fetch_all(&store.pool)
            .await
            .unwrap();
    rows.iter()
        .map(|r| r.3.as_str())
        .collect::<Vec<_>>()
        .join("; ")
}

/// `find_by_fingerprint` reads the newest sighting from the index, with no
/// temporary sort: the cost does not grow with the devices that share a
/// fingerprint.
#[tokio::test]
async fn the_fingerprint_lookup_is_served_in_order_by_its_index() {
    let store = fresh_store().await;
    let detail = plan(
        &store,
        "SELECT id FROM devices WHERE tenant_id = ?1 AND fingerprint_hash = ?2 \
         ORDER BY last_seen_at DESC, id ASC LIMIT 1",
    )
    .await;
    assert!(
        detail.contains("idx_devices_fingerprint_seen"),
        "plan: {detail}"
    );
    assert!(!detail.contains("TEMP B-TREE"), "plan sorts: {detail}");
}

/// The sweep stages that demote by age use the level-and-age index.
#[tokio::test]
async fn the_sweep_stages_use_their_indexes() {
    let store = fresh_store().await;
    let aged = plan(
        &store,
        "UPDATE devices SET trust_level = 'Seen' WHERE tenant_id = ?1 AND id IN \
         (SELECT id FROM devices WHERE tenant_id = ?1 \
          AND trust_level = 'Trusted' AND last_seen_at < length(?2) LIMIT 1000)",
    )
    .await;
    assert!(aged.contains("idx_devices_sweep"), "plan: {aged}");
    let purge = plan(
        &store,
        "DELETE FROM devices WHERE tenant_id = ?1 AND id IN \
         (SELECT id FROM devices WHERE tenant_id = ?1 AND trust_level = 'Revoked' \
          AND revoked_at IS NOT NULL AND revoked_at < length(?2) LIMIT 1000)",
    )
    .await;
    assert!(purge.contains("idx_devices_revoked_at"), "plan: {purge}");
}

/// The plain fingerprint index of earlier releases is dropped by
/// `init_schema`, and running it again changes nothing.
#[tokio::test]
async fn init_schema_replaces_the_old_fingerprint_index_once() {
    let store = fresh_store().await;
    sqlx::query("CREATE INDEX idx_devices_fingerprint ON devices (tenant_id, fingerprint_hash)")
        .execute(&store.pool)
        .await
        .unwrap();
    store.init_schema().await.unwrap();
    store.init_schema().await.unwrap();
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'devices' \
         AND name LIKE 'idx_devices_%' ORDER BY name",
    )
    .fetch_all(&store.pool)
    .await
    .unwrap();
    assert!(
        !names.contains(&"idx_devices_fingerprint".to_string()),
        "{names:?}"
    );
    assert!(
        names.contains(&"idx_devices_fingerprint_seen".to_string()),
        "{names:?}"
    );
}

/// The plan of `sql`, bound to a tenant, a user and a fingerprint.
async fn plan_for_user(store: &SqliteDeviceStore, sql: &str) -> String {
    // `sql` is one of the literal statements below, never input.
    let rows: Vec<(i64, i64, i64, String)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")))
            .bind("t")
            .bind("u")
            .bind(vec![0u8; 32])
            .fetch_all(&store.pool)
            .await
            .unwrap();
    rows.iter()
        .map(|r| r.3.as_str())
        .collect::<Vec<_>>()
        .join("; ")
}

/// The lookups of one user's devices read them from an index in the order
/// they return them, the `id` tie-break included: no temporary sort, however
/// many devices the user holds.
#[tokio::test]
async fn the_lookups_by_user_are_served_in_order_by_their_indexes() {
    let store = fresh_store().await;
    let window = plan_for_user(
        &store,
        "SELECT id FROM devices WHERE tenant_id = ?1 AND user_id = ?2 \
         AND length(?3) > 0 ORDER BY last_seen_at DESC, id ASC LIMIT 10",
    )
    .await;
    assert!(window.contains("idx_devices_user_seen"), "plan: {window}");
    assert!(!window.contains("TEMP B-TREE"), "plan sorts: {window}");
    let own = plan_for_user(
        &store,
        "SELECT id FROM devices WHERE tenant_id = ?1 AND user_id = ?2 \
         AND fingerprint_hash = ?3 ORDER BY last_seen_at DESC, id ASC LIMIT 1",
    )
    .await;
    assert!(
        own.contains("idx_devices_user_fingerprint_seen"),
        "plan: {own}"
    );
    assert!(!own.contains("TEMP B-TREE"), "plan sorts: {own}");
}

/// The by-user indexes of earlier releases, which lack the `id` tie-break,
/// are dropped by `init_schema`, and running it again changes nothing.
#[tokio::test]
async fn init_schema_replaces_the_old_user_indexes_once() {
    let store = fresh_store().await;
    for old in [
        "CREATE INDEX IF NOT EXISTS idx_devices_user \
         ON devices (tenant_id, user_id, last_seen_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_devices_user_fingerprint \
         ON devices (tenant_id, user_id, fingerprint_hash, last_seen_at DESC)",
    ] {
        sqlx::query(old).execute(&store.pool).await.unwrap();
    }
    store.init_schema().await.unwrap();
    store.init_schema().await.unwrap();
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'devices' \
         AND name LIKE 'idx_devices_user%' ORDER BY name",
    )
    .fetch_all(&store.pool)
    .await
    .unwrap();
    assert_eq!(
        names,
        ["idx_devices_user_fingerprint_seen", "idx_devices_user_seen"],
        "{names:?}"
    );
}

/// What `init_schema` creates, in the order its statements create it.
const CREATED: [&str; 8] = [
    "devices",
    "idx_devices_fingerprint_seen",
    "idx_devices_sweep",
    "idx_devices_revoked_at",
    "idx_devices_user_seen",
    "idx_devices_user_fingerprint_seen",
    "device_bindings_refresh",
    "idx_device_bindings_refresh_family",
];

/// A crash part-way through `init_schema` leaves the statements before it
/// applied and the rest not; the next `init_schema` finishes the schema,
/// whichever statement the crash came before.
#[tokio::test]
async fn init_schema_finishes_a_schema_a_crash_left_partial() {
    use crate::testing::schema_repair::{SqliteCatalog, init_finishes_every_partial_schema};
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("memory sqlite connect");
    let store = SqliteDeviceStore::plaintext_insecure(pool);
    init_finishes_every_partial_schema(&SqliteCatalog(&store.pool), &CREATED, || {
        store.init_schema()
    })
    .await;
}
