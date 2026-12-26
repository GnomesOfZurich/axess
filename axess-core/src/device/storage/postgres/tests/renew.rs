//! The run that re-seals every device row, against a real server, ignored by
//! default (`POSTGRES_URL`).

use super::*;
use crate::device::storage::sql_common::renew::contract::{self as renew, Rows};
use crate::session::crypto::LegacyBlobs;

async fn started(store: PostgresDeviceStore) -> PostgresDeviceStore {
    store.init_schema().await.expect("init_schema");
    store
}

async fn store() -> PostgresDeviceStore {
    let pool = sql_live::postgres_pool(4).await;
    started(PostgresDeviceStore::new(
        pool,
        renew::crypto(LegacyBlobs::Accept),
    ))
    .await
}

impl Rows for PostgresDeviceStore {
    async fn overwrite(&self, device: &DeviceId, blob: &str) {
        sqlx::query("UPDATE devices SET bindings = $1 WHERE id = $2")
            .bind(blob)
            .bind(device.to_string())
            .execute(&self.pool)
            .await
            .expect("overwritten");
    }

    async fn rows(&self) -> Vec<(String, String, String)> {
        sqlx::query_as("SELECT tenant_id, id, bindings FROM devices ORDER BY tenant_id, id")
            .fetch_all(&self.pool)
            .await
            .expect("rows")
    }

    async fn renew(&self) -> Result<RowResealReport, SqlDeviceStoreError> {
        self.reseal_earlier_rows().await
    }
}

#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn every_row_is_moved_once() {
    renew::moves_every_row_once(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn more_rows_than_a_page_are_moved() {
    renew::moves_more_than_a_page(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn the_run_goes_on_over_a_tenant_border() {
    renew::goes_on_over_a_tenant_border(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn the_run_goes_on_after_an_interruption() {
    let store = store().await;
    renew::goes_on_after_an_interruption(
        &store,
        async |id: &str| {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE devices ADD CONSTRAINT stop \
                 CHECK (id <> '{id}' OR bindings LIKE 'QVhEg%') NOT VALID"
            )))
            .execute(&store.pool)
            .await
            .expect("the engine refuses the row");
        },
        async || {
            sqlx::query("ALTER TABLE devices DROP CONSTRAINT stop")
                .execute(&store.pool)
                .await
                .expect("dropped");
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_plaintext_store_has_its_keys_named() {
    let pool = sql_live::postgres_pool(4).await;
    let store = started(PostgresDeviceStore::plaintext_insecure(pool)).await;
    renew::names_the_curve_in_a_plaintext_store(&store).await;
}

#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_family_is_revoked_whatever_form_its_rows_are_in() {
    let store = store().await;
    renew::a_family_is_revoked_whatever_form_its_rows_are_in(&store, &store).await;
}

#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn an_unreadable_row_hides_no_other_device_of_its_user() {
    renew::an_unreadable_row_hides_no_other_device_of_its_user(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn an_unreadable_row_hides_no_other_presented_device() {
    renew::an_unreadable_row_hides_no_other_presented_device(&store().await).await;
}

/// A page is read from the primary key at the place it begins, not by a walk
/// over every row before it: the pair is the condition of the index, and no
/// row is read to be filtered out.
#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_page_is_read_from_where_it_begins() {
    let store = store().await;
    let mut conn = store.pool.acquire().await.expect("a connection");
    // The table is empty, so a scan of it would be cheaper than its index.
    for setting in ["enable_seqscan", "enable_bitmapscan", "enable_sort"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("SET {setting} TO off")))
            .execute(&mut *conn)
            .await
            .expect("set");
    }
    let query = crate::device::storage::postgres::statements::BINDINGS_PAGE;
    let plan: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("EXPLAIN {query}")))
        .bind("tenant")
        .bind("device")
        .bind(1_i64)
        .fetch_all(&mut *conn)
        .await
        .expect("a plan");
    let plan = plan.join("\n");
    assert!(
        plan.contains("Index Cond: (ROW(tenant_id, id) > ROW("),
        "{plan}"
    );
    assert!(!plan.contains("Filter:"), "{plan}");
    // The settings are this session's: it does not go back to the pool.
    conn.close().await.expect("closed");
}
