//! The run that re-seals every device row, against a real SQLite.

use super::*;
use crate::device::storage::sql_common::renew::contract::{self as renew, Rows};
use crate::session::crypto::LegacyBlobs;

async fn started(store: SqliteDeviceStore) -> SqliteDeviceStore {
    store.init_schema().await.expect("init_schema");
    store
}

async fn store() -> SqliteDeviceStore {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("a database");
    started(SqliteDeviceStore::new(
        pool,
        renew::crypto(LegacyBlobs::Accept),
    ))
    .await
}

impl Rows for SqliteDeviceStore {
    async fn overwrite(&self, device: &DeviceId, blob: &str) {
        sqlx::query("UPDATE devices SET bindings = ?1 WHERE id = ?2")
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
async fn every_row_is_moved_once() {
    renew::moves_every_row_once(&store().await).await;
}

#[tokio::test]
async fn more_rows_than_a_page_are_moved() {
    renew::moves_more_than_a_page(&store().await).await;
}

#[tokio::test]
async fn the_run_goes_on_over_a_tenant_border() {
    renew::goes_on_over_a_tenant_border(&store().await).await;
}

#[tokio::test]
async fn the_run_goes_on_after_an_interruption() {
    let store = store().await;
    renew::goes_on_after_an_interruption(
        &store,
        async |id: &str| {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE TRIGGER stop BEFORE UPDATE ON devices WHEN OLD.id = '{id}' \
                 BEGIN SELECT RAISE(ABORT, 'stopped'); END"
            )))
            .execute(&store.pool)
            .await
            .expect("the engine refuses the row");
        },
        async || {
            sqlx::query("DROP TRIGGER stop")
                .execute(&store.pool)
                .await
                .expect("dropped");
        },
    )
    .await;
}

#[tokio::test]
async fn a_plaintext_store_has_its_keys_named() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("a database");
    let store = started(SqliteDeviceStore::plaintext_insecure(pool)).await;
    renew::names_the_curve_in_a_plaintext_store(&store).await;
}

#[tokio::test]
async fn a_family_is_revoked_whatever_form_its_rows_are_in() {
    let store = store().await;
    renew::a_family_is_revoked_whatever_form_its_rows_are_in(&store, &store).await;
}

/// A cache around the store asks the store for the ids, so the cascade
/// reaches the same devices through it.
#[tokio::test]
async fn a_family_is_revoked_through_a_cache_as_well() {
    let store = store().await;
    let cached = crate::device::cache::CachedDeviceStore::new(store.clone());
    renew::a_family_is_revoked_whatever_form_its_rows_are_in(&store, &cached).await;
}

#[tokio::test]
async fn an_unreadable_row_hides_no_other_device_of_its_user() {
    renew::an_unreadable_row_hides_no_other_device_of_its_user(&store().await).await;
}

#[tokio::test]
async fn an_unreadable_row_hides_no_other_presented_device() {
    renew::an_unreadable_row_hides_no_other_presented_device(&store().await).await;
}

/// A page is read from the primary key at the place it begins, not by a walk
/// over every row before it: the run costs what the rows cost once.
#[tokio::test]
async fn a_page_is_read_from_where_it_begins() {
    let query = crate::device::storage::sqlite::statements::BINDINGS_PAGE;
    let plan: Vec<(i64, i64, i64, String)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {query}")))
            .bind("tenant")
            .bind("device")
            .bind(1_i64)
            .fetch_all(&store().await.pool)
            .await
            .expect("a plan");
    let [(_, _, _, step)] = plan.as_slice() else {
        panic!("one step and no sort: {plan:?}");
    };
    assert!(step.starts_with("SEARCH devices"), "{step}");
    assert!(step.contains("(tenant_id,id)>(?,?)"), "{step}");
}
