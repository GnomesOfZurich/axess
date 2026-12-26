//! The run that re-seals every device row, against a real server, ignored by
//! default (`MYSQL_URL`).

use super::*;
use crate::device::storage::sql_common::renew::contract::{self as renew, Rows};
use crate::session::crypto::LegacyBlobs;

async fn started(store: MysqlDeviceStore) -> MysqlDeviceStore {
    store.init_schema().await.expect("init_schema");
    store
}

async fn store() -> MysqlDeviceStore {
    let pool = sql_live::mysql_pool(4).await;
    started(MysqlDeviceStore::new(
        pool,
        renew::crypto(LegacyBlobs::Accept),
    ))
    .await
}

impl Rows for MysqlDeviceStore {
    async fn overwrite(&self, device: &DeviceId, blob: &str) {
        sqlx::query("UPDATE devices SET bindings = ? WHERE id = ?")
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
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn every_row_is_moved_once() {
    renew::moves_every_row_once(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn more_rows_than_a_page_are_moved() {
    renew::moves_more_than_a_page(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn the_run_goes_on_over_a_tenant_border() {
    renew::goes_on_over_a_tenant_border(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn the_run_goes_on_after_an_interruption() {
    let store = store().await;
    renew::goes_on_after_an_interruption(
        &store,
        async |id: &str| {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE devices ADD CONSTRAINT stop \
                 CHECK (id <> '{id}' OR bindings LIKE BINARY 'QVhEg%')"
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
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn a_plaintext_store_has_its_keys_named() {
    let pool = sql_live::mysql_pool(4).await;
    let store = started(MysqlDeviceStore::plaintext_insecure(pool)).await;
    renew::names_the_curve_in_a_plaintext_store(&store).await;
}

#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn a_family_is_revoked_whatever_form_its_rows_are_in() {
    let store = store().await;
    renew::a_family_is_revoked_whatever_form_its_rows_are_in(&store, &store).await;
}

#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn an_unreadable_row_hides_no_other_device_of_its_user() {
    renew::an_unreadable_row_hides_no_other_device_of_its_user(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn an_unreadable_row_hides_no_other_presented_device() {
    renew::an_unreadable_row_hides_no_other_presented_device(&store().await).await;
}

/// A row whose write the server refuses with SQLSTATE 40001, the answer to a
/// statement it gives up for another transaction, is written again: the run
/// goes on and does not end with the server's error. A trigger refuses the
/// first two writes. Its table keeps what a refused statement wrote, so it
/// counts them.
#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn the_run_goes_on_after_a_write_the_server_gave_up() {
    let store = store().await;
    renew::plant_an_earlier_row(&store).await;
    for statement in [
        "CREATE TABLE writes (n INT) ENGINE = MyISAM",
        "CREATE TRIGGER give_up BEFORE UPDATE ON devices FOR EACH ROW \
         BEGIN \
           INSERT INTO writes VALUES (1); \
           IF (SELECT COUNT(*) FROM writes) <= 2 THEN \
             SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO = 1213, MESSAGE_TEXT = 'given up'; \
           END IF; \
         END",
    ] {
        sqlx::raw_sql(statement)
            .execute(&store.pool)
            .await
            .expect("the server refuses the first writes");
    }

    let report = store.reseal_earlier_rows().await.expect("goes on");
    assert_eq!((report.resealed, report.changed), (1, 0));
    let writes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM writes")
        .fetch_one(&store.pool)
        .await
        .expect("a count");
    assert_eq!(writes, 3, "two refused and the one that stands");
}
