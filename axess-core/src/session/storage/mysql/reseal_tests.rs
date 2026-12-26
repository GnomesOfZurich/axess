//! The sweep that re-seals every session row, against a real server, ignored
//! by default (`MYSQL_URL`).

use super::*;
use crate::session::storage::sql_helpers::reseal::contract::{self, Rows};
use crate::testing::sql_live;

async fn store() -> MysqlSessionStore {
    let store = MysqlSessionStore::new(sql_live::mysql_pool(4).await, contract::crypto());
    store.init_schema().await.expect("init_schema");
    store
}

impl Rows for MysqlSessionStore {
    async fn plant(&self, id: &str, binary: Option<Vec<u8>>, expires_at: i64) {
        sqlx::query("INSERT INTO sessions (id, data, data_bin, expires_at) VALUES (?, '', ?, ?)")
            .bind(id)
            .bind(binary)
            .bind(expires_at)
            .execute(&self.pool)
            .await
            .expect("planted");
    }

    async fn rows(&self) -> Vec<(String, Option<Vec<u8>>, i64)> {
        sqlx::query_as("SELECT id, data_bin, expires_at FROM sessions ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .expect("rows")
    }

    async fn sweep(&self) -> Result<RowResealReport, SqlStoreError> {
        self.reseal_earlier_rows().await
    }
}

#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn the_sweep_moves_every_row_once() {
    contract::moves_every_row_once(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn the_sweep_moves_more_than_a_page() {
    contract::moves_more_than_a_page(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn the_sweep_goes_on_after_an_interruption() {
    let store = store().await;
    contract::goes_on_after_an_interruption(
        &store,
        async |id: &str| {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE sessions ADD CONSTRAINT stop \
                     CHECK (id <> '{id}' OR SUBSTRING(data_bin, 4, 1) = 0x82)"
            )))
            .execute(&store.pool)
            .await
            .expect("a constraint");
        },
        async || {
            sqlx::query("ALTER TABLE sessions DROP CONSTRAINT stop")
                .execute(&store.pool)
                .await
                .expect("dropped");
        },
    )
    .await;
}

/// A row whose write the server refuses with SQLSTATE 40001, the answer to a
/// statement it gives up for another transaction, is written again: the run
/// goes on and does not end with the server's error. A trigger refuses the
/// first two writes. Its table keeps what a refused statement wrote, so it
/// counts them.
#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn the_sweep_goes_on_after_a_write_the_server_gave_up() {
    let store = store().await;
    contract::plant_an_earlier_row(&store).await;
    for statement in [
        "CREATE TABLE writes (n INT) ENGINE = MyISAM",
        "CREATE TRIGGER give_up BEFORE UPDATE ON sessions FOR EACH ROW \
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
