//! The sweep that re-seals every session row, against a real server, ignored
//! by default (`POSTGRES_URL`).

use super::*;
use crate::session::storage::sql_helpers::reseal::contract::{self, Rows};
use crate::testing::sql_live;

async fn store() -> PostgresSessionStore {
    let store = PostgresSessionStore::new(sql_live::postgres_pool(4).await, contract::crypto());
    store.init_schema().await.expect("init_schema");
    store
}

impl Rows for PostgresSessionStore {
    async fn plant(&self, id: &str, binary: Option<Vec<u8>>, expires_at: i64) {
        sqlx::query(
            "INSERT INTO sessions (id, data, data_bin, expires_at) VALUES ($1, '', $2, $3)",
        )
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
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn the_sweep_moves_every_row_once() {
    contract::moves_every_row_once(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn the_sweep_moves_more_than_a_page() {
    contract::moves_more_than_a_page(&store().await).await;
}

#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn the_sweep_goes_on_after_an_interruption() {
    let store = store().await;
    contract::goes_on_after_an_interruption(
        &store,
        async |id: &str| {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE sessions ADD CONSTRAINT stop \
                     CHECK (id <> '{id}' OR get_byte(data_bin, 3) = 130) NOT VALID"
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
