//! A crash between two statements of a store's `init_schema` leaves the
//! statements before it applied and the ones after it not. Every statement
//! creates or drops what it names only where that is still to be done, so
//! the next `init_schema` finishes the schema.
//! [`init_finishes_every_partial_schema`] shows it for each point a crash
//! could stop at, against any backend's [`Catalog`].

/// What a backend's catalog says about the schema a test works in.
pub(crate) trait Catalog {
    /// Every table's columns, every index and every constraint, as text,
    /// sorted: two equal descriptions are one schema.
    async fn describe(&self) -> Vec<String>;

    /// The names of the tables and of the indexes a statement of its own
    /// creates (not the one a table's primary key makes), sorted.
    async fn created_names(&self) -> Vec<String>;

    /// Drop the table or index called `name`.
    async fn drop_object(&self, name: &str);
}

/// Run `init`, then, for each object `created` lists (by name, in the order
/// `init`'s statements create them), drop it and every object after it, as
/// a crash before the statement that creates it would leave the schema, and
/// check that `init` run again restores the schema it made the first time.
/// Last, run `init` over the whole schema, as the next startup does: a crash
/// after the last statement. Only the statements before a crash point find
/// their objects already there, so only this point checks that the last
/// statement does too.
///
/// # Panics
///
/// When `created` does not name exactly the objects `init` makes, when a
/// drop leaves the schema unchanged, or when an `init` after a crash fails
/// or leaves the schema other than whole.
pub(crate) async fn init_finishes_every_partial_schema<C, I, F>(
    catalog: &C,
    created: &[&str],
    init: I,
) where
    C: Catalog,
    I: Fn() -> F,
    F: Future<Output = Result<(), sqlx::Error>>,
{
    init().await.expect("init_schema on an empty schema");
    let whole = catalog.describe().await;
    let mut listed: Vec<String> = created.iter().map(|name| (*name).to_owned()).collect();
    listed.sort();
    assert_eq!(
        catalog.created_names().await,
        listed,
        "the list names every object init_schema creates"
    );
    for cut in 0..=created.len() {
        let crash = created.get(cut).map_or_else(
            || "after the last statement".to_owned(),
            |first_missing| format!("before {first_missing}"),
        );
        for name in created[cut..].iter().rev() {
            catalog.drop_object(name).await;
        }
        if cut < created.len() {
            assert_ne!(
                catalog.describe().await,
                whole,
                "the drops for a crash {crash} change the schema"
            );
        }
        init()
            .await
            .unwrap_or_else(|e| panic!("init_schema after a crash {crash}: {e}"));
        assert_eq!(
            catalog.describe().await,
            whole,
            "init_schema after a crash {crash} leaves the schema whole"
        );
    }
}

/// Sorted, so that a description does not depend on the order the server
/// lists its rows in or on its collation.
fn sorted(mut rows: Vec<String>) -> Vec<String> {
    rows.sort();
    rows
}

/// A drop statement for `name`, one of the literal names a test lists,
/// never input.
fn drop_statement(kind: &str, name: &str) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(format!("DROP {kind} {name}"))
}

/// The catalog of an SQLite database.
#[cfg(any(feature = "sqlite", feature = "sqlite-unbundled"))]
pub(crate) struct SqliteCatalog<'a>(pub(crate) &'a sqlx::SqlitePool);

#[cfg(any(feature = "sqlite", feature = "sqlite-unbundled"))]
impl Catalog for SqliteCatalog<'_> {
    async fn describe(&self) -> Vec<String> {
        let rows: Vec<(String, String, String, Option<String>)> =
            sqlx::query_as("SELECT type, name, tbl_name, sql FROM sqlite_master")
                .fetch_all(self.0)
                .await
                .expect("read sqlite_master");
        sorted(
            rows.into_iter()
                .map(|(kind, name, table, sql)| {
                    format!("{kind} {name} on {table}: {}", sql.unwrap_or_default())
                })
                .collect(),
        )
    }

    async fn created_names(&self) -> Vec<String> {
        sorted(
            sqlx::query_scalar(
                "SELECT name FROM sqlite_master \
                 WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
            )
            .fetch_all(self.0)
            .await
            .expect("read sqlite_master"),
        )
    }

    async fn drop_object(&self, name: &str) {
        let kind: String = sqlx::query_scalar("SELECT type FROM sqlite_master WHERE name = ?1")
            .bind(name)
            .fetch_one(self.0)
            .await
            .unwrap_or_else(|e| panic!("{name} is in sqlite_master: {e}"));
        sqlx::query(drop_statement(&kind, name))
            .execute(self.0)
            .await
            .unwrap_or_else(|e| panic!("drop {kind} {name}: {e}"));
    }
}

/// The catalog of the PostgreSQL (or CockroachDB) schema a connection's
/// `search_path` names first.
#[cfg(feature = "postgres")]
pub(crate) struct PostgresCatalog<'a>(pub(crate) &'a sqlx::PgPool);

#[cfg(feature = "postgres")]
impl PostgresCatalog<'_> {
    async fn strings(&self, sql: &'static str) -> Vec<String> {
        sqlx::query_scalar(sql)
            .fetch_all(self.0)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
    }
}

#[cfg(feature = "postgres")]
impl Catalog for PostgresCatalog<'_> {
    async fn describe(&self) -> Vec<String> {
        let mut rows = self
            .strings(
                "SELECT table_name::text || '.' || column_name::text || ' ' || data_type::text \
                 || ' ' || is_nullable::text \
                 FROM information_schema.columns WHERE table_schema = current_schema()",
            )
            .await;
        rows.extend(
            self.strings(
                "SELECT indexdef::text FROM pg_indexes WHERE schemaname = current_schema()",
            )
            .await,
        );
        rows.extend(
            self.strings(
                "SELECT c.conname::text || ' ' || pg_get_constraintdef(c.oid)::text \
                 FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace \
                 WHERE n.nspname = current_schema()",
            )
            .await,
        );
        sorted(rows)
    }

    async fn created_names(&self) -> Vec<String> {
        let mut names = self
            .strings(
                "SELECT table_name::text FROM information_schema.tables \
                 WHERE table_schema = current_schema()",
            )
            .await;
        names.extend(
            self.strings(
                "SELECT indexname::text FROM pg_indexes WHERE schemaname = current_schema() \
                 AND indexname NOT IN (SELECT c.conname FROM pg_constraint c \
                 JOIN pg_namespace n ON n.oid = c.connamespace \
                 WHERE n.nspname = current_schema())",
            )
            .await,
        );
        sorted(names)
    }

    async fn drop_object(&self, name: &str) {
        let is_table: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_name = $1)",
        )
        .bind(name)
        .fetch_one(self.0)
        .await
        .unwrap_or_else(|e| panic!("look {name} up: {e}"));
        let kind = if is_table { "TABLE" } else { "INDEX" };
        sqlx::query(drop_statement(kind, name))
            .execute(self.0)
            .await
            .unwrap_or_else(|e| panic!("drop {kind} {name}: {e}"));
    }
}

/// The catalog of the MySQL database a pool connects to. MySQL declares
/// its indexes inside `CREATE TABLE`, so every object a statement of its
/// own creates is a table. Only the device store's schema has more than
/// one statement on MySQL, so only its test uses this.
#[cfg(all(feature = "device", feature = "mysql"))]
pub(crate) struct MysqlCatalog<'a>(pub(crate) &'a sqlx::MySqlPool);

#[cfg(all(feature = "device", feature = "mysql"))]
impl MysqlCatalog<'_> {
    async fn strings(&self, sql: &'static str) -> Vec<String> {
        sqlx::query_scalar(sql)
            .fetch_all(self.0)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
    }
}

#[cfg(all(feature = "device", feature = "mysql"))]
impl Catalog for MysqlCatalog<'_> {
    async fn describe(&self) -> Vec<String> {
        let mut rows = self
            .strings(
                "SELECT CAST(CONCAT_WS(' ', table_name, column_name, column_type, is_nullable, \
                 IFNULL(collation_name, '')) AS CHAR) \
                 FROM information_schema.columns WHERE table_schema = DATABASE()",
            )
            .await;
        rows.extend(
            self.strings(
                "SELECT CAST(CONCAT_WS(' ', s.table_name, s.index_name, s.non_unique, \
                 s.seq_in_index, s.column_name, IFNULL(s.collation, '')) AS CHAR) \
                 FROM information_schema.statistics s WHERE s.table_schema = DATABASE()",
            )
            .await,
        );
        rows.extend(
            self.strings(
                "SELECT CAST(CONCAT_WS(' ', constraint_name, table_name, referenced_table_name, \
                 delete_rule) AS CHAR) \
                 FROM information_schema.referential_constraints \
                 WHERE constraint_schema = DATABASE()",
            )
            .await,
        );
        sorted(rows)
    }

    async fn created_names(&self) -> Vec<String> {
        sorted(
            self.strings(
                "SELECT CAST(table_name AS CHAR) FROM information_schema.tables \
                 WHERE table_schema = DATABASE()",
            )
            .await,
        )
    }

    async fn drop_object(&self, name: &str) {
        sqlx::query(drop_statement("TABLE", name))
            .execute(self.0)
            .await
            .unwrap_or_else(|e| panic!("drop table {name}: {e}"));
    }
}
