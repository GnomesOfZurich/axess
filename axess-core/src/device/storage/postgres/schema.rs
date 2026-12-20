//! The PostgreSQL schema: the call that creates the tables and indexes.

use super::PostgresDeviceStore;

impl PostgresDeviceStore {
    /// Create the tables and indexes that are missing, and drop the indexes
    /// earlier releases made that these replace. Idempotent: safe to call on
    /// every startup.
    ///
    /// The statements run one by one, not in one transaction: CockroachDB,
    /// which this store also serves, by default commits an open transaction
    /// before each schema change (its autocommit_before_ddl session
    /// setting). Each statement acts only where its work is still to be done
    /// (`IF NOT EXISTS`, `IF EXISTS`), so a crash part-way leaves the
    /// statements before it applied, and the next call finishes the schema.
    pub async fn init_schema(&self) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS devices (
                tenant_id        TEXT   NOT NULL,
                id               TEXT   NOT NULL,
                user_id          TEXT,
                trust_level      TEXT   NOT NULL,
                fingerprint_hash BYTEA  NOT NULL,
                first_seen_at    BIGINT NOT NULL,
                last_seen_at     BIGINT NOT NULL,
                revoked_at       BIGINT,
                demoted_at       BIGINT,
                bindings         TEXT   NOT NULL,
                PRIMARY KEY (tenant_id, id)
            )
            "#,
        )
        .execute(&self.pool)
        .await?;

        // Serves `find_by_fingerprint` in sorted order, so the newest sighting
        // is the first entry of the range instead of the winner of a sort over
        // every device that shares the fingerprint. It replaces the plain
        // `(tenant_id, fingerprint_hash)` index of earlier releases, which it
        // covers as a prefix.
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_devices_fingerprint_seen \
             ON devices (tenant_id, fingerprint_hash, last_seen_at DESC, id)",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query("DROP INDEX IF EXISTS idx_devices_fingerprint")
            .execute(&self.pool)
            .await?;
        // The retention sweep reads by level and age: `Trusted` and `Seen`
        // rows by `last_seen_at`, `Revoked` rows by `revoked_at`.
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_devices_sweep \
             ON devices (tenant_id, trust_level, last_seen_at)",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_devices_revoked_at \
             ON devices (tenant_id, revoked_at) WHERE trust_level = 'Revoked'",
        )
        .execute(&self.pool)
        .await?;
        // Serve the lookups of one user's devices in the order they return
        // them, the `id` tie-break included, so a user with many devices
        // costs no sort. They replace `idx_devices_user` and
        // `idx_devices_user_fingerprint` of earlier releases, which stop
        // before `id`: `IF NOT EXISTS` never changes an index that exists,
        // so the new ones have names of their own, and the old ones are
        // dropped once the new ones stand.
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_devices_user_seen \
             ON devices (tenant_id, user_id, last_seen_at DESC, id)",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_devices_user_fingerprint_seen \
             ON devices (tenant_id, user_id, fingerprint_hash, last_seen_at DESC, id)",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query("DROP INDEX IF EXISTS idx_devices_user")
            .execute(&self.pool)
            .await?;
        sqlx::query("DROP INDEX IF EXISTS idx_devices_user_fingerprint")
            .execute(&self.pool)
            .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS device_bindings_refresh (
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                family_id TEXT NOT NULL,
                PRIMARY KEY (tenant_id, device_id, family_id),
                FOREIGN KEY (tenant_id, device_id)
                    REFERENCES devices (tenant_id, id) ON DELETE CASCADE
            )
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_device_bindings_refresh_family \
             ON device_bindings_refresh (tenant_id, family_id)",
        )
        .execute(&self.pool)
        .await?;

        Ok(())
    }
}
