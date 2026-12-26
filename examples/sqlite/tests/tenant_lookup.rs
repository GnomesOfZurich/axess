//! `IdentityLookup::get_user_tenant` against the real SQL path: it selects the
//! tenant column alone, which is all the session validator's per-request
//! cross-check needs.

use axess::authn::{IdentityLookup, TenantId, UserId};
use axess_clock::testing::MockClock;
use axess_example_sqlite::models::backend::{OurBackend, seed};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::str::FromStr;

const ALICE: &str = "00000000-0000-0000-0000-000000000010";
const TENANT: &str = "00000000-0000-0000-0000-000000000001";

async fn pool(clock: &MockClock) -> sqlx::SqlitePool {
    let opts = SqliteConnectOptions::from_str("sqlite::memory:")
        .expect("in-memory url")
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("connect in-memory sqlite");
    sqlx::migrate!().run(&pool).await.expect("migrations");
    seed(
        clock,
        &pool,
        &axess::authn::FactorSecretCipher::new(*b"0123456789abcdef0123456789abcdeF")
            .with_clock(std::sync::Arc::new(clock.clone())),
    )
    .await
    .expect("seed");
    pool
}

#[tokio::test]
async fn the_tenant_is_read_without_loading_the_user() {
    let clock = MockClock::at_reference();
    let pool = pool(&clock).await;
    let backend = OurBackend::new(pool.clone()).with_clock(std::sync::Arc::new(clock.clone()));
    let alice = UserId::try_new(ALICE).expect("user id");
    let tenant = TenantId::try_new(TENANT).expect("tenant id");

    assert_eq!(
        backend.get_user_tenant(&alice).await.expect("lookup"),
        Some(tenant)
    );

    // A column the full user row needs and the tenant lookup does not. The
    // full read would panic decoding it; the narrow one never touches it.
    sqlx::query("UPDATE users SET created_by = 'not a user id' WHERE id = ?1")
        .bind(ALICE)
        .execute(&pool)
        .await
        .expect("corrupt an unrelated column");
    assert_eq!(
        backend.get_user_tenant(&alice).await.expect("lookup"),
        Some(TenantId::try_new(TENANT).expect("tenant id")),
        "only users.tenant_id is read"
    );

    let nobody = UserId::try_new("00000000-0000-0000-0000-0000000000ff").expect("user id");
    assert_eq!(
        backend.get_user_tenant(&nobody).await.expect("lookup"),
        None
    );
}

/// The default tenant is the one the application signs its users up in, not
/// the reserved system tenant the schema inserts before it.
#[tokio::test]
async fn the_default_tenant_is_not_the_system_tenant() {
    let clock = MockClock::at_reference();
    let pool = pool(&clock).await;
    let backend = OurBackend::new(pool).with_clock(std::sync::Arc::new(clock.clone()));
    let tenant = backend.default_tenant().await.expect("lookup");
    assert_eq!(tenant.id, TenantId::try_new(TENANT).expect("tenant id"));
}
