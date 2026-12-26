//! A user is not created under an id the platform reserves, whichever form
//! asked for it.

use axess::authn::{EntityState, IdentityAdmin, IdentityLookup, TenantId, User, UserId};
use axess_clock::testing::MockClock;
use axess_example_sqlite::models::backend::{OurBackend, seed};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::str::FromStr;
use std::sync::Arc;
use uuid::Uuid;

const TENANT: &str = "00000000-0000-0000-0000-000000000001";

async fn backend() -> OurBackend {
    let clock = MockClock::at_reference();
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
        &clock,
        &pool,
        &axess::authn::FactorSecretCipher::new(*b"0123456789abcdef0123456789abcdeF")
            .with_clock(Arc::new(clock.clone())),
    )
    .await
    .expect("seed");
    OurBackend::new(pool).with_clock(Arc::new(clock))
}

#[tokio::test]
async fn a_reserved_user_or_tenant_id_is_refused() {
    let backend = backend().await;
    let ordinary = Uuid::from_u128(0xca401).to_string();
    let system_user = UserId::system().to_string();
    let system_tenant = TenantId::system().to_string();
    for (user, tenant) in [
        (system_user.as_str(), TENANT),
        (ordinary.as_str(), system_tenant.as_str()),
    ] {
        let user = User::new(
            user,
            tenant,
            "carol",
            "Carol",
            EntityState::Active,
            UserId::system(),
            MockClock::reference_time(),
        )
        .expect("user");
        let tenant = user.tenant_id;
        let refused = backend.create_user(user).await;
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.to_string().contains("reserved")),
            "{refused:?}"
        );
        let stored = backend.find_user("carol", &tenant).await.expect("read");
        assert!(stored.is_none(), "nothing is written");
    }
}
