//! The store keeps the WebAuthn user handle a passkey registration mints: it
//! is stored once, never replaced, and read back with the user.

use axess::authn::{EntityState, IdentityAdmin, IdentityLookup, TenantId, User, UserId};
use axess_clock::testing::MockClock;
use axess_example_sqlite::models::backend::{OurBackend, seed};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::str::FromStr;
use std::sync::Arc;
use uuid::Uuid;

const TENANT: &str = "00000000-0000-0000-0000-000000000001";
const ALICE: &str = "00000000-0000-0000-0000-000000000010";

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
async fn a_handle_is_stored_once_and_read_back_with_the_user() {
    let backend = backend().await;
    let tenant = TenantId::try_new(TENANT).expect("tenant");
    let alice = UserId::try_new(ALICE).expect("user");
    let (first, second) = (Uuid::from_u128(1), Uuid::from_u128(2));

    let held = backend.assign_webauthn_id(&alice, first).await;
    assert_eq!(held.expect("assign"), Some(first));
    let held = backend.assign_webauthn_id(&alice, second).await;
    assert_eq!(held.expect("assign"), Some(first), "never replaced");

    let by_id = backend.get_user(&alice).await.expect("read").expect("user");
    assert_eq!(by_id.webauthn_id, Some(first));
    let found = backend.find_user(&by_id.identifier, &tenant).await;
    assert_eq!(found.expect("read").expect("user").webauthn_id, Some(first));
}

#[tokio::test]
async fn an_unknown_user_gets_no_handle() {
    let backend = backend().await;
    let nobody = UserId::from_uuid(Uuid::from_u128(0xdead));
    let held = backend.assign_webauthn_id(&nobody, Uuid::from_u128(1));
    assert_eq!(held.await.expect("assign"), None);
}

#[tokio::test]
async fn a_user_created_with_a_handle_keeps_it() {
    let backend = backend().await;
    let mut user = User::new(
        Uuid::from_u128(0xca401).to_string(),
        TENANT,
        "carol",
        "Carol",
        EntityState::Active,
        UserId::system(),
        MockClock::reference_time(),
    )
    .expect("user");
    user.webauthn_id = Some(Uuid::from_u128(3));
    let id = user.id;
    backend.create_user(user).await.expect("create");
    let stored = backend.get_user(&id).await.expect("read").expect("user");
    assert_eq!(stored.webauthn_id, Some(Uuid::from_u128(3)));
}
