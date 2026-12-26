//! What the double answers for the store inside without making a call.

use super::*;
use crate::session::crypto::{CryptoError, SessionCrypto};
use crate::session::storage::session_codec::SqlStoreError;
use crate::session::storage::sqlite::SqliteSessionStore;

type Double = StoreDouble<SqliteSessionStore>;

/// The size of a row is the store's to say, and whether a row can be read is
/// said by the store whose error it is: a call the hook failed is an outage.
#[tokio::test]
async fn the_double_asks_the_store_inside() {
    let pool = sqlx::SqlitePool::connect_lazy("sqlite::memory:").unwrap();
    let store = SqliteSessionStore::new(pool, SessionCrypto::new(crate::testing::test_key(7)));
    let row = store.max_row_bytes();
    assert!(row.is_some());
    assert_eq!(StoreDouble::over(store).max_row_bytes(), row);

    let unreadable = SqlStoreError::Crypto(CryptoError::Failed);
    let of_the_store = SqlStoreError::Unsupported("a call it does not have");
    assert!(Double::is_unreadable_row(&StoreDoubleError::Store(
        unreadable
    )));
    assert!(!Double::is_unreadable_row(&StoreDoubleError::Store(
        of_the_store
    )));
    assert!(!Double::is_unreadable_row(&StoreDoubleError::Injected(
        "down"
    )));
}
