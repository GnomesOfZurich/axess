//! Code over any backend names the key/value surface through the facade.
#![cfg(all(feature = "memory", feature = "testing"))]

use axess::store::{MemoryStore, Store, StoreError};
use axess::testing::MockClock;
use std::sync::Arc;
use std::time::Duration;

async fn kept<S: Store<String, u32>>(store: &S, key: &str) -> Result<Option<u32>, S::Error> {
    let key = key.to_owned();
    store.put(&key, &7, Duration::from_secs(60)).await?;
    store.get(&key).await
}

#[tokio::test]
async fn a_function_over_any_store_is_written_with_the_facade() {
    let store: MemoryStore<String, u32> =
        MemoryStore::new().with_clock(Arc::new(MockClock::at_reference()));
    assert_eq!(kept(&store, "seven").await, Ok(Some(7)));
    let none: Option<StoreError<std::io::Error>> = None;
    assert!(none.is_none());
}
