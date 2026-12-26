//! The readiness probe answers in bounded time, also when the database does
//! not.

use axess::{HealthCheck, HealthStatus};
use axess_clock::testing::MockClock;
use axess_example_sqlite::models::backend::{HEALTH_CHECK_LIMIT, OurBackend};
use sqlx::sqlite::SqlitePoolOptions;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn a_probe_of_a_busy_pool_is_unhealthy_within_its_limit() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("connect");
    let backend = OurBackend::new(pool.clone()).with_clock(Arc::new(MockClock::at_reference()));
    assert_eq!(backend.check().await, HealthStatus::Healthy);

    // The one connection is in use, so the probe gets none.
    let busy = pool.acquire().await.expect("the connection");
    let answer = tokio::time::timeout(HEALTH_CHECK_LIMIT + Duration::from_secs(3), backend.check())
        .await
        .expect("the probe answers before a load balancer gives up");
    assert!(answer.is_unhealthy(), "{answer:?}");

    drop(busy);
    assert_eq!(backend.check().await, HealthStatus::Healthy);
}
