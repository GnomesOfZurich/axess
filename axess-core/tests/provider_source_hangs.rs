#![cfg(all(feature = "testing", feature = "oauth"))]
//! A provider source that does not answer one read: the follower gives the read
//! up and asks again at the next poll.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axess_clock::testing::MockClock;
use axess_core::authn::service::AuthnService;
use axess_core::authn::service::provider_reload::{
    BuiltProvider, ProviderEntry, ProviderKey, ProviderSource, ProviderSourceError,
};
use axess_core::reload::{InProcessCoordinator, ReloadFuture};
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};

/// Never answers its first read, and every later one with nothing.
#[derive(Default)]
struct HangsOnce(AtomicUsize);

impl ProviderSource for HangsOnce {
    fn desired(&self) -> ReloadFuture<'_, Result<Vec<ProviderEntry>, ProviderSourceError>> {
        let first = self.0.fetch_add(1, Ordering::SeqCst) == 0;
        Box::pin(async move {
            if first {
                std::future::pending::<()>().await;
            }
            Ok(Vec::new())
        })
    }

    fn build<'a>(
        &'a self,
        key: &'a ProviderKey,
    ) -> ReloadFuture<'a, Result<BuiltProvider, ProviderSourceError>> {
        Box::pin(async move { Err(ProviderSourceError(format!("nothing for {key:?}"))) })
    }
}

#[tokio::test(start_paused = true)]
async fn a_source_that_never_answers_a_read_is_asked_again() {
    let bus = InProcessCoordinator::new(NonZeroUsize::MIN);
    let clock = MockClock::at_reference();
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let service = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock)
        .with_provider_coordinator(Arc::new(bus))
        .with_provider_validation_timeout(Duration::from_secs(5))
        .build();
    let source = Arc::new(HangsOnce::default());
    let follower = service
        .follow_provider_reloads(source.clone(), Duration::from_secs(60))
        .await
        .expect("a follower");

    tokio::time::sleep(Duration::from_secs(61)).await;

    assert_eq!(source.0.load(Ordering::SeqCst), 2, "the read at the poll");
    drop(follower);
}
