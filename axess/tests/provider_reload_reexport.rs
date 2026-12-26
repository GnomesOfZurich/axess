//! What *Live provider reload* (`docs/authentication/live-provider-reload.md`)
//! names is named by the facade: a source of provider configuration, the
//! coordinator beside it, the live tenant registry and the change with its
//! refusal.
#![cfg(feature = "oauth")]

use std::num::NonZeroUsize;
use std::sync::Arc;

use axess::authn::provider_reload::{
    BuiltProvider, ProviderChange, ProviderChangeError, ProviderChangeKind, ProviderEntry,
    ProviderKey, ProviderReloadError, ProviderSource, ProviderSourceError,
};
use axess::federation::oauth::LiveTenantOAuthProviders;
use axess::reload::{InProcessCoordinator, ReloadCoordinator, ReloadFuture};

/// A source that lists one provider and cannot build it.
struct Listed(ProviderKey);

impl ProviderSource for Listed {
    fn desired(&self) -> ReloadFuture<'_, Result<Vec<ProviderEntry>, ProviderSourceError>> {
        let entry = ProviderEntry {
            key: self.0.clone(),
            revision: "1".into(),
        };
        Box::pin(async move { Ok(vec![entry]) })
    }

    fn build<'a>(
        &'a self,
        key: &'a ProviderKey,
    ) -> ReloadFuture<'a, Result<BuiltProvider, ProviderSourceError>> {
        Box::pin(async move { Err(ProviderSourceError(key.label())) })
    }
}

/// What an administrator is told of a provider change.
fn told(change: Result<ProviderChange, ProviderChangeError>) -> &'static str {
    match change {
        Ok(change) if change.kind == ProviderChangeKind::Removed => "removed",
        Ok(_) => "installed",
        Err(ProviderChangeError::Refused(ProviderReloadError::TimedOut { .. })) => "too slow",
        Err(_) => "refused",
    }
}

#[tokio::test]
async fn a_provider_source_is_written_against_the_facade_alone() {
    let key = ProviderKey::OAuth {
        tenant: None,
        name: "sso".into(),
    };
    let source: Arc<dyn ProviderSource> = Arc::new(Listed(key.clone()));
    let listed = source.desired().await.expect("the source answers");
    assert_eq!(listed[0].key, key);
    assert!(source.build(&key).await.is_err());

    let coordinator: Arc<dyn ReloadCoordinator> =
        Arc::new(InProcessCoordinator::new(NonZeroUsize::MIN));
    assert!(coordinator.subscribe().await.is_ok());
    assert!(Arc::new(LiveTenantOAuthProviders::new()).is_empty());
    let change = ProviderChange {
        key,
        kind: ProviderChangeKind::Removed,
        announced: false,
    };
    assert_eq!(told(Ok(change)), "removed");
}
