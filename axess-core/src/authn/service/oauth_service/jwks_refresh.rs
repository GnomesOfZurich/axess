//! Background JWKS refresh task.
//!
//! Spawns a periodic ticker that calls [`OAuthProvider::refresh_jwks`]
//! on every registered provider. Proactive: picks up IdP key rotations
//! without waiting for a back-channel logout to trip on a missing `kid`.
//!
//! Lifetime is owned by the caller via the returned [`JoinHandle`];
//! dropping the handle does NOT cancel the task (see the
//! [`AuthnService::spawn_jwks_refresh`] rustdoc).

use crate::authn::service::AuthnService;
use crate::authn::store::{FactorStore, IdentityStore};

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Refresh the JWKS of every registered OAuth provider, and of every
    /// tenant provider the tenant registry holds built, once and return
    /// the providers whose refresh failed, with their errors.
    ///
    /// This is the body of every tick of
    /// [`spawn_jwks_refresh`](Self::spawn_jwks_refresh), callable on its
    /// own: deterministic tests and schedulers that already own a timer call
    /// it directly instead of waiting on the spawned loop. Each provider
    /// applies its own refresh debounce on its own clock, so a call inside
    /// the debounce window is a cheap no-op for providers refreshed
    /// moments ago.
    ///
    /// ```
    /// # #[cfg(not(feature = "testing"))]
    /// # fn main() {}
    /// # #[cfg(feature = "testing")]
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use axess_core::{InMemoryBackend, authn::AuthnService, testing::oauth_provider::oauth_setup_provider_on};
    /// # use axess_testing::oauth_wiremock::{oauth_generate_rsa_keypair, oauth_mount_oidc_endpoints};
    /// # let clock = axess_clock::testing::MockClock::at_reference();
    /// # let idp = wiremock::MockServer::start().await;
    /// # oauth_mount_oidc_endpoints(&idp, &oauth_generate_rsa_keypair().1).await;
    /// # let provider = oauth_setup_provider_on(&idp.uri(), std::sync::Arc::new(clock.clone())).await;
    /// # let authn = AuthnService::builder_from_backend(InMemoryBackend::new())
    /// #     .with_oauth_provider(provider)
    /// #     .build();
    /// # let key_set_reads = async || {
    /// #     let requests = idp.received_requests().await.unwrap_or_default();
    /// #     requests.iter().filter(|request| request.url.path() == "/jwks").count()
    /// # };
    /// # let at_discovery = key_set_reads().await;
    /// // On a timer of the application's own:
    /// for (provider, error) in authn.refresh_all_jwks().await {
    ///     eprintln!("the key set of {provider} was not refreshed: {error}");
    /// }
    /// # assert_eq!(key_set_reads().await, at_discovery + 1);
    /// # idp.reset().await;
    /// # clock.advance(axess_clock::SignedDuration::minutes(2));
    /// # assert_eq!(authn.refresh_all_jwks().await.len(), 1, "the identity provider is down");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn refresh_all_jwks(
        &self,
    ) -> Vec<(std::sync::Arc<str>, axess_factors::oauth::OAuthError)> {
        let providers = live_providers(
            self.inner.oauth_providers.handle(),
            self.inner.tenant_oauth_providers.clone(),
        )();
        axess_factors::oauth::refresh_providers_jwks(&providers).await
    }

    /// Spawn a background task that periodically refreshes the JWKS for all
    /// registered OAuth providers.
    ///
    /// This proactively picks up IdP key rotations without waiting for a
    /// back-channel logout to fail on a missing `kid`.
    ///
    /// # Lifetime: call `.abort()` to stop
    ///
    /// **Dropping the returned [`tokio::task::JoinHandle`] does NOT cancel
    /// the task**: the spawned future keeps running and holds a strong
    /// `Arc` to every registered provider. Operators that bind the handle
    /// to `_jwks_task` and let it drop end up leaking the task and the
    /// provider Arcs for the rest of the process lifetime.
    ///
    /// To stop the task, hold the `JoinHandle` and call `.abort()` on
    /// shutdown, as the example does.
    ///
    /// # Runtime boundary
    ///
    /// The ticker is `tokio::time::interval` inside a `tokio::spawn`ed task,
    /// which sits outside the injected `Clock`: advancing a `MockClock`
    /// does not fire it. Code that needs to control when a refresh happens
    /// calls [`refresh_all_jwks`](Self::refresh_all_jwks) itself.
    ///
    /// For a more structured cancellation source, store a
    /// `tokio_util::sync::CancellationToken` alongside the task and have
    /// the loop poll it via `tokio::select!`.
    ///
    /// # Arguments
    ///
    /// * `interval`: how often to refresh (e.g. `Duration::from_secs(3600)` for hourly).
    ///   An interval shorter than
    ///   [`MIN_JWKS_REFRESH_INTERVAL`](axess_factors::oidc::MIN_JWKS_REFRESH_INTERVAL),
    ///   the refresh debounce of each provider, is raised to it with a
    ///   warning.
    ///
    /// # Example
    ///
    #[cfg_attr(feature = "testing", doc = "```")]
    #[cfg_attr(not(feature = "testing"), doc = "```ignore")]
    /// use axess_core::authn::AuthnService;
    /// use std::time::Duration;
    /// # use axess_core::testing::{MockFactorStore, MockIdentityStore};
    /// # use axess_factors::oauth::MockOAuthProvider;
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let (identity, factors) = (MockIdentityStore::new(), MockFactorStore::new());
    /// # let provider = MockOAuthProvider::new("sso");
    ///
    /// let authn = AuthnService::builder(identity, factors)
    ///     .with_oauth_provider(provider)
    ///     .build();
    ///
    /// // Refresh the key sets every hour. Keep the handle and abort on shutdown
    /// // (or this task lives forever).
    /// let jwks_task = authn.spawn_jwks_refresh(Duration::from_secs(3600));
    /// // On shutdown:
    /// jwks_task.abort();
    /// assert!(jwks_task.await.is_err_and(|ended| ended.is_cancelled()));
    /// # Ok(())
    /// # }
    /// ```
    pub fn spawn_jwks_refresh(&self, interval: std::time::Duration) -> tokio::task::JoinHandle<()> {
        spawn_refresh_loop(
            live_providers(
                self.inner.oauth_providers.handle(),
                self.inner.tenant_oauth_providers.clone(),
            ),
            interval,
        )
    }
}

/// A provider source that reads the live registries on every call, so a
/// reloaded provider is the one refreshed and a removed one is no longer
/// polled. It reads the service's own providers and the tenant providers the
/// tenant registry holds built. It holds the swap slot and the tenant
/// registry and not the service, so the loop never keeps the service alive.
pub(crate) fn live_providers(
    slot: std::sync::Arc<arc_swap::ArcSwap<crate::federation::oauth::OAuthProviderRegistry>>,
    tenants: Option<std::sync::Arc<dyn crate::federation::oauth_tenant::TenantOAuthProviders>>,
) -> impl Fn() -> Vec<std::sync::Arc<dyn axess_factors::oauth::OAuthProvider>> + Send + 'static {
    move || {
        let mut providers: Vec<_> = slot.load().values().cloned().collect();
        if let Some(tenants) = &tenants {
            providers.extend(tenants.built_providers());
        }
        providers
    }
}

/// The refresh loop: one pass over the providers `current` yields per
/// `interval`, the first pass one interval after the start. `current` is
/// called at the start of every pass, so the loop follows the live registry.
/// An interval shorter than the providers' refresh debounce
/// ([`MIN_JWKS_REFRESH_INTERVAL`](axess_factors::oidc::MIN_JWKS_REFRESH_INTERVAL))
/// is raised to it with a warning: a pass inside that window fetches
/// nothing, so a shorter interval only spins the loop, and a zero period
/// would panic inside the task and end the loop silently.
fn spawn_refresh_loop(
    current: impl Fn() -> Vec<std::sync::Arc<dyn axess_factors::oauth::OAuthProvider>> + Send + 'static,
    interval: std::time::Duration,
) -> tokio::task::JoinHandle<()> {
    let floor = axess_factors::oidc::MIN_JWKS_REFRESH_INTERVAL;
    let interval = if interval < floor {
        tracing::warn!(
            requested_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
            floor_secs = floor.as_secs(),
            "JWKS refresh interval below the floor; using the floor"
        );
        floor
    } else {
        interval
    };
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        // A stall (a suspended host, a slow refresh) makes ticks late; the
        // default Burst then fires every missed tick back to back at an
        // endpoint that rate-limits. Delay fires once and resumes the normal
        // spacing, as the axess-factors loop does.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await; // Skip the immediate first tick.
        loop {
            ticker.tick().await;
            let providers = current();
            axess_factors::oauth::refresh_providers_jwks(&providers).await;
        }
    })
}

#[cfg(test)]
mod tests;

/// A refresh loop owned by a built service: it is aborted when the last
/// clone of the service is dropped, so it never outlives the service that
/// started it.
pub(crate) struct JwksRefreshTask(tokio::task::JoinHandle<()>);

impl JwksRefreshTask {
    /// Start the loop on the current tokio runtime. Without a runtime
    /// nothing is started and a warning says so.
    pub(crate) fn start(
        current: impl Fn() -> Vec<std::sync::Arc<dyn axess_factors::oauth::OAuthProvider>>
        + Send
        + 'static,
        interval: std::time::Duration,
    ) -> Option<Self> {
        if tokio::runtime::Handle::try_current().is_err() {
            tracing::warn!(
                "with_jwks_refresh: no tokio runtime at build time; the JWKS refresh \
                 loop was not started"
            );
            return None;
        }
        Some(Self(spawn_refresh_loop(current, interval)))
    }
}

impl Drop for JwksRefreshTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}
