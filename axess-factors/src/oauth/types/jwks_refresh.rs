//! Refreshing providers' JWKS: one pass ([`refresh_providers_jwks`]) and a
//! background loop around it ([`spawn_jwks_refresh`]).
//!
//! # Runtime boundary
//!
//! [`refresh_providers_jwks`] has no timer, so under deterministic tests it
//! is the entry point: call it and the clock behind each provider's refresh
//! debounce decides what is fetched. [`spawn_jwks_refresh`] is the one piece
//! that waits on `tokio::time::interval` and `tokio::spawn`; that is runtime
//! plumbing outside the `Clock` seam, and a test advancing a `MockClock`
//! does not wake it.

use std::collections::HashMap;
use std::sync::Arc;

use super::error::OAuthError;
use super::provider::OAuthProvider;

/// The most bytes of a provider's name a log line keeps. A tenant's
/// provider is named by its tenant, so the name is written as every text
/// bound for a log line is: escaped and cut.
const PROVIDER_NAME_LOG_BYTES: usize = 128;

/// How many providers a pass refreshes at once.
pub const JWKS_REFRESH_CONCURRENCY: usize = 8;

/// Refresh the JWKS of every provider once, up to
/// [`JWKS_REFRESH_CONCURRENCY`] at a time, and return the providers whose
/// refresh failed with their errors.
///
/// A failure never stops the pass: each provider is attempted, and one that
/// hangs until its client timeout holds back its own slot only, not the
/// providers behind it. An empty result means every refresh succeeded (or
/// was coalesced by the provider's own debounce); a refresh that panicked is
/// a failure, reported under its provider's name. Failures are logged at
/// `warn`; the order of the returned failures is the order they finished in.
pub async fn refresh_providers_jwks(
    providers: &[Arc<dyn OAuthProvider>],
) -> Vec<(Arc<str>, OAuthError)> {
    let mut failures = Vec::new();
    let mut running = tokio::task::JoinSet::new();
    // The name of each running task, kept outside it: a task that panics
    // takes its provider with it, and its name is all that is left to report.
    let mut names: HashMap<tokio::task::Id, Arc<str>> = HashMap::new();
    let mut pending = providers.iter().cloned();
    loop {
        while running.len() < JWKS_REFRESH_CONCURRENCY
            && let Some(provider) = pending.next()
        {
            let name = provider.name().clone();
            let handle = running.spawn(async move {
                let outcome = provider.refresh_jwks().await;
                (provider, outcome)
            });
            names.insert(handle.id(), name);
        }
        let Some(done) = running.join_next_with_id().await else {
            break;
        };
        let (provider, outcome) = match done {
            Ok((id, finished)) => {
                names.remove(&id);
                finished
            }
            // A refresh that panicked (or was cancelled) is its provider's
            // failure: reported, never counted as a success.
            Err(ended) => {
                let name = names
                    .remove(&ended.id())
                    .unwrap_or_else(|| Arc::from("unknown provider"));
                tracing::warn!(
                    provider = %crate::log_text::log_safe(&name, PROVIDER_NAME_LOG_BYTES),
                    "JWKS refresh task ended abnormally; will retry next tick"
                );
                failures.push((
                    name,
                    OAuthError::Discovery("the JWKS refresh did not complete".to_string()),
                ));
                continue;
            }
        };
        match outcome {
            Ok(()) => tracing::debug!(
                provider = %crate::log_text::log_safe(provider.name(), PROVIDER_NAME_LOG_BYTES),
                "JWKS refresh ok"
            ),
            Err(e) => {
                tracing::warn!(
                    provider = %crate::log_text::log_safe(provider.name(), PROVIDER_NAME_LOG_BYTES),
                    error = %e,
                    "JWKS refresh failed; will retry next tick"
                );
                failures.push((provider.name().clone(), e));
            }
        }
    }
    failures
}

/// `interval`, raised to [`MIN_JWKS_REFRESH_INTERVAL`] with a warning when it
/// is shorter.
///
/// A refresh inside that window is coalesced by the provider's own debounce,
/// so a shorter interval buys no fresher keys and only spins the loop. A
/// zero interval would panic inside the spawned task
/// (`tokio::time::interval` refuses a zero period) and end the loop
/// silently.
///
/// [`MIN_JWKS_REFRESH_INTERVAL`]: crate::oidc::MIN_JWKS_REFRESH_INTERVAL
pub(crate) fn refresh_interval_at_floor(interval: std::time::Duration) -> std::time::Duration {
    let floor = crate::oidc::MIN_JWKS_REFRESH_INTERVAL;
    if interval < floor {
        tracing::warn!(
            requested_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
            floor_secs = floor.as_secs(),
            "JWKS refresh interval below the floor; using the floor"
        );
        floor
    } else {
        interval
    }
}

/// The refresh ticker. A stall (a suspended host, a long GC, a busy runtime)
/// makes ticks late; the default `Burst` behaviour then fires every missed
/// tick back to back, which is a burst of requests to an endpoint that
/// rate-limits. `Delay` fires once and resumes the normal spacing.
fn refresh_ticker(interval: std::time::Duration) -> tokio::time::Interval {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker
}

/// Spawn a background task that periodically calls
/// [`OAuthProvider::refresh_jwks`] on `provider`.
///
/// IdPs publish their signing keys at a `jwks_uri`; rotated keys appear
/// there and verifiers must re-fetch to keep validating fresh tokens.
/// In-process JWKS is otherwise refreshed lazily: when a token arrives
/// signed by an unknown `kid` and the cache returns
/// [`OAuthError::UnknownKid`](super::error::OAuthError::UnknownKid), the
/// caller is expected to refresh and retry. That works but adds latency
/// on the *first* request after a key rotation. A scheduled refresh
/// keeps the cache warm so the next rotation is invisible to users.
///
/// # Sizing the interval
///
/// Most IdPs rotate signing keys daily to weekly. A 1-hour interval
/// is the sweet spot: fast enough that key rotations are reflected
/// before any cached old keys would be used to verify new tokens,
/// slow enough that a single transient JWKS fetch failure has many
/// retries before the cache goes stale. **Do not poll faster than
/// every 5 minutes**; most IdPs rate-limit JWKS endpoints. An interval
/// shorter than [`MIN_JWKS_REFRESH_INTERVAL`](crate::oidc::MIN_JWKS_REFRESH_INTERVAL),
/// the refresh debounce of each provider, is raised to it with a warning.
///
/// # Returned handle
///
/// Dropping the returned [`tokio::task::JoinHandle`] does NOT stop the
/// loop; it keeps running and holds `provider`. Keep the handle for the
/// lifetime of the application and call `abort()` on it at shutdown; see
/// the OPERATIONS.md "Graceful shutdown" section.
///
/// Errors from `refresh_jwks` are logged at `warn` and swallowed;
/// the loop keeps running so a transient IdP outage does not
/// permanently halt refresh. Each tick is one
/// [`refresh_providers_jwks`] pass over `provider`.
///
/// This function is runtime-boundary code: the tick comes from
/// `tokio::time::interval`, not from an injected `Clock`.
///
#[cfg_attr(feature = "testing", doc = "```")]
#[cfg_attr(not(feature = "testing"), doc = "```ignore")]
/// use axess_factors::oauth::spawn_jwks_refresh;
/// use std::{sync::Arc, time::Duration};
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// # let provider = axess_factors::oauth::MockOAuthProvider::new("sso");
///
/// // `provider` is what `OAuthProviderBuilder::build` returned.
/// let provider = Arc::new(provider);
/// let refresh_task = spawn_jwks_refresh(provider.clone(), Duration::from_secs(3600));
///
/// // At shutdown:
/// refresh_task.abort();
/// # assert!(refresh_task.await.is_err_and(|e| e.is_cancelled()));
/// # assert_eq!(Arc::strong_count(&provider), 1);
/// # }
/// ```
pub fn spawn_jwks_refresh(
    provider: Arc<dyn OAuthProvider>,
    interval: std::time::Duration,
) -> tokio::task::JoinHandle<()> {
    let interval = refresh_interval_at_floor(interval);
    tokio::spawn(async move {
        let mut ticker = refresh_ticker(interval);
        // Skip the immediate first tick; discovery just ran, JWKS is fresh.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            refresh_providers_jwks(std::slice::from_ref(&provider)).await;
        }
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ticker_tests {
    use super::*;
    use tokio::time::MissedTickBehavior;

    /// A late tick must not be followed by a burst of the ticks it missed.
    #[tokio::test]
    async fn the_refresh_ticker_delays_after_a_stall() {
        let ticker = refresh_ticker(std::time::Duration::from_secs(3600));
        assert_eq!(ticker.missed_tick_behavior(), MissedTickBehavior::Delay);
    }
}
