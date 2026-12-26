//! Live policy reload: replace the Cedar policy set of a running
//! [`AuthzStore`] without a restart.
//!
//! The design, the invariants and the failure modes are in the book chapter
//! "Live policy reload". In short:
//!
//! - [`AuthzStore::reload_policies`] compiles the new text, validates it
//!   against the new schema, checks the entity provider against that schema,
//!   and only then swaps the set the next decision uses. A refusal leaves the
//!   previous set in force.
//! - After a swap the store drops the caches registered with
//!   [`AuthzStore::with_cache_invalidator`] and, when a [`ReloadCoordinator`]
//!   is set, announces the new digest to the other instances.
//! - [`AuthzStore::follow_reloads`] is the receiving side: on a notice, and on
//!   a poll, it re-reads a [`PolicySource`] the adopter supplies and applies
//!   what differs. A notice carries no policy.

mod follower;

use std::error::Error as StdError;
use std::sync::Arc;
use std::time::Duration;

use tracing::{Instrument as _, error, info, warn};

#[cfg(feature = "valkey")]
#[cfg_attr(docsrs, doc(cfg(feature = "valkey")))]
pub use crate::reload::ValkeyReloadCoordinator;
pub use crate::reload::{
    CoordinationError, InProcessCoordinator, ReloadCoordinator, ReloadFuture, ReloadNotice,
    ReloadReceiver,
};
pub use follower::{PolicyBundle, PolicySource, ReloadFollower, ReloadOrigin, VersionedBundle};

use super::{
    cache::CacheInvalidator,
    error::AuthzError,
    provider::AuthzEntityProvider,
    session::AuthzStore,
    store::{PolicyEvaluator, PolicyStore, policy_store_of},
};
use crate::metrics::MetricSinks;

/// What a successful [`AuthzStore::reload_policies`] did.
///
/// The swap is the part that cannot be half done; the two steps after it can
/// fail without undoing it, and say so here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reloaded {
    /// The digest of the policy set now in force, see
    /// [`policy_set_digest`](super::store::policy_set_digest).
    pub digest: String,
    /// Whether every registered cache dropped its entries. `false` means at
    /// least one failed; its entries age out by their TTL.
    pub cache_invalidated: bool,
    /// Whether the other instances were told. `false` means there is no
    /// coordinator, or announcing failed; peers catch up by their poll.
    pub announced: bool,
}

/// Called after a policy swap, to drop state built for the retired policies.
///
/// [`AuthzStore::with_cache_invalidator`] registers a cache through the
/// provided adapter; implement this for anything else that must forget.
pub trait ReloadHook: Send + Sync {
    /// The policy set was just replaced.
    fn policies_reloaded(&self) -> ReloadFuture<'_, Result<(), Box<dyn StdError + Send + Sync>>>;
}

struct InvalidateAll<C>(Arc<C>);

impl<C: CacheInvalidator> ReloadHook for InvalidateAll<C> {
    fn policies_reloaded(&self) -> ReloadFuture<'_, Result<(), Box<dyn StdError + Send + Sync>>> {
        Box::pin(async move {
            self.0
                .invalidate_all()
                .await
                .map_err(|e| Box::new(e) as Box<dyn StdError + Send + Sync>)
        })
    }
}

/// How long a reload waits on each step that leaves the process.
///
/// The reload lock is held across these steps, so a stalled cache or
/// coordinator would otherwise hold back every later reload on the instance,
/// an emergency `forbid` included. A step that runs out of time is logged at
/// error level and reported (`cache_invalidated` or `announced` is `false`,
/// or the refused counter counts a source read); the swap itself is never
/// undone. Set with [`AuthzStore::with_reload_timeouts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReloadTimeouts {
    /// One [`PolicySource`] read by a follower. Default
    /// [`ReloadTimeouts::DEFAULT_SOURCE_READ`].
    pub source_read: Duration,
    /// One [`ReloadHook`] or cache invalidation. Default
    /// [`ReloadTimeouts::DEFAULT_HOOK`].
    pub hook: Duration,
    /// The announcement to the other instances. Default
    /// [`ReloadTimeouts::DEFAULT_ANNOUNCE`].
    pub announce: Duration,
}

impl ReloadTimeouts {
    /// Default for [`source_read`](Self::source_read): 30 seconds.
    pub const DEFAULT_SOURCE_READ: Duration = Duration::from_secs(30);
    /// Default for [`hook`](Self::hook): 30 seconds.
    pub const DEFAULT_HOOK: Duration = Duration::from_secs(30);
    /// Default for [`announce`](Self::announce): 10 seconds.
    pub const DEFAULT_ANNOUNCE: Duration = Duration::from_secs(10);
}

impl Default for ReloadTimeouts {
    fn default() -> Self {
        Self {
            source_read: Self::DEFAULT_SOURCE_READ,
            hook: Self::DEFAULT_HOOK,
            announce: Self::DEFAULT_ANNOUNCE,
        }
    }
}

/// The reload machinery an [`AuthzStore`] carries.
#[derive(Default)]
pub(super) struct ReloadState {
    /// Serialises reloads; the request path never takes it.
    lock: Arc<tokio::sync::Mutex<()>>,
    pub(super) timeouts: ReloadTimeouts,
    /// The highest source generation a follower has applied.
    pub(super) generation: std::sync::Mutex<Option<u64>>,
    hooks: Vec<Arc<dyn ReloadHook>>,
    coordinator: Option<Arc<dyn ReloadCoordinator>>,
    metrics: Option<MetricSinks>,
}

impl<P: AuthzEntityProvider> AuthzStore<P> {
    /// Drop `cache` with [`invalidate_all`](CacheInvalidator::invalidate_all)
    /// after every successful policy swap.
    ///
    /// Register every entity cache the provider reads through. A cached
    /// entity set was built for the retired policies and schema; a schema
    /// that dropped an attribute would deny the requests that hit it until
    /// the TTL ran out. A cache does not pass the call on to a cache it wraps,
    /// so give stacked caches as one [`CacheInvalidator`] of your own that
    /// drops the wrapped one first, then the outer.
    #[must_use]
    pub fn with_cache_invalidator<C: CacheInvalidator>(mut self, cache: Arc<C>) -> Self {
        self.reload.hooks.push(Arc::new(InvalidateAll(cache)));
        self
    }

    /// Run `hook` after every successful policy swap.
    #[must_use]
    pub fn with_reload_hook(mut self, hook: Arc<dyn ReloadHook>) -> Self {
        self.reload.hooks.push(hook);
        self
    }

    /// Announce every local reload on `coordinator`, and let
    /// [`follow_reloads`](Self::follow_reloads) listen on it.
    #[must_use]
    pub fn with_coordinator(mut self, coordinator: Arc<dyn ReloadCoordinator>) -> Self {
        self.reload.coordinator = Some(coordinator);
        self
    }

    /// Count reloads and refusals on the authorization sink of `metrics`
    /// ([`AuthzCacheMetrics`](crate::metrics::AuthzCacheMetrics)).
    #[must_use]
    pub fn with_metrics(mut self, metrics: MetricSinks) -> Self {
        self.reload.metrics = Some(metrics);
        self
    }

    /// Bound the steps of a reload that leave the process, see
    /// [`ReloadTimeouts`].
    #[must_use]
    pub fn with_reload_timeouts(mut self, timeouts: ReloadTimeouts) -> Self {
        self.reload.timeouts = timeouts;
        self
    }

    /// Count one refused reload or unreadable source on the metrics sink.
    pub(super) fn count_refused(&self) {
        if let Some(metrics) = &self.reload.metrics {
            metrics.authz_cache().authz_policy_reload_refused();
        }
    }

    /// The digest of the policy set in force, or `None` when the evaluator
    /// has none (a mock, or a custom [`PolicyEvaluator`]).
    pub fn policy_digest(&self) -> Option<String> {
        self.evaluator.load().digest()
    }

    /// Replace the policy set and schema in force.
    ///
    /// The new text is parsed and validated in strict mode against the new
    /// schema, and the entity provider is checked against that schema with
    /// [`AuthzEntityProvider::validate_schema`], all before the swap. If any
    /// step fails the previous set stays in force and the error names the
    /// step: [`AuthzError::PolicyParse`], [`AuthzError::SchemaParse`],
    /// [`AuthzError::PolicyValidation`], or the provider's error. A
    /// [`PolicyStore`] evaluator refuses a set that reads `context` while an
    /// [`AuthzGates`](super::AuthzGates) handle without a context provider
    /// holds it, with [`AuthzError::ContextProviderRequired`], and
    /// the previous set stays in force there too. Any other evaluator, a
    /// wrapper of a [`PolicyStore`] included, is replaced by the new store,
    /// and a store it wraps keeps its set.
    ///
    /// On success the next decision uses the new set, the registered caches
    /// are dropped, and the other instances are told. A decision already past
    /// its snapshot finishes against the set it started with.
    ///
    /// Reloads are serialised; concurrent calls apply one after the other,
    /// each fully validated.
    ///
    /// Once the new set is in force the steps after the swap run to their end
    /// in a task of their own, also when the caller goes away: a client that
    /// disconnects from the route that reloads leaves no cache of the retired
    /// policies behind.
    pub async fn reload_policies(
        &self,
        policy_text: &str,
        schema_json: &str,
    ) -> Result<Reloaded, AuthzError> {
        let set = Offered {
            policy_text,
            schema_json,
            generation: None,
            origin: ReloadOrigin::Local,
        };
        self.reload_under(self.reload_lock().await, set).await
    }

    /// The reload lock, waited for: one reload at a time.
    async fn reload_lock(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.reload.lock).lock_owned().await
    }

    /// Reload under the lock `serialised`. A refusal is logged and counted
    /// here; the set in force stays.
    async fn reload_under(
        &self,
        serialised: tokio::sync::OwnedMutexGuard<()>,
        set: Offered<'_>,
    ) -> Result<Reloaded, AuthzError> {
        let origin = set.origin;
        let outcome = self.swap_policies(serialised, set).await;
        if let Err(e) = &outcome {
            self.count_refused();
            warn!(
                target: "axess::authz::reload",
                origin = origin.as_str(),
                error = %e,
                "policy reload refused; the previous policy set stays in force",
            );
        }
        outcome
    }

    async fn swap_policies(
        &self,
        serialised: tokio::sync::OwnedMutexGuard<()>,
        set: Offered<'_>,
    ) -> Result<Reloaded, AuthzError> {
        let Offered {
            policy_text,
            schema_json,
            generation,
            origin,
        } = set;
        // Validate before swap: nothing below the next three lines runs for
        // a set that failed to parse, validate or fit the provider.
        let store = PolicyStore::from_text(policy_text, schema_json)?;
        self.provider.validate_schema(&store.schema())?;
        let digest = store.digest().to_string();

        let previous_digest = self.evaluator.load().digest();
        // A `PolicyStore` takes the new set in place, so a `require_authz!`
        // gate holding that same object sees the reload. Its refusal is the
        // reload's, and nothing replaces the slot after one: the gates and
        // this store never decide with different sets. Only an evaluator that
        // is not a `PolicyStore` (a mock, a custom evaluator) is replaced in
        // the swap slot.
        let next = Arc::new(store);
        let in_force = self.evaluator.load_full();
        match policy_store_of(&**in_force) {
            Some(in_place) => in_place.adopt(next)?,
            None => {
                let next: Arc<dyn PolicyEvaluator> = next;
                self.evaluator.store(Arc::new(next));
            }
        }

        // While the lock is held: the next follower to take it compares its
        // own generation with this one.
        self.record_generation(generation);

        let unfinished = Reloaded {
            digest: digest.clone(),
            cache_invalidated: false,
            announced: false,
        };
        let after = AfterSwap {
            serialised,
            hooks: self.reload.hooks.clone(),
            coordinator: match origin {
                ReloadOrigin::Local => self.reload.coordinator.clone(),
                _ => None,
            },
            timeouts: self.reload.timeouts,
            metrics: self.reload.metrics.clone(),
            origin,
            digest,
            previous_digest,
        };
        // A task of its own: the swap is done, so the caller going away must
        // not stop what has to follow it.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return Ok(after.run().await);
        };
        match runtime.spawn(after.run().in_current_span()).await {
            Ok(reloaded) => Ok(reloaded),
            Err(ended) => match ended.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                // The runtime is shutting down and ended the task.
                Err(_) => Ok(unfinished),
            },
        }
    }
}

/// A policy set to put in force, and where it comes from.
struct Offered<'a> {
    policy_text: &'a str,
    schema_json: &'a str,
    /// The generation the source published it at, when it gave one.
    generation: Option<u64>,
    origin: ReloadOrigin,
}

/// What follows a swap: the caches are dropped and the other instances told.
struct AfterSwap {
    /// The reload lock. One reload at a time, from the parse through the
    /// hooks and the announcement: the next one begins after this one is
    /// logged.
    serialised: tokio::sync::OwnedMutexGuard<()>,
    hooks: Vec<Arc<dyn ReloadHook>>,
    /// Who is told of the swap; `None` when nobody is.
    coordinator: Option<Arc<dyn ReloadCoordinator>>,
    timeouts: ReloadTimeouts,
    metrics: Option<MetricSinks>,
    origin: ReloadOrigin,
    digest: String,
    previous_digest: Option<String>,
}

impl AfterSwap {
    async fn run(self) -> Reloaded {
        let Self {
            serialised,
            hooks,
            coordinator,
            timeouts,
            metrics,
            origin,
            digest,
            previous_digest,
        } = self;
        let mut cache_invalidated = true;
        for hook in &hooks {
            match tokio::time::timeout(timeouts.hook, hook.policies_reloaded()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    cache_invalidated = false;
                    error!(
                        target: "axess::authz::reload",
                        error = %e,
                        "a cache did not drop its entries after the policy swap; they age out by TTL",
                    );
                }
                Err(_) => {
                    cache_invalidated = false;
                    error!(
                        target: "axess::authz::reload",
                        limit_ms = timeouts.hook.as_millis() as u64,
                        "a cache did not answer after the policy swap in time; its entries age out by TTL",
                    );
                }
            }
        }

        let mut announced = false;
        if let Some(coordinator) = &coordinator {
            match tokio::time::timeout(timeouts.announce, coordinator.announce(&digest)).await {
                Ok(Ok(())) => announced = true,
                Ok(Err(e)) => error!(
                    target: "axess::authz::reload",
                    error = %e,
                    "the reload was not announced; other instances catch up by their poll",
                ),
                Err(_) => error!(
                    target: "axess::authz::reload",
                    limit_ms = timeouts.announce.as_millis() as u64,
                    "announcing the reload timed out; other instances catch up by their poll",
                ),
            }
        }

        info!(
            target: "axess::authz::reload",
            origin = origin.as_str(),
            digest = %digest,
            previous_digest = previous_digest.as_deref().unwrap_or(""),
            cache_invalidated,
            announced,
            "policy set reloaded",
        );
        if let Some(metrics) = &metrics {
            metrics.authz_cache().authz_policy_reloaded();
        }
        drop(serialised);
        Reloaded {
            digest,
            cache_invalidated,
            announced,
        }
    }
}
