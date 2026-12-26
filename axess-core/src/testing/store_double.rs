//! A session store for tests that records every call and takes a hook before
//! each: the counterpart of
//! [`registry_double`](crate::testing::registry_double) for a
//! [`SessionStore`].
//!
//! [`StoreDouble`] wraps any store. Each call is recorded and put to the
//! hook, which answers a [`StoreStep`]: pass the call on, fail it before it
//! lands, let it land and lose its answer, or never answer it. The hook may
//! wait, which is what [`orders`](crate::testing::orders) builds on.
//!
//! ```rust
//! use axess_core::session::id::SessionKey;
//! use axess_core::session::store::{MemorySessionStore, SessionStore};
//! use axess_core::testing::store_double::{StoreDouble, StoreOp, StoreStep};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // A store that refuses every delete and answers the rest.
//! let store = StoreDouble::over(MemorySessionStore::new()).before(|op| async move {
//!     match op {
//!         StoreOp::Delete => StoreStep::Fail("delete refused"),
//!         _ => StoreStep::Forward,
//!     }
//! });
//! let session = SessionKey::from_bytes([1; 32]);
//! assert!(store.delete(&session).await.is_err());
//! assert!(store.load(&session).await.unwrap().is_none());
//! assert_eq!(store.calls(), [StoreOp::Delete, StoreOp::Load]);
//! # });
//! ```
//!
//! `prune_expired` and `find_sessions_for_user` are passed on as they are:
//! no request makes them.

use crate::authn::ids::UserId;
use crate::locked::lock;
use crate::session::data::SessionData;
use crate::session::id::SessionKey;
use crate::session::store::{ConditionalUpdate, CycleOutcome, SessionStore};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Which method of the store a call is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StoreOp {
    /// [`SessionStore::load`].
    Load,
    /// [`SessionStore::save`].
    Save,
    /// [`SessionStore::delete`].
    Delete,
    /// [`SessionStore::update`].
    Update,
    /// [`SessionStore::update_if_revision`].
    UpdateIfRevision,
    /// [`SessionStore::cycle`].
    Cycle,
    /// [`SessionStore::cycle_if_revision`].
    CycleIfRevision,
}

/// What the double does with a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreStep {
    /// Pass it to the store inside.
    Forward,
    /// Answer with an error; the store inside never sees the call.
    Fail(&'static str),
    /// Pass it to the store inside, then answer with an error: a write that
    /// landed and whose answer was lost.
    FailAfter(&'static str),
    /// Never answer.
    Hang,
}

/// The error of a [`StoreDouble`].
#[derive(Debug, thiserror::Error)]
pub enum StoreDoubleError<E: std::error::Error + 'static> {
    /// The hook failed the call.
    #[error("store double: {0}")]
    Injected(&'static str),
    /// The store inside failed.
    #[error(transparent)]
    Store(E),
}

type Hook = Arc<dyn Fn(StoreOp) -> Pin<Box<dyn Future<Output = StoreStep> + Send>> + Send + Sync>;

/// A session store behind a hook. It records every call.
///
/// A clone shares the record of calls and the hook.
#[derive(Clone)]
pub struct StoreDouble<S> {
    inner: S,
    calls: Arc<Mutex<Vec<StoreOp>>>,
    before: Arc<Mutex<Option<Hook>>>,
}

impl<S> std::fmt::Debug for StoreDouble<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreDouble")
            .field("calls", &lock(&self.calls).len())
            .field("before", &lock(&self.before).is_some())
            .finish_non_exhaustive()
    }
}

impl<S: SessionStore> StoreDouble<S> {
    /// A double over `inner` that passes every call on.
    pub fn over(inner: S) -> Self {
        Self {
            inner,
            calls: Arc::default(),
            before: Arc::default(),
        }
    }

    /// Runs before a call and decides what becomes of it. It may wait. A
    /// second `before` replaces the hook given earlier.
    pub fn before<F, Fut>(self, hook: F) -> Self
    where
        F: Fn(StoreOp) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = StoreStep> + Send + 'static,
    {
        *lock(&self.before) = Some(Arc::new(move |op| Box::pin(hook(op))));
        self
    }

    /// The store inside.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Every call so far, in the order the calls reached the double.
    pub fn calls(&self) -> Vec<StoreOp> {
        lock(&self.calls).clone()
    }

    async fn run<T>(
        &self,
        op: StoreOp,
        forward: impl Future<Output = Result<T, S::Error>>,
    ) -> Result<T, StoreDoubleError<S::Error>> {
        lock(&self.calls).push(op);
        let hook = lock(&self.before).clone();
        let step = match hook {
            Some(hook) => hook(op).await,
            None => StoreStep::Forward,
        };
        match step {
            StoreStep::Forward => forward.await.map_err(StoreDoubleError::Store),
            StoreStep::Fail(reason) => Err(StoreDoubleError::Injected(reason)),
            StoreStep::FailAfter(reason) => {
                forward.await.map_err(StoreDoubleError::Store)?;
                Err(StoreDoubleError::Injected(reason))
            }
            StoreStep::Hang => std::future::pending().await,
        }
    }
}

impl<S: SessionStore> SessionStore for StoreDouble<S> {
    type Error = StoreDoubleError<S::Error>;

    fn max_row_bytes(&self) -> Option<usize> {
        self.inner.max_row_bytes()
    }

    /// A call the hook failed is an outage and says nothing of a row; for an
    /// error of the store inside, that store answers.
    fn is_unreadable_row(error: &Self::Error) -> bool {
        match error {
            StoreDoubleError::Injected(_) => false,
            StoreDoubleError::Store(error) => S::is_unreadable_row(error),
        }
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Self::Error> {
        self.run(StoreOp::Load, self.inner.load(key)).await
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Self::Error> {
        self.run(StoreOp::Save, self.inner.save(key, data, ttl))
            .await
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Self::Error> {
        self.run(StoreOp::Delete, self.inner.delete(key)).await
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Self::Error> {
        self.run(StoreOp::Update, self.inner.update(key, data, ttl))
            .await
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Self::Error> {
        let call = self
            .inner
            .update_if_revision(key, expected_revision, data, ttl);
        self.run(StoreOp::UpdateIfRevision, call).await
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Self::Error> {
        let call = self.inner.cycle(old, new, data, ttl, require_old);
        self.run(StoreOp::Cycle, call).await
    }

    async fn cycle_if_revision(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
        expected_revision: u64,
    ) -> Result<CycleOutcome, Self::Error> {
        let call =
            self.inner
                .cycle_if_revision(old, new, data, ttl, require_old, expected_revision);
        self.run(StoreOp::CycleIfRevision, call).await
    }

    async fn prune_expired(&self) -> Result<u64, Self::Error> {
        self.inner
            .prune_expired()
            .await
            .map_err(StoreDoubleError::Store)
    }

    async fn find_sessions_for_user(
        &self,
        user_id: &UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Self::Error> {
        self.inner
            .find_sessions_for_user(user_id, limit)
            .await
            .map_err(StoreDoubleError::Store)
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests;
