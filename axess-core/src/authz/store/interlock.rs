//! The store's interlock: a set that reads `context` never comes into force
//! while a gates handle without a context provider holds the store.
//!
//! A handle built without a context provider decides every request on an
//! empty context, which is sound only while the set in force reads none.
//! The handle counts itself on the store it holds for as long as it lives,
//! and the store refuses, under the same lock, to take a set that reads
//! `context` while the count is not zero. So the check and the change cannot
//! interleave, and no reload can bring a read in under such a handle. The
//! lock is a `std` mutex: the handle's constructor and its drop are
//! synchronous, a reload takes it for one load and one store and never
//! across an `.await`, and the request path never takes it.

use std::sync::{Arc, MutexGuard, PoisonError};

use super::{AuthzError, PolicyEvaluator, PolicyStore, sealed};

/// The [`PolicyStore`] `evaluator` is, when it is one: the store a reload
/// changes in place, so that every holder of it sees the new set.
pub(crate) fn policy_store_of(evaluator: &dyn PolicyEvaluator) -> Option<&PolicyStore> {
    evaluator.as_policy_store(sealed::Token(()))
}

impl PolicyStore {
    /// The number of live gates handles over this store that have no
    /// context provider.
    fn context_free(&self) -> MutexGuard<'_, usize> {
        // The count is changed by an addition or a subtraction alone, so a
        // holder that panicked left it whole.
        self.context_free
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Count one more gates handle over this store that has no context
    /// provider, unless the set in force reads `context`.
    ///
    /// # Errors
    ///
    /// [`AuthzError::ContextProviderRequired`] when the set in force reads
    /// `context`; nothing is counted.
    pub(crate) fn hold_context_free(&self) -> Result<(), AuthzError> {
        let mut held = self.context_free();
        if self.mentions_context() {
            return Err(AuthzError::ContextProviderRequired);
        }
        *held += 1;
        Ok(())
    }

    /// Count one gates handle without a context provider less: the one
    /// that [`hold_context_free`](Self::hold_context_free) counted is gone.
    pub(crate) fn release_context_free(&self) {
        let mut held = self.context_free();
        *held = held.saturating_sub(1);
    }

    /// Decide with `next` from now on, unless it reads `context` while a
    /// gates handle without a context provider holds this store.
    ///
    /// A `next` that was itself reloaded is flattened to its own newest set,
    /// so the chain from this store stays one link, and that newest set is
    /// both the one judged and the one stored: the set this store will
    /// decide with.
    ///
    /// # Errors
    ///
    /// [`AuthzError::ContextProviderRequired`] when the set would read
    /// `context` under a gates handle without a context provider; the set
    /// in force stays.
    pub(crate) fn adopt(&self, next: Arc<PolicyStore>) -> Result<(), AuthzError> {
        let held = self.context_free();
        let newest = match next.successor.load_full() {
            Some(newest) => newest,
            None => next,
        };
        if *held > 0 && newest.mentions_context {
            return Err(AuthzError::ContextProviderRequired);
        }
        self.successor.store(Some(newest));
        Ok(())
    }
}
