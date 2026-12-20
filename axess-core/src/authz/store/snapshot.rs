//! The policy set one decision is made with, read once and asked every
//! question of that decision.
//!
//! A reload points a [`PolicyStore`] at the store it builds, and each of the
//! store's own methods reads that pointer anew. A decision that asked two of
//! them (whether the set reads `context`, then the decision, then the
//! step-up question after a denial) could meet two sets when a reload landed
//! between the calls: a session begun without a context would then be
//! decided on an empty context by a set that reads one. A [`Snapshot`] reads
//! the pointer once, and every question of the decision is a method of the
//! one set it holds, so no question can reach another.

use std::sync::Arc;

use cedar_policy::{Context, Entities, EntityUid};

use super::interlock::policy_store_of;
use super::step_up::DeniedRequest;
use super::{AuthzDecision, PolicyEvaluator, PolicyStore};
use crate::authn::assurance::StepUp;

/// An evaluator's policy set at one moment: for a [`PolicyStore`], the set
/// in force when the snapshot was taken, whatever a reload brings after.
pub(crate) struct Snapshot {
    /// The evaluator as the caller read it.
    evaluator: Arc<dyn PolicyEvaluator>,
    /// For a [`PolicyStore`] evaluator, the store a reload had put in force
    /// when the snapshot was taken; `None` while its own set was in force.
    successor: Option<Arc<PolicyStore>>,
}

/// What a snapshot's questions are asked of.
enum Set<'a> {
    /// A store's own set, never a successor's.
    Store(&'a PolicyStore),
    /// An evaluator that is no [`PolicyStore`]: it has no successor, and
    /// answers for itself.
    Evaluator(&'a dyn PolicyEvaluator),
}

impl Snapshot {
    /// The set `evaluator` decides with now.
    pub(crate) fn of(evaluator: Arc<dyn PolicyEvaluator>) -> Self {
        let successor = policy_store_of(&*evaluator).and_then(|store| store.successor.load_full());
        Self {
            evaluator,
            successor,
        }
    }

    /// The set the questions are asked of. A store whose successor was empty
    /// answers from its own set even if a reload has given it one since.
    fn set(&self) -> Set<'_> {
        match (&self.successor, policy_store_of(&*self.evaluator)) {
            (Some(successor), _) => Set::Store(successor),
            (None, Some(store)) => Set::Store(store),
            (None, None) => Set::Evaluator(&*self.evaluator),
        }
    }

    /// Whether the set reads the request `context`
    /// ([`PolicyEvaluator::mentions_context`]).
    pub(crate) fn mentions_context(&self) -> bool {
        match self.set() {
            Set::Store(store) => store.mentions_context,
            Set::Evaluator(evaluator) => evaluator.mentions_context(),
        }
    }

    /// The set's decision ([`PolicyEvaluator::is_authorized`]).
    pub(crate) fn is_authorized(
        &self,
        entities: &Entities,
        principal: EntityUid,
        action: EntityUid,
        resource: EntityUid,
        context: Context,
    ) -> AuthzDecision {
        match self.set() {
            Set::Store(store) => store.decide(entities, principal, action, resource, context),
            Set::Evaluator(evaluator) => {
                evaluator.is_authorized(entities, principal, action, resource, context)
            }
        }
    }

    /// The step-up that would turn the set's denial into an allow
    /// ([`PolicyEvaluator::step_up_for`]).
    pub(crate) fn step_up_for(
        &self,
        entities: &Entities,
        principal: EntityUid,
        action: EntityUid,
        resource: EntityUid,
        context: Context,
    ) -> Option<StepUp> {
        match self.set() {
            Set::Store(store) => store.step_up_for_denied(DeniedRequest {
                entities,
                principal,
                action,
                resource,
                context,
            }),
            Set::Evaluator(evaluator) => {
                evaluator.step_up_for(entities, principal, action, resource, context)
            }
        }
    }
}
