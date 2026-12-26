//! [`AuthzSession`]: one request's checks, decided against the store.

use cedar_policy::{Context, Entities, Entity, EntityUid};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tracing::{error, warn};

use super::AuthzStore;
use crate::authz::{
    assurance::AuthzRefusal,
    audit,
    context::NoContext,
    provider::AuthzEntityProvider,
    store::{AuthzDecision, Snapshot},
    undecided::{Asked, AuthzUndecided, Provider, ProviderError},
};

/// Per-request authorization session.
///
/// Created by [`AuthzStore::for_principal`], [`AuthzStore::for_user_id`],
/// their `_with_context` forms and their siblings.
/// `Send`: safe to hold across `.await` in Axum handlers.
pub struct AuthzSession<P: AuthzEntityProvider, Ctx = NoContext> {
    pub(super) store: Arc<AuthzStore<P>>,
    pub(super) principal: EntityUid,
    /// The principal's entity, for a session begun for a [`Principal`]:
    /// added to the provider's entities at each check.
    pub(super) principal_entity: Option<Entity>,
    pub(super) tenant: Option<String>,
    pub(super) context: Context,
    /// Whether the session was begun with a request context. A session
    /// without one is not decided by a policy set that reads `context`.
    pub(super) context_supplied: bool,
    // Per-request entity cache: (action_uid_str, resource_uid_str) → entities.
    // Deduplicates repeated identical checks within one request.
    // Uses Mutex (not RefCell) so the session is Send for Axum handlers.
    // The lock is never held across .await points.
    pub(super) cache: Mutex<HashMap<(String, String), Arc<Entities>>>,
    pub(super) ctx: std::marker::PhantomData<Ctx>,
}

impl<P: AuthzEntityProvider, Ctx> AuthzSession<P, Ctx> {
    /// Check access and return an error unless the policies permit.
    ///
    /// `Ok(())` when Cedar permits. `Err(AuthzRefusal::Denied)` when the
    /// policies or the entity provider deny, or a policy could not be
    /// evaluated: 403. `Err(AuthzRefusal::Undecided(_))` when the entity
    /// provider could not answer: 503 with a `Retry-After`. The refusal
    /// implements [`IntoResponse`][axum::response::IntoResponse], so a
    /// handler can propagate it with `?`. It is never
    /// [`AuthzRefusal::StepUpRequired`], which
    /// [`require_with_step_up`](Self::require_with_step_up) answers.
    #[tracing::instrument(skip(self, resource))]
    pub async fn require(
        &self,
        action: &str,
        resource: &P::ResourceId,
    ) -> Result<(), AuthzRefusal> {
        match self.check(action, resource).await? {
            AuthzDecision::Allow => Ok(()),
            AuthzDecision::Deny => Err(AuthzRefusal::Denied),
        }
    }

    /// Check access, and on a denial say whether a step-up would cure it.
    ///
    /// `Err(AuthzRefusal::StepUpRequired(step_up))` when the policies would
    /// permit after the step-up their `@step_up` annotations name (see
    /// [`PolicyEvaluator::step_up_for`](crate::authz::PolicyEvaluator::step_up_for)),
    /// `Err(AuthzRefusal::Denied)` for every other denial. Both convert to a
    /// 403; the step-up's body names it and nothing of the policy. A check
    /// that could not be made is `Err(AuthzRefusal::Undecided(_))`, as in
    /// [`require`](Self::require). Needs a
    /// context that carries `assurance`
    /// ([`StandardRequestContext::with_assurance`](crate::authz::context::StandardRequestContext::with_assurance)).
    #[tracing::instrument(skip(self, resource))]
    pub async fn require_with_step_up(
        &self,
        action: &str,
        resource: &P::ResourceId,
    ) -> Result<(), AuthzRefusal> {
        match self.evaluate(action, resource).await {
            Evaluated::Decided {
                decision: AuthzDecision::Allow,
                ..
            } => Ok(()),
            Evaluated::Decided {
                decision: AuthzDecision::Deny,
                question,
            } => {
                // Asked of the set that denied, not of one a reload has
                // brought in since.
                match question.snapshot.step_up_for(
                    &question.entities,
                    self.principal.clone(),
                    question.action,
                    question.resource,
                    self.context.clone(),
                ) {
                    Some(step_up) => Err(AuthzRefusal::StepUpRequired(step_up)),
                    None => Err(AuthzRefusal::Denied),
                }
            }
            Evaluated::Denied => Err(AuthzRefusal::Denied),
            Evaluated::Undecided(undecided) => Err(undecided.into()),
        }
    }

    /// Check access and return a boolean.
    ///
    /// `Ok(true)` when Cedar permits and `Ok(false)` on a denial. Use this
    /// for UI capability hints (which buttons to show) where a hard 403 is
    /// not wanted.
    ///
    /// # Errors
    ///
    /// [`AuthzUndecided`] when the check could not be made. A hint may take
    /// it for `false` (`.unwrap_or(false)`); what tells a person that they
    /// may not, or decides anything, does not.
    #[tracing::instrument(skip(self, resource))]
    pub async fn is_permitted(
        &self,
        action: &str,
        resource: &P::ResourceId,
    ) -> Result<bool, AuthzUndecided> {
        self.check(action, resource)
            .await
            .map(|decision| decision == AuthzDecision::Allow)
    }

    /// Check multiple (action, resource) pairs in sequence.
    ///
    /// Returns a vec of `(action_name, decision)` in the same order as
    /// `checks`, with [`AuthzUndecided`] in place of the decision of a check
    /// that could not be made; the others are decided all the same.
    /// Entity results are cached across the batch, so repeated resource loads
    /// within the batch are deduplicated.
    ///
    /// Useful for computing per-resource capability sets (which toolbar buttons
    /// are enabled) without N separate handler round-trips.
    #[tracing::instrument(skip(self, checks))]
    pub async fn batch_check(
        &self,
        checks: &[(&str, &P::ResourceId)],
    ) -> Vec<(String, Result<AuthzDecision, AuthzUndecided>)> {
        let mut results = Vec::with_capacity(checks.len());
        for (action, resource) in checks {
            let decision = self.check(action, resource).await;
            results.push(((*action).to_string(), decision));
        }
        results
    }

    /// Return the principal [`EntityUid`] for this session.
    pub fn principal(&self) -> &EntityUid {
        &self.principal
    }

    // ── Internal evaluation ───────────────────────────────────────────────────

    async fn check(
        &self,
        action: &str,
        resource: &P::ResourceId,
    ) -> Result<AuthzDecision, AuthzUndecided> {
        match self.evaluate(action, resource).await {
            Evaluated::Decided { decision, .. } => Ok(decision),
            Evaluated::Denied => Ok(AuthzDecision::Deny),
            Evaluated::Undecided(undecided) => Err(undecided),
        }
    }

    async fn evaluate(&self, action: &str, resource: &P::ResourceId) -> Evaluated {
        // 1. Build action UID.
        let action_uid = match self.store.action_uid(action) {
            Ok(uid) => uid,
            Err(e) => {
                warn!("authz: invalid action UID '{}': {e}", action);
                audit::emit_early_deny(&self.principal.to_string(), action, "", "invalid_action");
                return Evaluated::Denied;
            }
        };

        // 2. Build resource UID.
        let resource_uid = match self.store.provider.resource_uid(resource) {
            Ok(uid) => uid,
            Err(e) => {
                warn!("authz: invalid resource UID: {e}");
                audit::emit_early_deny(
                    &self.principal.to_string(),
                    &action_uid.to_string(),
                    "",
                    "invalid_resource",
                );
                return Evaluated::Denied;
            }
        };

        let asked = Asked {
            principal: &self.principal,
            action: &action_uid,
            resource: &resource_uid,
        };

        // 3. Check per-request entity cache.
        let cache_key = (action_uid.to_string(), resource_uid.to_string());
        let entities = {
            let cached = self
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&cache_key)
                .cloned();
            if let Some(arc) = cached {
                Ok(arc)
            } else {
                // 4. Build entities via the provider. A denial is held until
                // the context has been asked for, as it is for a record the
                // policies forbid: a check that has no context is undecided
                // for both, and does not tell them apart.
                match self
                    .store
                    .provider
                    .entities_for_tenant(
                        &self.principal,
                        self.tenant.as_deref(),
                        resource,
                        &action_uid,
                    )
                    .await
                {
                    Ok(ent) => {
                        let ent = match self.with_principal_entity(ent) {
                            Ok(ent) => ent,
                            Err(reason) => {
                                warn!(
                                    "authz: the provider's entities do not admit the principal's \
                                     own entity ({reason}); denied"
                                );
                                asked.audited(audit::emit_early_deny, reason);
                                return Evaluated::Denied;
                            }
                        };
                        let arc = Arc::new(ent);
                        self.cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(cache_key, Arc::clone(&arc));
                        Ok(arc)
                    }
                    Err(denied @ ProviderError::Deny(_)) => Err(denied),
                    Err(error) => {
                        return match Provider::Entities.refusal(error, &asked, None) {
                            AuthzRefusal::Undecided(undecided) => Evaluated::Undecided(undecided),
                            AuthzRefusal::Denied | AuthzRefusal::StepUpRequired(_) => {
                                Evaluated::Denied
                            }
                        };
                    }
                }
            }
        };

        // 5. Evaluate Cedar policy against one snapshot of the policy set:
        // the evaluator in the swap slot and, for a `PolicyStore`, the set a
        // reload has put in force, read once. Every question of this
        // decision is asked of that one set, so a reload that lands now
        // applies to the next request and never splits this one.
        let snapshot = Snapshot::of(Arc::clone(&**self.store.evaluator.load()));
        // A session begun without a context is refused where it is begun
        // when the policies read `context`. A reload can bring that read in
        // while the session is held, so the set that is about to decide is
        // asked once more, and does not decide a session without a context:
        // no policy said no, and the next request begins a session anew.
        if !self.context_supplied && snapshot.mentions_context() {
            // Who and what is in the decision event below; the error line
            // says what the operator has to change.
            error!(
                "authz: the policies in force read `context` and this session was begun \
                 without one (a policy reload brought the read in); not decided"
            );
            asked.audited(audit::emit_undecided, "context_required");
            return Evaluated::Undecided(AuthzUndecided::Context);
        }
        let entities = match entities {
            Ok(entities) => entities,
            Err(denied) => {
                Provider::Entities.refusal(denied, &asked, None);
                return Evaluated::Denied;
            }
        };
        let decision = snapshot.is_authorized(
            &entities,
            self.principal.clone(),
            action_uid.clone(),
            resource_uid.clone(),
            self.context.clone(),
        );
        Evaluated::Decided {
            decision,
            question: Box::new(Question {
                entities,
                action: action_uid,
                resource: resource_uid,
                snapshot,
            }),
        }
    }
}

impl<P: AuthzEntityProvider, Ctx> AuthzSession<P, Ctx> {
    /// `entities` with the principal's own entity in it, for a session
    /// begun for a [`Principal`]; the provider's set as it is otherwise. A
    /// provider entity of the principal's UID that is not the same entity is
    /// refused, with the reason the decision log records.
    fn with_principal_entity(&self, entities: Entities) -> Result<Entities, &'static str> {
        let Some(entity) = &self.principal_entity else {
            return Ok(entities);
        };
        match entities.get(&entity.uid()) {
            Some(supplied) if supplied.deep_eq(entity) => Ok(entities),
            Some(_) => Err("principal_entity_conflict"),
            None => entities
                .add_entities([entity.clone()], None)
                .map_err(|_| "principal_entity_merge_failed"),
        }
    }
}

/// One check's outcome: decided by the policies (with what they were asked,
/// for a step-up question), denied before they ran, or not decided.
enum Evaluated {
    Decided {
        decision: AuthzDecision,
        question: Box<Question>,
    },
    Denied,
    Undecided(AuthzUndecided),
}

/// What the policies were asked, and the set that answered.
struct Question {
    entities: Arc<Entities>,
    action: EntityUid,
    resource: EntityUid,
    snapshot: Snapshot,
}
