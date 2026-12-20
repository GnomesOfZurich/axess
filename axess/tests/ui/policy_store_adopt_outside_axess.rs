// A policy store's set changes only by a reload, which refuses a set that
// reads `context` while a gates handle without a context provider holds the
// store. Adopting a set is no method that code outside axess can call on a
// store or implement on an evaluator of its own.
use std::sync::Arc;

use axess::authz::{AuthzDecision, PolicyEvaluator, PolicyStore};
use cedar_policy::{Context, Entities, EntityUid};

fn swap_past_the_reload(store: &PolicyStore, next: Arc<PolicyStore>) {
    let _ = store.adopt(next);
}

struct Adopter;

impl PolicyEvaluator for Adopter {
    fn is_authorized(
        &self,
        _: &Entities,
        _: EntityUid,
        _: EntityUid,
        _: EntityUid,
        _: Context,
    ) -> AuthzDecision {
        AuthzDecision::Deny
    }

    fn mentions_context(&self) -> bool {
        false
    }

    fn adopt(&self, next: Arc<PolicyStore>) -> Result<(), Arc<PolicyStore>> {
        Err(next)
    }
}

fn main() {}
