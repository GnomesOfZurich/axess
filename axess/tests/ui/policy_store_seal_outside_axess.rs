// Only axess asks an evaluator whether it is a policy store, and only a
// policy store answers yes. The question takes a type that code outside
// axess cannot name or make, so such code can neither ask it of a store nor
// answer it for an evaluator of its own.
use axess::authz::{AuthzDecision, PolicyEvaluator, PolicyStore};
use cedar_policy::{Context, Entities, EntityUid};

fn reach_the_store(store: &PolicyStore) {
    let _ = store.as_policy_store(axess_core::authz::store::sealed::Token(()));
}

struct PassingForAStore(PolicyStore);

impl PolicyEvaluator for PassingForAStore {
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

    fn as_policy_store(&self, _: axess_core::authz::store::sealed::Token) -> Option<&PolicyStore> {
        Some(&self.0)
    }
}

fn main() {}
