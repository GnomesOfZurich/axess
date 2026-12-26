//! The policies a request can meet, by its action.
//!
//! Cedar evaluates every policy of the set it is handed on every request. A
//! policy whose scope names other actions is never satisfied, and its scope
//! is all that is evaluated of it: the scope comes before the conditions, and
//! a scope's tests read names and the entity hierarchy, which cannot fail. So
//! the set without such policies answers the same decision, with the same
//! reasons and the same errors, and costs only the policies that are left.
//!
//! The actions and their groups are the schema's: a request with another
//! action is refused before it is evaluated, and so is an entity set whose
//! action entities are not the schema's.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use cedar_policy::{ActionConstraint, Entities, EntityUid, Policy, PolicySet};

/// How many policies the sets of one store may hold in all, for each policy
/// of the whole set. A set of many actions, of which half the policies name
/// none, would otherwise be held once per action.
const HELD_PER_POLICY: usize = 16;

/// A policy set, and for each action the part of it that names the action,
/// a group the action is in, or no action.
pub(super) struct PoliciesByAction {
    whole: Arc<PolicySet>,
    /// An action that is absent here is decided by the whole set.
    parts: HashMap<EntityUid, Arc<PolicySet>>,
}

impl PoliciesByAction {
    /// `whole` by the actions of `actions`, the schema's action entities.
    pub(super) fn new(whole: PolicySet, actions: &Entities) -> Self {
        let whole = Arc::new(whole);
        let parts = Self::parts(&whole, actions);
        Self { whole, parts }
    }

    fn parts(whole: &Arc<PolicySet>, actions: &Entities) -> HashMap<EntityUid, Arc<PolicySet>> {
        let policies: Vec<&Policy> = whole.policies().collect();
        let mut of_any = Vec::new();
        let mut of_name: HashMap<EntityUid, Vec<usize>> = HashMap::new();
        for (at, policy) in policies.iter().enumerate() {
            match policy.action_constraint() {
                ActionConstraint::Any => of_any.push(at),
                ActionConstraint::Eq(name) => of_name.entry(name).or_default().push(at),
                ActionConstraint::In(names) => {
                    for name in names {
                        of_name.entry(name).or_default().push(at);
                    }
                }
            }
        }
        // Actions met by the same policies share one set.
        let mut shared: HashMap<BTreeSet<usize>, Arc<PolicySet>> = HashMap::new();
        let mut room = policies.len().saturating_mul(HELD_PER_POLICY);
        let mut parts = HashMap::new();
        for action in actions.iter().map(|action| action.uid()) {
            let groups = actions.ancestors(&action).into_iter().flatten();
            let met: BTreeSet<usize> = groups
                .chain([&action])
                .filter_map(|name| of_name.get(name))
                .flatten()
                .chain(&of_any)
                .copied()
                .collect();
            if met.len() == policies.len() {
                continue;
            }
            let part = match shared.get(&met) {
                Some(part) => Arc::clone(part),
                None => {
                    let Some(left) = room.checked_sub(met.len()) else {
                        continue;
                    };
                    let members = met.iter().map(|at| policies[*at].clone());
                    // The members come from one set, so no two share an id
                    // and none is a template; were one refused, the whole
                    // set would decide.
                    let Ok(part) = PolicySet::from_policies(members) else {
                        continue;
                    };
                    room = left;
                    let part = Arc::new(part);
                    shared.insert(met, Arc::clone(&part));
                    part
                }
            };
            parts.insert(action, part);
        }
        parts
    }

    /// The policies a request for `action` can meet.
    pub(super) fn of(&self, action: Option<&EntityUid>) -> &PolicySet {
        action
            .and_then(|action| self.parts.get(action))
            .unwrap_or(&self.whole)
    }
}
