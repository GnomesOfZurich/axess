//! Mock authorization components for deterministic simulation testing (DST).
//!
//! Use [`MockPolicyEvaluator`] to control Cedar policy decisions in tests
//! without loading any `.cedar` policy files. Use [`MockEntityProvider`] as a
//! no-op entity provider when the entity graph is irrelevant to what you are
//! testing (e.g. when you only want to verify that a handler propagates a denial
//! correctly).
//!
//! # Example
//!
//! ```rust
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! use axess_core::authz::{AuthzStore, AuthzDecision};
//! use axess_core::testing::mock_policy::{MockEntityProvider, MockPolicyEvaluator};
//! use std::sync::Arc;
//!
//! // Build a decision table:
//! let evaluator = Arc::new(
//!     MockPolicyEvaluator::new()
//!         .permit_ns("TestApp", "ViewLedger", "Resource", "ledger-abc")
//! );
//!
//! let store = Arc::new(AuthzStore::try_new(
//!     evaluator,
//!     Arc::new(MockEntityProvider::new("TestApp")),
//!     "TestApp",
//! ).unwrap());
//!
//! let authz = store.for_user_id("user-1").unwrap();
//! assert_eq!(
//!     authz.is_permitted("ViewLedger", &"ledger-abc".to_string()).await,
//!     Ok(true)
//! );
//! # });
//! ```

use std::collections::HashMap;

use cedar_policy::{Context, Entities, EntityUid};

use crate::authz::{
    AuthzEntityProvider, AuthzError, ProviderError,
    store::{AuthzDecision, PolicyEvaluator},
};

// ── MockPolicyEvaluator ───────────────────────────────────────────────────────

/// Deterministic [`PolicyEvaluator`] for tests.
///
/// Decisions are keyed by `(action_uid_string, resource_uid_string)`. Any pair
/// not in the table falls back to `default` (deny-by-default unless you call
/// [`allow_all`][Self::allow_all]).
pub struct MockPolicyEvaluator {
    decisions: HashMap<(String, String), AuthzDecision>,
    default: AuthzDecision,
}

impl MockPolicyEvaluator {
    /// Create a deny-by-default evaluator with an empty decision table.
    pub fn new() -> Self {
        Self {
            decisions: HashMap::new(),
            default: AuthzDecision::Deny,
        }
    }

    /// Create an allow-by-default evaluator. Explicit denials can still be
    /// added via [`deny`][Self::deny].
    pub fn allow_all() -> Self {
        Self {
            decisions: HashMap::new(),
            default: AuthzDecision::Allow,
        }
    }

    /// Register an explicit `Allow` for a (action, resource) pair.
    ///
    /// Both strings are matched against the full Cedar `EntityUid` string
    /// representation, e.g. `"MyApp::Action::\"ViewLedger\""`.
    /// Use [`permit_ns`][Self::permit_ns] for namespace-free matching.
    pub fn permit(mut self, action_uid: &str, resource_uid: &str) -> Self {
        self.decisions.insert(
            (action_uid.to_string(), resource_uid.to_string()),
            AuthzDecision::Allow,
        );
        self
    }

    /// Register an explicit `Deny` for a (action, resource) pair.
    pub fn deny(mut self, action_uid: &str, resource_uid: &str) -> Self {
        self.decisions.insert(
            (action_uid.to_string(), resource_uid.to_string()),
            AuthzDecision::Deny,
        );
        self
    }

    /// Convenience variant of [`permit`][Self::permit] that accepts bare
    /// action and resource names and builds the full UID strings using the
    /// given namespace.
    ///
    /// ```rust
    /// use axess_core::testing::mock_policy::MockPolicyEvaluator;
    /// let evaluator = MockPolicyEvaluator::new()
    ///     .permit_ns("TestApp", "ViewLedger", "Ledger", "ledger-1");
    /// ```
    pub fn permit_ns(
        mut self,
        namespace: &str,
        action: &str,
        resource_type: &str,
        resource_id: &str,
    ) -> Self {
        self.decisions.insert(
            (
                format!(r#"{namespace}::Action::"{action}""#),
                format!(r#"{namespace}::{resource_type}::"{resource_id}""#),
            ),
            AuthzDecision::Allow,
        );
        self
    }

    /// Convenience variant of [`deny`][Self::deny] that accepts bare names.
    pub fn deny_ns(
        mut self,
        namespace: &str,
        action: &str,
        resource_type: &str,
        resource_id: &str,
    ) -> Self {
        self.decisions.insert(
            (
                format!(r#"{namespace}::Action::"{action}""#),
                format!(r#"{namespace}::{resource_type}::"{resource_id}""#),
            ),
            AuthzDecision::Deny,
        );
        self
    }
}

impl Default for MockPolicyEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyEvaluator for MockPolicyEvaluator {
    fn is_authorized(
        &self,
        entities: &Entities,
        principal: EntityUid,
        action: EntityUid,
        resource: EntityUid,
        context: Context,
    ) -> AuthzDecision {
        tracing::trace!(
            target: "axess::testing::mock_policy",
            ?entities,
            ?principal,
            ?context,
            "MockPolicyEvaluator: dispatching on (action, resource) only",
        );
        let key = (action.to_string(), resource.to_string());
        self.decisions.get(&key).copied().unwrap_or(self.default)
    }

    /// The mock decides on the action and the resource alone, so no decision
    /// of its depends on the context.
    fn mentions_context(&self) -> bool {
        false
    }
}

// ── MockEntityProvider ────────────────────────────────────────────────────────

/// No-op [`AuthzEntityProvider`] for tests where the entity graph is irrelevant.
///
/// Returns `Entities::empty()` for every call to `entities_for`. Suitable
/// when paired with [`MockPolicyEvaluator`]; the evaluator ignores the entity
/// set anyway.
///
/// `ResourceId` is `String` for simplicity; build UIDs as
/// `{namespace}::Resource::"id"`.
pub struct MockEntityProvider {
    namespace: String,
}

impl MockEntityProvider {
    /// Construct a mock provider that builds UIDs in the given Cedar namespace.
    pub fn new(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
        }
    }
}

impl AuthzEntityProvider for MockEntityProvider {
    type ResourceId = String;

    async fn entities_for(
        &self,
        principal: &EntityUid,
        resource_id: &String,
        action: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        tracing::trace!(
            target: "axess::testing::mock_provider",
            ?principal,
            %resource_id,
            ?action,
            "MockEntityProvider: returning empty entity set",
        );
        Ok(Entities::empty())
    }

    /// The mock is tenant-blind on purpose: every tenant gets the empty set.
    async fn entities_for_tenant(
        &self,
        principal: &EntityUid,
        tenant: Option<&str>,
        resource_id: &String,
        action: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        let _ = tenant;
        self.entities_for(principal, resource_id, action).await
    }

    // Note: the compiler will warn about `async fn` in trait. The method is
    // declared as `fn ... -> impl Future` in the trait, but `async fn` in an
    // impl is compatible with that in Rust 2024 (RPIT in trait desugaring).

    fn resource_uid(&self, id: &String) -> Result<EntityUid, AuthzError> {
        crate::authz::make_entity_uid(&self.namespace, "Resource", id)
    }

    fn validate_schema(&self, schema: &cedar_policy::Schema) -> Result<(), AuthzError> {
        let _ = schema;
        Ok(())
    }
}
