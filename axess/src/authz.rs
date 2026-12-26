//! Cedar authorization: the axess-core authorization layer, and
//! [`require()`] for evaluating a request against entities you build.
//!
//! # Two ways to authorize
//!
//! ## `AuthzStore` and `AuthzSession` (recommended)
//!
//! When every action builds its entities the same way: implement
//! [`AuthzEntityProvider`] once, then call `require(action, resource_id)`.
//!
#![cfg_attr(feature = "testing", doc = "```")]
#![cfg_attr(not(feature = "testing"), doc = "```ignore")]
//! use axess::authz::{AuthzRefusal, AuthzStore};
//! use std::sync::Arc;
//! # use axess::testing::{MockEntityProvider, MockPolicyEvaluator};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let policy_store = MockPolicyEvaluator::new().permit_ns("MyApp", "ViewLedger", "Resource", "main");
//! # let policy_store = Arc::new(policy_store);
//! # let provider = MockEntityProvider::new("MyApp");
//! # let (user_id, main, other) = ("alice", "main".to_string(), "other".to_string());
//! let authz = Arc::new(AuthzStore::try_new(policy_store, Arc::new(provider), "MyApp")?);
//! let session = authz.for_user_id(user_id)?;
//! assert_eq!(session.require("ViewLedger", &main).await, Ok(()));
//! assert_eq!(session.require("ViewLedger", &other).await, Err(AuthzRefusal::Denied));
//! # Ok(())
//! # }
//! ```
//!
//! ## `require()` with your own entities
//!
//! When actions need different entity sets.
//!
//! ```
//! use axess::authz::{AuthzRequest, PolicyStore, make_action_uid, make_entity_uid, require};
//! use axum::http::StatusCode;
//! use cedar_policy::{Context, Entities};
//!
//! /// Refuses, unless the policies on `entities` let `user_id` view the ledger.
//! fn view_ledger(
//!     policy_store: &PolicyStore,
//!     entities: Entities,
//!     user_id: &str,
//!     ledger_id: &str,
//! ) -> Result<(), StatusCode> {
//!     // Build ids with `make_entity_uid`, never by formatting an id into
//!     // Cedar source for `EntityUid::from_str`: a quote or escape in the id
//!     // then rewrites the uid (and two different ids can collide).
//!     let fault = |_| StatusCode::INTERNAL_SERVER_ERROR;
//!     let req = AuthzRequest {
//!         principal: make_entity_uid("MyApp", "User", user_id).map_err(fault)?,
//!         action: make_action_uid("MyApp", "ViewLedger").map_err(fault)?,
//!         resource: make_entity_uid("MyApp", "Ledger", ledger_id).map_err(fault)?,
//!     };
//!     // The context is what policies read as `context.*` (MFA status and the
//!     // like); these policies read none.
//!     require(policy_store, entities, &req, Context::empty()).map_err(|_| StatusCode::FORBIDDEN)
//! }
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let schema = r#"{ "MyApp": {
//! #     "entityTypes": { "User": {}, "Ledger": {} },
//! #     "actions": { "ViewLedger": { "appliesTo": {
//! #         "principalTypes": ["User"], "resourceTypes": ["Ledger"]
//! #     } } }
//! # } }"#;
//! # let policies = r#"permit (principal == MyApp::User::"alice", action, resource);"#;
//! # let store = PolicyStore::from_text(policies, schema)?;
//! # assert_eq!(view_ledger(&store, Entities::empty(), "alice", "main"), Ok(()));
//! # let bob = view_ledger(&store, Entities::empty(), "bob", "main");
//! # assert_eq!(bob, Err(StatusCode::FORBIDDEN));
//! # Ok(())
//! # }
//! ```

pub use axess_core::authz::{
    // Authentication assurance in the context, and the step-up refusal
    ASSURANCE_ATTRIBUTE,
    ASSURANCE_SCHEMA_FRAGMENT,
    AssuranceContext,
    AssuranceContextProvider,
    // Core types
    AuthzDecision,
    AuthzDenied,
    // Traits
    AuthzEntityProvider,
    AuthzError,
    // What a `require_authz!` gate decides with, held by value, and the
    // resource template it decides on
    AuthzGates,
    AuthzRefusal,
    // Concrete types
    AuthzSession,
    AuthzStore,
    // A check that could not be made, and how a provider says so
    AuthzUndecided,
    BuildRequestContext,
    ContextRequest,
    FactorEvidence,
    NoContext,
    PolicyEvaluator,
    PolicyStore,
    ProviderError,
    RequestContextProvider,
    RequestEntityProvider,
    ResourceTemplate,
    STEP_UP_ANNOTATION,
    StandardRequestContext,
    // The entity cache and its invalidation: `EntityCache`, `CacheInvalidator`, ...
    cache,
    make_action_uid,
    make_entity_uid,
    merge_assurance_schema,
    // Live policy reload: `Reloaded`, `PolicySource`, `ReloadCoordinator`, ...
    reload,
    // The check a provider's `validate_schema` runs on sample entities
    validate_sample_entities,
};

/// How a log subscriber tells the authorization decision events apart.
pub mod audit {
    pub use axess_core::authz::audit::{DECISION_TARGET, is_decision_event};
}

// The trusted-proxy primitives are `axess::client_address`, outside the
// `authz` feature, so the one correct way to work out a caller's address
// needs no Cedar; the edge runs the walk once per request.
pub use crate::client_address;

use cedar_policy::{Context, Entities, EntityUid};

/// A Cedar authorization request with pre-built [`EntityUid`] values.
///
/// Used with [`require()`] for direct policy evaluation when the application
/// builds entity sets manually rather than through [`AuthzEntityProvider`].
pub struct AuthzRequest {
    /// The Cedar principal: the actor whose access is being checked.
    pub principal: EntityUid,
    /// The Cedar action: the operation being attempted.
    pub action: EntityUid,
    /// The Cedar resource: the target of the action.
    pub resource: EntityUid,
}

/// Evaluate an authorization request against the policy store, with the
/// Cedar `context` of the request.
///
/// Returns `Ok(())` when Cedar permits; `Err(AuthzDenied)` when denied.
///
/// This is a convenience wrapper over [`PolicyEvaluator::is_authorized`] for
/// applications that build Cedar entity sets directly rather than through
/// the [`AuthzStore`]/[`AuthzSession`] pattern.
///
/// `context` carries what policies read as `context.*`, such as whether the
/// session passed MFA. Pass `Context::empty()` only when no policy reads it:
/// a policy that guards with `context has mfa_verified` and permits when the
/// attribute is absent allows every request made with an empty context, and a
/// policy that requires `context.mfa_verified` denies every one.
pub fn require(
    store: &PolicyStore,
    entities: Entities,
    req: &AuthzRequest,
    context: Context,
) -> Result<(), AuthzDenied> {
    let decision = store.is_authorized(
        &entities,
        req.principal.clone(),
        req.action.clone(),
        req.resource.clone(),
        context,
    );
    match decision {
        AuthzDecision::Allow => Ok(()),
        AuthzDecision::Deny => Err(AuthzDenied),
    }
}
