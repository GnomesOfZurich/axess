//! Cedar Policy authorization for Axum applications.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────┐
//! │  Handler: authz.require("ViewLedger", &id)  │
//! └──────────────────┬──────────────────────────┘
//!                    │ per-request
//! ┌──────────────────▼──────────────────────────┐
//! │  AuthzSession: principal + context + cache  │
//! └────────┬──────────────────┬─────────────────┘
//!          │                  │
//! ┌────────▼────────┐ ┌───────▼───────────────────┐
//! │ PolicyEvaluator │ │ AuthzEntityProvider        │
//! │ (Cedar / Mock)  │ │ (application-supplied)     │
//! └─────────────────┘ └───────────────────────────┘
//! ```
//!
//! The application implements [`AuthzEntityProvider`] to teach Axess how to
//! load the Cedar entity graph for each request. [`AuthzStore`] holds the
//! configured evaluator, provider, and namespace, and is stored in Axum state.
//! [`AuthzSession`] is created per-request from the store.
//!
//! # Quick start
//!
#![cfg_attr(feature = "testing", doc = "```")]
#![cfg_attr(not(feature = "testing"), doc = "```ignore")]
//! use axess_core::authz::{AuthzError, AuthzRefusal, AuthzStore, PolicyStore, StandardRequestContext};
//! use std::sync::Arc;
//! # use axess_core::testing::mock_policy::MockEntityProvider as MyEntityProvider;
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let policies = r#"
//!     permit (
//!         principal == MyApp::User::"alice",
//!         action == MyApp::Action::"PostJournalEntry",
//!         resource
//!     ) when { context.mfa_verified };
//! "#;
//! # let schema = r#"{ "MyApp": {
//! #     "entityTypes": { "User": {}, "Resource": {} },
//! #     "actions": { "PostJournalEntry": { "appliesTo": {
//! #         "principalTypes": ["User"], "resourceTypes": ["Resource"],
//! #         "context": { "type": "Record", "attributes": {
//! #             "mfa_verified": { "type": "Boolean" },
//! #             "ip_address": { "type": "String", "required": false }
//! #         } }
//! #     } } }
//! # } }"#;
//!
//! // At startup, load the Cedar policies and configure the store. `try_new`
//! // catches a mismatch of provider and schema there.
//! let policy_store = Arc::new(PolicyStore::from_text(policies, schema)?);
//! let provider = Arc::new(MyEntityProvider::new("MyApp"));
//! let authz = Arc::new(AuthzStore::try_new(policy_store, provider, "MyApp")?);
//!
//! // In a handler, with the request context the policies read (MFA status, IP
//! // address):
//! let ledger_id = "main".to_string();
//! let ctx = StandardRequestContext::new(true, None);
//! let authz_session = authz.for_user_id_with_context("alice", ctx)?;
//! assert_eq!(authz_session.require("PostJournalEntry", &ledger_id).await, Ok(()));
//!
//! let without_mfa = StandardRequestContext::new(false, None);
//! let authz_session = authz.for_user_id_with_context("alice", without_mfa)?;
//! assert_eq!(authz_session.require("PostJournalEntry", &ledger_id).await, Err(AuthzRefusal::Denied));
//!
//! // `for_user_id` is for policies that read no `context`.
//! assert!(matches!(authz.for_user_id("alice"), Err(AuthzError::ContextRequired)));
//! # Ok(())
//! # }
//! ```
//!
//! # Route gates
//!
//! The `require_authz!` macro builds a gate that decides before a route's
//! handler runs. What its gates decide with is one [`AuthzGates`] handle,
//! built from the policy store, a [`RequestEntityProvider`], a
//! [`RequestContextProvider`] when the policies read `context`, the session
//! validator and the namespace, and handed to the macro by value. The
//! examples of [`AuthzGates`] and [`require_authz!`](crate::require_authz)
//! show both.
//!
//! A policy store that reads `context` is refused there without a context
//! provider, so a router that could not decide is never served, and a gate
//! without its handle does not compile.
//!
//! # Testing
//!
//! Use
#![cfg_attr(
    feature = "testing",
    doc = "[`MockPolicyEvaluator`](crate::testing::mock_policy::MockPolicyEvaluator)"
)]
#![cfg_attr(not(feature = "testing"), doc = "`MockPolicyEvaluator`")]
//! and
#![cfg_attr(
    feature = "testing",
    doc = "[`MockEntityProvider`](crate::testing::mock_policy::MockEntityProvider)"
)]
#![cfg_attr(not(feature = "testing"), doc = "`MockEntityProvider`")]
//! for deterministic tests without Cedar policy files.
//!
//! # Example
//!
//! See `examples/authz/` for a complete working example with RBAC, ReBAC
//! (ownership), and ABAC (MFA requirement) patterns.

pub mod assurance;
pub mod audit;
pub mod cache;
pub mod context;
pub mod error;
pub mod gate;
pub mod provider;
pub mod reload;
pub mod session;
pub mod store;
mod undecided;

// The trusted-proxy primitives live in `crate::client_address`, outside the
// `authz` feature, though the Cedar request context wants an address: the
// rate limiter reaches the one correct walk without compiling Cedar, so
// nothing reads the forwarded headers itself.
pub use assurance::{
    ASSURANCE_ATTRIBUTE, ASSURANCE_SCHEMA_FRAGMENT, AssuranceContext, AssuranceContextProvider,
    AuthzRefusal, FactorEvidence, STEP_UP_ANNOTATION, merge_assurance_schema,
};
pub use context::{
    BuildRequestContext, ContextRequest, NoContext, RequestContextProvider, StandardRequestContext,
};
pub use error::{AuthzDenied, AuthzError};
pub use gate::{AuthzGates, ResourceTemplate};
pub use provider::{
    AuthzEntityProvider, RequestEntityProvider, make_action_uid, make_entity_uid,
    validate_sample_entities,
};
pub use session::{AuthzSession, AuthzStore};
pub use store::{AuthzDecision, PolicyEvaluator, PolicyStore, validate_policies};
pub use undecided::{AuthzUndecided, ProviderError};
