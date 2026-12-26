//! [`AuthzStore`] and [`AuthzSession`]: the runtime authorization layer.
//!
//! # Overview
//!
//! [`AuthzStore`] is the Arc-able, application-scoped component held in Axum
//! state. It owns the policy evaluator, the entity provider, and the namespace.
//! It builds [`AuthzSession`] values per request.
//!
//! [`AuthzSession`] is the per-request handle. Calling `.require()` on it
//! builds the Cedar entity set (using the provider), evaluates the policy,
//! and returns `Ok(())` or `Err(`[`AuthzRefusal`](super::AuthzRefusal)`)`.
//!
//! # Typical handler usage
//!
#![cfg_attr(feature = "testing", doc = "```")]
#![cfg_attr(not(feature = "testing"), doc = "```ignore")]
//! use axess_core::authz::{AuthzError, AuthzRefusal, AuthzStore};
//! use axess_core::stack::App;
//! use axess_core::AuthSession;
//! use axum::extract::Path;
//! use std::sync::Arc;
//! # use axess_core::authz::PolicyStore;
//! # use axess_core::testing::mock_policy::MockEntityProvider as MyEntityProvider;
//! # use axess_core::testing::{AuthSessionTestExt, MockClock, test_session};
//! # use axess_core::{Clock, authn::ids::{TenantId, UserId}};
//! # #[derive(Debug)]
//! # enum AppError { Denied, Undecided, NotAsked }
//! # impl From<AuthzRefusal> for AppError {
//! #     fn from(refused: AuthzRefusal) -> Self {
//! #         match refused {
//! #             AuthzRefusal::Undecided(_) => Self::Undecided,
//! #             _ => Self::Denied,
//! #         }
//! #     }
//! # }
//! # impl From<AuthzError> for AppError {
//! #     fn from(_: AuthzError) -> Self { Self::NotAsked }
//! # }
//!
//! async fn view_ledger(
//!     session: AuthSession,
//!     App(authz): App<Arc<AuthzStore<MyEntityProvider>>>,
//!     Path(ledger_id): Path<String>,
//! ) -> Result<String, AppError> {
//!     let user_id = session.user_id().await.ok_or(AuthzError::NoPrincipal)?;
//!
//!     let authz = authz.for_user_id(&user_id.to_string())?;
//!     authz.require("ViewLedger", &ledger_id).await?;
//!
//!     Ok(format!("ledger {ledger_id}"))
//! }
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let schema = r#"{ "MyApp": {
//! #     "entityTypes": { "User": {}, "Resource": {} },
//! #     "actions": { "ViewLedger": { "appliesTo": {
//! #         "principalTypes": ["User"], "resourceTypes": ["Resource"]
//! #     } } }
//! # } }"#;
//! # let (alice, bob) = (UserId::from_bytes([1; 16]), UserId::from_bytes([2; 16]));
//! # let policies = format!(r#"permit (principal == MyApp::User::"{alice}", action, resource);"#);
//! # let policies = Arc::new(PolicyStore::from_text(&policies, schema)?);
//! # let provider = Arc::new(MyEntityProvider::new("MyApp"));
//! # let store = Arc::new(AuthzStore::try_new(policies, provider, "MyApp")?);
//! # let view = async |user: Option<UserId>| {
//! #     let session = test_session();
//! #     if let Some(user) = user {
//! #         let now = MockClock::at_reference().now();
//! #         session.set_authenticated(user, TenantId::from_bytes([9; 16]), now).await;
//! #     }
//! #     view_ledger(session, App(store.clone()), Path("main".into())).await
//! # };
//! # assert_eq!(view(Some(alice)).await.ok().as_deref(), Some("ledger main"));
//! # assert!(matches!(view(Some(bob)).await, Err(AppError::Denied)));
//! # assert!(matches!(view(None).await, Err(AppError::NotAsked)));
//! # Ok(())
//! # }
//! ```
//!
//! `for_user_id` supplies no request context and is for policies that read
//! none. When the policies in force read `context` it answers
//! [`AuthzError::ContextRequired`]; the form below is the way through.
//!
//! # With ABAC context
//!
#![cfg_attr(feature = "testing", doc = "```")]
#![cfg_attr(not(feature = "testing"), doc = "```ignore")]
//! use axess_core::authn::factor::FactorKind;
//! use axess_core::authz::{AuthzError, AuthzSession, AuthzStore, StandardRequestContext};
//! use axess_core::{AuthSession, ClientAddress};
//! use std::sync::Arc;
//! # use axess_core::authz::{AuthzRefusal, PolicyStore};
//! # use axess_core::testing::mock_policy::MockEntityProvider as MyEntityProvider;
//! # use axess_core::testing::{AuthSessionTestExt, MockClock, test_session};
//! # use axess_core::{Clock, authn::ids::{TenantId, UserId}};
//!
//! /// Begins the authorization of a request. A handler takes the session and
//! /// the `ClientAddress`, which the edge resolved, as arguments.
//! async fn authorize(
//!     authz: &Arc<AuthzStore<MyEntityProvider>>,
//!     session: &AuthSession,
//!     client_address: Option<ClientAddress>,
//! ) -> Result<AuthzSession<MyEntityProvider, StandardRequestContext>, AuthzError> {
//!     // What counts as MFA is the application's rule; the session says which
//!     // factors it verified.
//!     let mfa_complete = session.has_completed_factor(&FactorKind::Totp).await;
//!     let ctx = StandardRequestContext::new(mfa_complete, client_address.map(|a| a.ip()));
//!     // The user and the tenant of the session; a session that is not signed
//!     // in is refused with `AuthzError::NoPrincipal`.
//!     authz.for_session(session, ctx).await
//! }
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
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
//! # let policies = "permit (principal, action, resource) when { context.mfa_verified };";
//! # let policies = Arc::new(PolicyStore::from_text(policies, schema)?);
//! # let provider = Arc::new(MyEntityProvider::new("MyApp"));
//! # let store = Arc::new(AuthzStore::try_new(policies, provider, "MyApp")?);
//! # let ledger_id = "main".to_string();
//! # let (user, tenant) = (UserId::from_bytes([1; 16]), TenantId::from_bytes([9; 16]));
//! # let now = MockClock::at_reference().now();
//! # let session = test_session();
//! # assert!(matches!(authorize(&store, &session, None).await, Err(AuthzError::NoPrincipal)));
//! # session.set_authenticated(user, tenant, now).await;
//! # let authz = authorize(&store, &session, None).await?;
//! # assert_eq!(authz.require("PostJournalEntry", &ledger_id).await, Err(AuthzRefusal::Denied));
//! # let factors = vec![FactorKind::Password, FactorKind::Totp];
//! # let session = test_session();
//! # session.begin_authenticating(user, tenant, "both".into(), factors.clone()).await;
//! # for factor in &factors {
//! #     session.advance_factor(factor, now).await;
//! # }
//! # let authz = authorize(&store, &session, None).await?;
//! # assert_eq!(authz.require("PostJournalEntry", &ledger_id).await, Ok(()));
//! # Ok(())
//! # }
//! ```
//!
//! # For any principal
//!
//! [`AuthzStore::for_principal`] begins a session for a [`Principal`], a
//! human or a workload, as the entity [`ToCedarEntity`] makes of it:
//! `axess::Human::"<user id>"` or `axess::Workload::"<SPIFFE URI>"`, with
//! its attributes, in its tenant. The session adds that entity to the ones
//! the provider supplies, so one policy that reads `principal.tenant_id`
//! decides for both kinds:
//!
#![cfg_attr(feature = "testing", doc = "```")]
#![cfg_attr(not(feature = "testing"), doc = "```ignore")]
//! use axess_core::authz::AuthzStore;
//! use axess_core::principal::AuthPrincipal;
//! use axess_core::stack::App;
//! use axum::extract::Path;
//! use std::sync::Arc;
//! # use axess_core::authz::{AuthzError, AuthzRefusal, PolicyStore};
//! # use axess_core::testing::mock_policy::MockEntityProvider as MyEntityProvider;
//! # use axess_core::authn::ids::{TenantId, UserId};
//! # use axess_core::principal::{
//! #     HumanPrincipal, Issuer, Principal, TrustDomain, WorkloadId, WorkloadPrincipal,
//! # };
//! # #[derive(Debug)]
//! # enum AppError { Denied, Undecided, NotAsked }
//! # impl From<AuthzRefusal> for AppError {
//! #     fn from(refused: AuthzRefusal) -> Self {
//! #         match refused {
//! #             AuthzRefusal::Undecided(_) => Self::Undecided,
//! #             _ => Self::Denied,
//! #         }
//! #     }
//! # }
//! # impl From<AuthzError> for AppError {
//! #     fn from(_: AuthzError) -> Self { Self::NotAsked }
//! # }
//!
//! async fn read_report(
//!     principal: AuthPrincipal,
//!     App(authz): App<Arc<AuthzStore<MyEntityProvider>>>,
//!     Path(report_id): Path<String>,
//! ) -> Result<String, AppError> {
//!     let authz = authz.for_principal(&principal)?;
//!     authz.require("read", &report_id).await?;
//!     Ok(format!("report {report_id}"))
//! }
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let attributes = r#""type": "Record", "attributes": { "tenant_id": { "type": "String" },"#;
//! # let schema = format!(r#"{{
//! #     "MyApp": {{ "entityTypes": {{ "Resource": {{}} }}, "actions": {{ "read": {{ "appliesTo": {{
//! #         "principalTypes": ["axess::Human", "axess::Workload"], "resourceTypes": ["Resource"]
//! #     }} }} }} }},
//! #     "axess": {{ "actions": {{}}, "entityTypes": {{
//! #         "Human": {{ "shape": {{ {attributes} "user_id": {{ "type": "String" }} }} }} }},
//! #         "Workload": {{ "shape": {{ {attributes}
//! #             "workload_id": {{ "type": "String" }}, "trust_domain": {{ "type": "String" }},
//! #             "issuer": {{ "type": "String" }}, "tenant_slug": {{ "type": "String" }},
//! #             "service_name": {{ "type": "String" }}
//! #         }} }} }}
//! #     }} }}
//! # }}"#);
//! # let (acme, other) = (TenantId::from_bytes([1; 16]), TenantId::from_bytes([2; 16]));
//! # let policies = format!(
//! #     r#"permit (principal, action, resource) when {{ principal.tenant_id == "{acme}" }};"#);
//! # let policies = Arc::new(PolicyStore::from_text(&policies, &schema)?);
//! # let provider = Arc::new(MyEntityProvider::new("MyApp"));
//! # let store = Arc::new(AuthzStore::try_new(policies, provider, "MyApp")?);
//! # let human = |tenant_id| Principal::Human(HumanPrincipal {
//! #     user_id: UserId::from_bytes([3; 16]),
//! #     tenant_id,
//! #     session_key: None,
//! #     impersonator: None,
//! #     attributes: Default::default(),
//! # });
//! # let trust_domain = TrustDomain::new("example.org")?;
//! # let workload = |tenant_id, slug: &str| Ok::<_, axess_core::principal::IdentityError>(
//! #     Principal::Workload(WorkloadPrincipal {
//! #         workload_id: WorkloadId::build(&trust_domain, "billing", slug)?,
//! #         trust_domain: trust_domain.clone(),
//! #         issuer: Issuer::Cli,
//! #         tenant_id,
//! #         tenant_slug: slug.into(),
//! #         service_name: "billing".into(),
//! #         attributes: Default::default(),
//! #     }));
//! # let read = async |principal| {
//! #     read_report(AuthPrincipal(principal), App(store.clone()), Path("q4".into())).await
//! # };
//! # assert_eq!(read(human(acme)).await.ok().as_deref(), Some("report q4"));
//! # assert_eq!(read(workload(acme, "acme")?).await.ok().as_deref(), Some("report q4"));
//! # assert!(matches!(read(human(other)).await, Err(AppError::Denied)));
//! # assert!(matches!(read(workload(other, "other")?).await, Err(AppError::Denied)));
//! # Ok(())
//! # }
//! ```
//!
//! The user-id constructors are the same path for a principal given as a
//! user id: the principal is `<namespace>::User::"<id>"`, and its entity is
//! the provider's to supply.

use arc_swap::ArcSwap;
use axess_identity::Principal;
use cedar_policy::{Entity, EntityUid};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::{
    context::{BuildRequestContext, NoContext},
    error::AuthzError,
    provider::AuthzEntityProvider,
    reload::ReloadState,
    store::{PolicyEvaluator, make_uid},
};
use crate::principal::cedar::ToCedarEntity;

mod per_request;
pub use per_request::AuthzSession;

// ── AuthzStore ────────────────────────────────────────────────────────────────

/// Application-scoped authorization configuration.
///
/// Holds the policy evaluator, entity provider, and Cedar namespace. Construct
/// once at startup and store in `Arc<AuthzStore<P>>` inside your Axum state.
///
/// Wiring an `AuthzStore` requires both a [`PolicyEvaluator`] (production:
/// `PolicyStore::from_text(...)`) and an adopter-supplied
/// [`AuthzEntityProvider`] impl; the moving parts are non-trivial to set up
/// inside a single doc-test, so a runnable end-to-end example lives in
/// `examples/authz/` and the module-level rustdoc above shows the
/// handler-side usage.
///
/// The policy evaluator sits in a swap slot: [`reload_policies`] replaces it
/// while requests are being decided, and a decision uses the one set it read
/// (see [`reload`](super::reload)).
///
/// [`reload_policies`]: Self::reload_policies
pub struct AuthzStore<P: AuthzEntityProvider> {
    pub(super) evaluator: ArcSwap<Arc<dyn PolicyEvaluator>>,
    pub(super) reload: ReloadState,
    pub(super) provider: Arc<P>,
    pub(super) namespace: Arc<str>,
}

impl<P: AuthzEntityProvider> AuthzStore<P> {
    /// Create an `AuthzStore` and validate the entity provider against the
    /// evaluator's Cedar schema, so a mismatch between the two (a misspelled
    /// `Role` type, say) is a startup error instead of denials, or a
    /// bypassed `forbid`, found in production.
    ///
    /// - `evaluator`: production: `Arc::new(PolicyStore::from_text(...)?)`.
    ///   Tests: `Arc::new(MockPolicyEvaluator::new())`, which has no schema
    ///   and so validates nothing.
    /// - `provider`: your [`AuthzEntityProvider`] implementation.
    /// - `namespace`: the Cedar entity namespace used in your schema and
    ///   policy files (e.g. `"MyApp"`). The principal and action UIDs this
    ///   store builds are in it; a provider builds its own with
    ///   [`make_entity_uid`](super::provider::make_entity_uid).
    ///
    /// # Errors
    ///
    /// Whatever [`AuthzEntityProvider::validate_schema`] returns for the
    /// evaluator's schema.
    pub fn try_new(
        evaluator: Arc<dyn PolicyEvaluator>,
        provider: Arc<P>,
        namespace: impl Into<Arc<str>>,
    ) -> Result<Self, AuthzError> {
        let store = Self::new_unvalidated(evaluator, provider, namespace);
        store.validate()?;
        Ok(store)
    }

    /// Create an `AuthzStore` without checking the provider against the
    /// schema.
    ///
    /// **Prefer [`try_new`](Self::try_new).** A provider whose entity types do
    /// not match the schema denies silently, or lets a `forbid` that names a
    /// type the provider never produces match nothing; nothing reports it
    /// until a request is wrong. Use this only where the provider is
    /// deliberately not valid against the schema, such as a test of the
    /// failure itself.
    pub fn new_unvalidated(
        evaluator: Arc<dyn PolicyEvaluator>,
        provider: Arc<P>,
        namespace: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            evaluator: ArcSwap::from_pointee(evaluator),
            reload: ReloadState::default(),
            provider,
            namespace: namespace.into(),
        }
    }

    /// Validate the entity provider against the Cedar schema.
    ///
    /// [`try_new`](Self::try_new) runs this, and
    /// [`reload_policies`](Self::reload_policies) runs the same check against
    /// the new schema before it swaps, so a provider that does not fit a
    /// reloaded schema refuses the reload.
    pub fn validate(&self) -> Result<(), AuthzError> {
        if let Some(schema) = self.evaluator.load().schema() {
            self.provider.validate_schema(&schema)?;
        }
        Ok(())
    }

    // ── UID builders ──────────────────────────────────────────────────────────

    /// Build a Cedar `User` entity UID in this store's namespace.
    pub fn user_uid(&self, id: &str) -> Result<EntityUid, AuthzError> {
        make_uid(&self.namespace, "User", id)
    }

    /// Build a Cedar `Action` entity UID in this store's namespace.
    pub fn action_uid(&self, name: &str) -> Result<EntityUid, AuthzError> {
        make_uid(&self.namespace, "Action", name)
    }

    // ── Session builders ──────────────────────────────────────────────────────

    /// Begin a per-request authz session for the given user ID, without a
    /// request context.
    ///
    /// For a policy set that never reads `context`: access control that is
    /// role-based or relationship-based throughout. When the policies in
    /// force read `context` (a `context.mfa_verified` rule, an IP check, an
    /// assurance requirement) this answers
    /// [`AuthzError::ContextRequired`] and begins nothing: on an empty
    /// context a `forbid` that guards an optional attribute with
    /// `context has ..` stops applying and the `permit` beside it allows,
    /// so a session without a context is never decided against such a set.
    /// Use [`for_user_id_with_context`][Self::for_user_id_with_context] (or
    /// [`for_session`][Self::for_session]) there.
    ///
    /// The question is asked of the policies in force at this call, and
    /// asked again at every check the session makes: a session begun here
    /// and still held when a reload brings a read of `context` in is not
    /// decided from then on
    /// ([`AuthzUndecided::Context`](super::AuthzUndecided::Context)).
    ///
    /// The session has no tenant; use
    /// [`for_user_in_tenant`][Self::for_user_in_tenant] or
    /// [`for_session`][Self::for_session] when the provider needs one.
    ///
    /// # Errors
    ///
    /// [`AuthzError::ContextRequired`] when the policies in force read
    /// `context`; [`AuthzError::InvalidEntityUid`] for a user id that is not
    /// one.
    pub fn for_user_id(
        self: &Arc<Self>,
        user_id: &str,
    ) -> Result<AuthzSession<P, NoContext>, AuthzError> {
        self.for_user_id_with_context(user_id, NoContext)
    }

    /// Begin a per-request authz session for a user acting in `tenant`,
    /// without a request context.
    ///
    /// The tenant reaches the provider through
    /// [`AuthzEntityProvider::entities_for_tenant`]. As with
    /// [`for_user_id`][Self::for_user_id], this is for a policy set that
    /// never reads `context`; when the policies in force read it, use
    /// [`for_user_in_tenant_with_context`][Self::for_user_in_tenant_with_context].
    ///
    /// # Errors
    ///
    /// As [`for_user_id`][Self::for_user_id].
    pub fn for_user_in_tenant(
        self: &Arc<Self>,
        user_id: &str,
        tenant: &str,
    ) -> Result<AuthzSession<P, NoContext>, AuthzError> {
        self.for_user_in_tenant_with_context(user_id, tenant, NoContext)
    }

    /// Begin a per-request authz session for a user acting in `tenant`, with
    /// the request context the policies read.
    ///
    /// The tenant reaches the provider through
    /// [`AuthzEntityProvider::entities_for_tenant`]; the context is built at
    /// once, as in [`for_user_id_with_context`][Self::for_user_id_with_context].
    ///
    /// # Errors
    ///
    /// As [`for_user_id_with_context`][Self::for_user_id_with_context].
    pub fn for_user_in_tenant_with_context<Ctx: BuildRequestContext>(
        self: &Arc<Self>,
        user_id: &str,
        tenant: &str,
        ctx: Ctx,
    ) -> Result<AuthzSession<P, Ctx>, AuthzError> {
        let mut session = self.for_user_id_with_context(user_id, ctx)?;
        session.tenant = Some(tenant.to_string());
        Ok(session)
    }

    /// Begin a per-request authz session for the authenticated user and
    /// tenant of `session`, with an ABAC context.
    ///
    /// Reads the user and tenant from one snapshot of the session, so they
    /// cannot come from different states, and only reads it: a handler
    /// passes `&auth_session`, a gate its `ReadOnlySession`. Returns
    /// [`AuthzError::NoPrincipal`] when the session is not authenticated,
    /// [`AuthzError::SessionUnverified`] when that could not be checked, and
    /// otherwise what
    /// [`for_user_id_with_context`][Self::for_user_id_with_context] returns.
    pub async fn for_session<Ctx: BuildRequestContext>(
        self: &Arc<Self>,
        session: &crate::session::ReadOnlySession,
        ctx: Ctx,
    ) -> Result<AuthzSession<P, Ctx>, AuthzError> {
        if session.is_unverified().await {
            return Err(crate::authn::SessionUnverified.into());
        }
        let snapshot = session.snapshot().await.ok_or(AuthzError::NoPrincipal)?;
        let mut authz = self.for_user_id_with_context(&snapshot.user_id.to_string(), ctx)?;
        authz.tenant = Some(snapshot.tenant_id.to_string());
        Ok(authz)
    }

    /// Begin a per-request authz session with the request context the
    /// policies read: the way to a decision whenever a policy reads
    /// `context`.
    ///
    /// The context is built immediately and stored for the lifetime of the
    /// session; it is not rebuilt per check. Build it from the authenticated
    /// session and from what the application's own layers established about
    /// the request, never from a value the caller writes.
    ///
    /// A `ctx` that supplies nothing ([`NoContext`]) makes this the same
    /// call as [`for_user_id`][Self::for_user_id], with the same refusal.
    ///
    /// # Errors
    ///
    /// [`AuthzError::ContextRequired`] when `ctx` supplies no context and
    /// the policies in force read `context`; [`AuthzError::Context`] when
    /// the context cannot be built; [`AuthzError::InvalidEntityUid`] for a
    /// user id that is not one.
    pub fn for_user_id_with_context<Ctx: BuildRequestContext>(
        self: &Arc<Self>,
        user_id: &str,
        ctx: Ctx,
    ) -> Result<AuthzSession<P, Ctx>, AuthzError> {
        self.begin(|| Ok((self.user_uid(user_id)?, None)), None, ctx)
    }

    /// Begin a per-request authz session for `principal`, a human or a
    /// workload, without a request context.
    ///
    /// The principal is the entity [`ToCedarEntity`] makes of it
    /// (`axess::Human::"<user id>"` or `axess::Workload::"<SPIFFE URI>"`,
    /// with its attributes), and the session is in the principal's tenant,
    /// which reaches the provider through
    /// [`AuthzEntityProvider::entities_for_tenant`]. As with
    /// [`for_user_id`][Self::for_user_id], this is for a policy set that
    /// never reads `context`; when the policies in force read it, use
    /// [`for_principal_with_context`][Self::for_principal_with_context].
    ///
    /// # Errors
    ///
    /// As [`for_principal_with_context`][Self::for_principal_with_context].
    pub fn for_principal(
        self: &Arc<Self>,
        principal: &Principal,
    ) -> Result<AuthzSession<P, NoContext>, AuthzError> {
        self.for_principal_with_context(principal, NoContext)
    }

    /// Begin a per-request authz session for `principal`, a human or a
    /// workload, with the request context the policies read.
    ///
    /// The session adds the principal's entity to the entities the provider
    /// supplies for each check, so the provider need not build it and one
    /// policy decides for both kinds. The principal's entity is the
    /// library's, with no parents: a provider that supplies an entity of
    /// the same UID must supply the same entity, and one that differs (other
    /// attributes, or parents) denies the check, as a decision cannot hold
    /// two entities of one UID. Groups come from the provider as entities
    /// of their own, with their parent links between them and their members
    /// named on them, so a policy reads `principal in Group::"g".members`
    /// (the principal chapter's "Groups"). The schema, when the store has one, declares
    /// `axess::Human` and `axess::Workload` with the attributes the
    /// principal module documents, or the request is refused at evaluation.
    ///
    /// # Errors
    ///
    /// [`AuthzError::ContextRequired`] when `ctx` supplies no context and
    /// the policies in force read `context`; [`AuthzError::Context`] when
    /// the context cannot be built; [`AuthzError::InvalidEntityUid`] or
    /// [`AuthzError::EntityBuild`] when the principal's entity cannot be
    /// built.
    pub fn for_principal_with_context<Ctx: BuildRequestContext>(
        self: &Arc<Self>,
        principal: &Principal,
        ctx: Ctx,
    ) -> Result<AuthzSession<P, Ctx>, AuthzError> {
        self.begin(
            || {
                let entity = principal.to_cedar_entity()?;
                Ok((entity.uid(), Some(entity)))
            },
            Some(principal.tenant_id().to_string()),
            ctx,
        )
    }

    /// The one way a session begins: the context rule first, then the
    /// principal's UID (and, for a [`Principal`], its entity), then the
    /// context.
    fn begin<Ctx: BuildRequestContext>(
        self: &Arc<Self>,
        principal: impl FnOnce() -> Result<(EntityUid, Option<Entity>), AuthzError>,
        tenant: Option<String>,
        ctx: Ctx,
    ) -> Result<AuthzSession<P, Ctx>, AuthzError> {
        let context_supplied = ctx.supplies_context();
        // The one rule of this module: a policy set that reads `context` is
        // never decided for a session nobody gave a context. It is asked of
        // the evaluator itself, so it holds for every policy set, and it is
        // asked again at each decision (`AuthzSession::evaluate`), because a
        // reload can change the answer under a session already begun.
        if !context_supplied && self.evaluator.load().mentions_context() {
            return Err(AuthzError::ContextRequired);
        }
        let (principal, principal_entity) = principal()?;
        let context = ctx.to_cedar_context()?;
        Ok(AuthzSession {
            store: Arc::clone(self),
            principal,
            principal_entity,
            tenant,
            context,
            context_supplied,
            cache: Mutex::new(HashMap::new()),
            ctx: std::marker::PhantomData,
        })
    }
}

#[cfg(test)]
mod authz_session_tests;

#[cfg(test)]
mod principal_tests;

#[cfg(test)]
mod principal_group_tests;
