//! The `AuthzEntityProvider` trait: the application's bridge between its data
//! layer and Cedar's entity graph.
//!
//! # Why this trait exists
//!
//! Cedar evaluates policies against an *entity set*: a graph of typed entities
//! with attributes and parent relationships. The library has no knowledge of
//! your schema: you own your tables, your IDs, and your relationship model.
//! Implementing this trait is how you teach Axess what to load and how to
//! represent it as Cedar entities.
//!
//! # What `entities_for` must return
//!
//! The returned [`cedar_policy::Entities`] should include everything Cedar needs
//! to evaluate the (principal, action, resource) triple:
//!
//! - The **principal** entity (the authenticated user) with its attributes
//!   (tenant, any ABAC attributes) and **parents** set to its role entity UIDs.
//!   A session begun with
//!   [`AuthzStore::for_principal`](super::AuthzStore::for_principal) adds the
//!   principal's own `axess::Human` or `axess::Workload` entity itself; the
//!   provider leaves it out, or supplies exactly that entity.
//! - The **role** entities: one per role the principal holds, with their
//!   own parent hierarchy if roles are hierarchical.
//! - The **resource** entity (the specific instance being accessed) with
//!   attributes (tenant, owner, status, etc.).
//! - Any other entities referenced by your Cedar policies (e.g. a tenant
//!   entity if policies check `principal.tenant == resource.tenant`).
//!
//! The `action` parameter is provided so that read-only actions can skip
//! loading attributes only needed for write policies: purely optional
//! optimisation; loading more than needed is always safe.
//!
//! # Example
//!
//! ```rust,ignore
//! use axess_core::authz::{AuthzEntityProvider, AuthzError};
//! use cedar_policy::{Entities, EntityUid};
//!
//! pub struct MyEntityProvider {
//!     db: sqlx::SqlitePool,
//!     namespace: String,
//! }
//!
//! impl AuthzEntityProvider for MyEntityProvider {
//!     type ResourceId = uuid::Uuid;
//!     type Error = sqlx::Error;
//!
//!     async fn entities_for(
//!         &self,
//!         principal: &EntityUid,
//!         resource_id: &uuid::Uuid,
//!         _: &EntityUid,
//!     ) -> Result<Entities, sqlx::Error> {
//!         // load user, roles, document from DB and build Entities
//!         todo!()
//!     }
//!
//!     async fn entities_for_tenant(
//!         &self,
//!         principal: &EntityUid,
//!         tenant: Option<&str>,
//!         resource_id: &uuid::Uuid,
//!         action: &EntityUid,
//!     ) -> Result<Entities, sqlx::Error> {
//!         // load the same entities, scoped to `tenant`; an application with
//!         // no tenants calls `entities_for` for `None` and refuses `Some`
//!         todo!()
//!     }
//!
//!     fn resource_uid(&self, id: &uuid::Uuid) -> Result<EntityUid, AuthzError> {
//!         // build Document::"uuid" UID
//!         todo!()
//!     }
//! }
//! ```

use cedar_policy::{Entities, Entity, EntityUid, Schema};

use super::error::AuthzError;

// ── validate_sample_entities ────────────────────────────────────────────────

/// Cross-check a provider's canonical sample entities against a Cedar schema.
///
/// The intended body of most [`AuthzEntityProvider::validate_schema`]
/// implementations: build one exemplar entity per type the provider
/// emits at runtime (realistic attributes, correct parent references)
/// and pass them here. Cedar's own [`Entities::from_entities`] with the
/// schema attached rejects unknown types, missing required attributes,
/// wrong scalar types, and malformed parent references.
///
/// This is startup-only work; the same helper is safe to call at future
/// hot-reload time if you ever swap providers.
///
/// # Example
///
/// ```rust,ignore
/// use axess_core::authz::{AuthzEntityProvider, AuthzError, validate_sample_entities};
/// use cedar_policy::Schema;
///
/// impl AuthzEntityProvider for MyProvider {
///     // ...
///     fn validate_schema(&self, schema: &Schema) -> Result<(), AuthzError> {
///         validate_sample_entities(
///             [
///                 self.sample_user()?,
///                 self.sample_document()?,
///                 self.sample_tenant()?,
///             ],
///             schema,
///         )
///     }
/// }
/// ```
pub fn validate_sample_entities(
    samples: impl IntoIterator<Item = Entity>,
    schema: &Schema,
) -> Result<(), AuthzError> {
    Entities::from_entities(samples, Some(schema))
        .map(|_| ())
        .map_err(|e| AuthzError::EntityBuild(format!("{e:?}")))
}

/// Application-supplied bridge between the data layer and Cedar entity graphs.
///
/// Implement this trait once per application (or per resource domain). Axess
/// calls [`entities_for`][Self::entities_for] for every authorization check,
/// passing the result directly to Cedar for evaluation.
///
/// Native `async fn`: no `async-trait` macro required (Rust 1.75+).
///
/// # Tenant-qualified Cedar IDs are mandatory in multi-tenant deployments
///
/// Cedar's `EntityUid` has no built-in awareness of axess tenants. Two
/// tenants both with a user "alice" produce the *same* `EntityUid`
/// `"App::User::\"alice\""` if the implementation forms ids from the
/// raw identifier alone. The Cedar policy engine then evaluates rules
/// against a graph where Alice-from-tenant-A and Alice-from-tenant-B
/// are indistinguishable: a cross-tenant authorisation hole.
///
/// Implementations MUST qualify resource and principal ids by tenant.
/// Three workable conventions:
///
/// * **Composite-id encoding:** `App::User::"<tenant_id>:<user_id>"`,
///   simple, opaque, requires schema awareness in callers that emit
///   Cedar requests.
/// * **Per-tenant Cedar namespace:** `Tenant_<id>::User::"alice"`,
///   isolates each tenant in a separate type cluster; works well when
///   tenants are statically known.
/// * **Tenant attribute on every entity:** `App::User::"<user_id>"` with
///   a `tenant: Tenant::"<id>"` attribute and policies that always
///   constrain `principal.tenant == resource.tenant`. Most flexible;
///   easiest to forget a single policy.
///
/// Pick one and apply it consistently. The convenience helpers
/// [`make_entity_uid`] / [`make_action_uid`] do not enforce a choice;
/// the caller controls the id string. A future axess release may add a
/// schema-validation pass that rejects untenanted entity types; until
/// then this is a load-bearing application invariant.
///
/// # `entities_for_tenant` is required
///
/// A provider states what it does for a check made in a tenant. One that
/// ignores the tenant would otherwise give no tenant isolation without saying
/// so, so there is no default:
///
/// ```compile_fail,E0046
/// use axess_core::authz::{AuthzEntityProvider, AuthzError};
/// use cedar_policy::{Entities, EntityUid, Schema};
///
/// struct Silent;
///
/// impl AuthzEntityProvider for Silent {
///     type ResourceId = String;
///     type Error = AuthzError;
///
///     async fn entities_for(
///         &self,
///         _: &EntityUid,
///         _: &String,
///         _: &EntityUid,
///     ) -> Result<Entities, AuthzError> {
///         Ok(Entities::empty())
///     }
///
///     fn resource_uid(&self, _: &String) -> Result<EntityUid, AuthzError> {
///         unreachable!()
///     }
///
///     fn validate_schema(&self, _: &Schema) -> Result<(), AuthzError> {
///         Ok(())
///     }
/// }
/// ```
pub trait AuthzEntityProvider: Send + Sync {
    /// The type used to identify a resource in your application domain
    /// (e.g. `uuid::Uuid`, `i64`, a domain-specific newtype).
    type ResourceId: Send + Sync;

    /// The error type returned when entity materialization fails.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Build the Cedar entity set for a single authorization check.
    ///
    /// Called once per `require` / `is_permitted` call unless the result is
    /// already in the request-scoped entity cache. See the module-level docs
    /// for what must be included in the returned [`Entities`].
    ///
    /// Any error from this method is treated as a denial (fail-closed).
    fn entities_for(
        &self,
        principal: &EntityUid,
        resource_id: &Self::ResourceId,
        action: &EntityUid,
    ) -> impl std::future::Future<Output = Result<Entities, Self::Error>> + Send;

    /// [`entities_for`](Self::entities_for) for a check made in a known
    /// tenant.
    ///
    /// [`AuthzSession`][super::session::AuthzSession] calls this with the
    /// tenant its session was opened for (see
    /// [`AuthzStore::for_user_in_tenant`][super::session::AuthzStore::for_user_in_tenant]
    /// and [`AuthzStore::for_session`][super::session::AuthzStore::for_session]),
    /// `None` when it was opened without one. Load the principal's roles and
    /// the resource for that tenant only.
    ///
    /// Required, with no default: a provider that ignored the tenant would
    /// give no tenant isolation without saying so. One that is not tenant
    /// aware answers `None` by calling [`entities_for`](Self::entities_for)
    /// and refuses `Some(tenant)` with an error of its own, which the session
    /// treats as a denial.
    fn entities_for_tenant(
        &self,
        principal: &EntityUid,
        tenant: Option<&str>,
        resource_id: &Self::ResourceId,
        action: &EntityUid,
    ) -> impl std::future::Future<Output = Result<Entities, Self::Error>> + Send;

    /// Build the Cedar [`EntityUid`] for a resource instance.
    ///
    /// Must produce a UID whose type matches the Cedar schema. The namespace
    /// is the provider's responsibility: typically captured at construction
    /// time from the same value passed to [`AuthzStore::try_new`][super::session::AuthzStore::try_new].
    fn resource_uid(&self, id: &Self::ResourceId) -> Result<EntityUid, AuthzError>;

    /// Startup validation: assert that this provider's entity types
    /// exist in the compiled Cedar schema.
    ///
    /// Called by [`AuthzStore::validate`][super::session::AuthzStore::validate]
    /// if you invoke it at startup. **No default implementation**: every
    /// adopter must type the body explicitly. If your application has no
    /// tenant model (single-tenant or system-only) and no schema invariants
    /// to enforce, write `Ok(())` as a deliberate acknowledgement. A silent
    /// default is a footgun: it lets a multi-tenant adopter ship without
    /// ever checking that entity UIDs are tenant-qualified.
    fn validate_schema(&self, schema: &Schema) -> Result<(), AuthzError>;
}

// ── RequestEntityProvider ───────────────────────────────────────────────────

/// Object-safe entity provider: sibling of [`AuthzEntityProvider`] for
/// runtime polymorphism.
///
/// `AuthzEntityProvider` keeps a typed associated `ResourceId`, which is
/// great for ergonomic handler code that knows its concrete provider but
/// makes the trait non-object-safe. `RequestEntityProvider` erases the
/// resource type to [`EntityUid`] so it can live behind
/// `Arc<dyn RequestEntityProvider>` in an
/// [`AuthzGates`](super::gate::AuthzGates) handle and be consumed
/// generically by the gates and cache decorators that don't know the
/// application's concrete provider type.
///
/// # When to implement
///
/// You implement *both* traits when you want both ergonomic typed APIs
/// and the `require_authz!` route macro. The implementations share their
/// data layer; `RequestEntityProvider::entities_for` is typically a thin
/// adapter calling the typed `AuthzEntityProvider::entities_for` after
/// reconstructing your `ResourceId` from the supplied `EntityUid`.
///
/// Apps that only use `require_authz!` (and not `AuthzStore`/`AuthzSession`
/// directly) can implement `RequestEntityProvider` alone.
///
/// # Wrapping with caches
///
/// The cache decorators in [`crate::authz::cache`] are parameterised over
/// `RequestEntityProvider` so the same cache stack composes regardless of
/// the concrete inner provider:
///
/// ```rust,ignore
/// let provider: PlatformProvider = ...;                                    // typed
/// let provider: Arc<dyn RequestEntityProvider> = Arc::new(
///     EntityCache::new(
///         ValkeyEntityCache::new(provider, valkey, Duration::from_secs(60))
///     )
/// );
/// ```
///
/// # Why the session is in the signature, read only
///
/// Cedar policies frequently key off attributes that depend on the
/// session's current state, most commonly the active tenant in
/// multi-tenant deployments, but also things like the authenticated-at
/// time, MFA recency, or app-defined custom session data. The principal
/// `EntityUid` alone cannot convey these; the session is the natural
/// per-request anchor for them.
///
/// The provider is asked a question, so it is given the session as a
/// [`ReadOnlySession`](crate::session::ReadOnlySession), which has none of
/// the session's writes: a gate may stand between the session and CSRF,
/// where a write would be one CSRF never saw. A helper that takes
/// `&ReadOnlySession` is handed `&auth_session` from a handler, since
/// `AuthSession` dereferences to it.
///
/// An implementation that needs no session state still takes the
/// parameter, since the trait fixes it, and takes it as a bare `_`
/// (`_: &'a ReadOnlySession`). A name with a `_` prefix is refused by the
/// repository's gate.
///
/// # Caching contract
///
/// The cache decorators key an entry on `(principal, tenant, resource,
/// action)` and nothing else from the session. Entities that vary with
/// other session state would be served across sessions of the same user and
/// tenant for the whole TTL: a password-only session would read the
/// entities built for a session that completed MFA.
///
/// Therefore keep the entities to durable facts (roles, group membership,
/// ownership, tenant) and carry per-session facts (MFA status, step-up
/// recency, impersonation) in the Cedar context, which is built per request
/// and never cached (see
/// [`RequestContextProvider`][super::context::RequestContextProvider]).
/// A provider that must put session state into the entities declares it
/// through [`cache_discriminator`](Self::cache_discriminator).
///
/// # Async return shape
///
/// Returns `Pin<Box<dyn Future + Send + 'a>>`: the standard object-safe
/// pattern for async trait methods on stable Rust. axess does not depend
/// on `async-trait`; the boxed-future return is one allocation per call,
/// which is dominated by the underlying DB / network work.
pub trait RequestEntityProvider: Send + Sync {
    /// Build the Cedar entity set required to evaluate
    /// `(principal, action, resource)` for this session's request.
    ///
    /// All UIDs are passed by reference so the implementation can dispatch
    /// on principal type, action verb, and resource type without having
    /// to clone. The returned `Entities` must include every entity
    /// transitively referenced by Cedar policies that could fire for this
    /// request; see `AuthzEntityProvider`'s module docs for the full
    /// inclusion contract.
    ///
    /// `session` gives the session's reads (tenant_id, user_id, the custom
    /// bag) for attributes the provider needs to set on the principal
    /// entity, and none of its writes.
    ///
    /// Returning an `Err` is treated as authorization denial (fail-closed)
    /// by callers. Errors from this method are NOT cached by the
    /// decorators in [`crate::authz::cache`]; transient failures retry
    /// on the next call.
    fn entities_for<'a>(
        &'a self,
        session: &'a crate::session::ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        action: &'a EntityUid,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Entities, AuthzError>> + Send + 'a>,
    >;

    /// A string naming the session state this provider's entities depend on
    /// beyond the principal, the tenant, the resource and the action.
    ///
    /// The caching decorators in [`crate::authz::cache`] key their entries on
    /// `(principal, tenant, resource, action)` only. A provider that reads
    /// anything else from the session (a step-up level, an impersonation
    /// flag) and writes it into the entities would otherwise serve one
    /// session's entities to another session of the same user and tenant.
    /// Return that state here and the decorators add it to the key (hashed
    /// for Valkey). The default, `None`, declares that the entities depend on
    /// nothing else, which is the supported shape: put per-request facts in
    /// the Cedar context instead (see the module docs on caching).
    ///
    /// Decorators forward this to the provider they wrap, so a stack of
    /// caches sees the inner provider's value.
    fn cache_discriminator<'a>(
        &'a self,
        session: &'a crate::session::ReadOnlySession,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + 'a>> {
        let _ = session;
        Box::pin(async { None })
    }

    /// [`entities_for`](Self::entities_for), returning the entity set
    /// behind an [`Arc`](std::sync::Arc).
    ///
    /// Callers that only evaluate policies against the set (the
    /// `require_authz!` gate among them) use this method so that a caching
    /// decorator can hand out the cached set without copying it. The
    /// default wraps the result of `entities_for`; the decorators in
    /// [`crate::authz::cache`] override it to return the shared cached
    /// value, and their `entities_for` clones out of it.
    fn shared_entities_for<'a>(
        &'a self,
        session: &'a crate::session::ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        action: &'a EntityUid,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<std::sync::Arc<Entities>, AuthzError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.entities_for(session, principal, resource, action)
                .await
                .map(std::sync::Arc::new)
        })
    }
}

// ── Entity UID helpers ──────────────────────────────────────────────────────

/// Build a Cedar [`EntityUid`] from a namespace, type name, and entity ID.
///
/// Example: `make_entity_uid("MyApp", "User", "alice")` produces `MyApp::User::"alice"`.
///
/// Returns an error if the resulting type or ID string is invalid per Cedar's grammar.
pub fn make_entity_uid(
    namespace: &str,
    type_name: &str,
    entity_id: &str,
) -> Result<EntityUid, AuthzError> {
    let full_type = if namespace.is_empty() {
        type_name.to_string()
    } else {
        format!("{namespace}::{type_name}")
    };
    let type_name = full_type.parse().map_err(|e| {
        AuthzError::InvalidEntityUid(format!("invalid entity type `{full_type}`: {e}"))
    })?;
    let eid = cedar_policy::EntityId::new(entity_id);
    Ok(EntityUid::from_type_name_and_id(type_name, eid))
}

/// Build a Cedar action [`EntityUid`] from a namespace and action name.
///
/// Example: `make_action_uid("MyApp", "ReadDocument")` produces `MyApp::Action::"ReadDocument"`.
pub fn make_action_uid(namespace: &str, action_name: &str) -> Result<EntityUid, AuthzError> {
    make_entity_uid(namespace, "Action", action_name)
}
