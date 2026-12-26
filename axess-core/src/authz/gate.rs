//! [`AuthzGates`]: what every `require_authz!` gate decides with, held by
//! value, and the gates it builds.
//!
//! A gate needs the policies, the provider of the entities they are decided
//! over, the provider of the context when the policies read `context`, the
//! session validator it asks first, and the Cedar namespace its names are in.
//! They only work together, so they are handed over together, where the
//! router is built, as one handle. `require_authz!(gates, "Action",
//! "Type:{id}")` builds a gate that owns a reference to the handle: the gate
//! reads nothing of what it decides with from the request, so a gate without
//! its inputs does not compile, and several handles in one application each
//! decide with their own.
//!
//! A gate is an [`AuthGate`] of the kind `Authenticating`: it admits only a
//! signed-in session the validator holds live, and then asks the policies.
//! It is attached with `.gate(..)`, or through
//! [`route_gate!`](crate::route_gate) when its resource id is a path
//! placeholder.
//!
//! Each gate decides in one non-generic function, compiled once in this
//! crate for every gate site, over that site's own names, parsed once where
//! the gate is built.

use std::sync::Arc;

use axum::extract::rejection::RawPathParamsRejection;
use axum::extract::{FromRequestParts, RawPathParams};
use axum::http::request::Parts;
use cedar_policy::{Context, Entities, EntityId, EntityTypeName, EntityUid};

use super::undecided::{Asked, Provider};
use super::{
    AuthzDecision, AuthzError, AuthzRefusal, AuthzUndecided, ContextRequest, PolicyEvaluator,
    PolicyStore, ProviderError, RequestContextProvider, RequestEntityProvider, store::Snapshot,
};
use crate::authn::{SessionUnverified, SessionValidator};
use crate::session::extractor::{AuthSession, AuthSnapshot, ReadOnlySession};
use crate::stack::AuthGate;

mod template;

pub use template::{ResourceTemplate, has_path_placeholder};
use template::{TemplateId, split_template};

/// What every gate built from it decides with: the policy store, the entity
/// provider, the context provider when the policies read `context`, the
/// session validator, and the Cedar namespace.
///
/// Build it once with [`new`](Self::new), where the router is built, and
/// hand it to `require_authz!`:
///
#[cfg_attr(all(feature = "testing", feature = "memory"), doc = "```")]
#[cfg_attr(not(all(feature = "testing", feature = "memory")), doc = "```ignore")]
/// use axess_core::authz::{AssuranceContextProvider, AuthzError, AuthzGates, PolicyStore};
/// use axess_core::require_authz;
/// use axess_core::stack::prelude::*;
/// use axess_core::stack::{Guarded, Stacked};
/// use axum::{Router, routing::get};
/// use std::sync::Arc;
/// # use axess_core::authn::AuthnService;
/// # use axess_core::authz::{ProviderError, RequestEntityProvider, merge_assurance_schema};
/// # use axess_core::testing::MockClock;
/// # use axess_core::{InMemoryBackend, ReadOnlySession};
/// # use cedar_policy::{Entities, EntityUid};
/// # use std::pin::Pin;
/// # struct MyEntities;
/// # impl RequestEntityProvider for MyEntities {
/// #     fn entities_for<'a>(
/// #         &'a self,
/// #         _: &'a ReadOnlySession,
/// #         _: &'a EntityUid,
/// #         _: &'a EntityUid,
/// #         _: &'a EntityUid,
/// #     ) -> Pin<Box<dyn Future<Output = Result<Entities, ProviderError>> + Send + 'a>> {
/// #         Box::pin(async { Ok(Entities::empty()) })
/// #     }
/// # }
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let mut schema = serde_json::json!({ "MyApp": {
/// #     "entityTypes": { "User": {}, "Platform": {} },
/// #     "actions": { "ManageSettings": { "appliesTo": {
/// #         "principalTypes": ["User"], "resourceTypes": ["Platform"],
/// #         "context": { "type": "Record", "attributes": { "assurance": { "type": "AxessAssurance" } } }
/// #     } } }
/// # } });
/// # merge_assurance_schema(&mut schema, "MyApp")?;
/// # let schema = &schema.to_string();
/// # let policy_text = "permit (principal, action, resource) when { context.assurance has totp };";
/// # let authn = AuthnService::builder_from_backend(InMemoryBackend::new()).build();
/// # let clock = Arc::new(MockClock::at_reference());
/// # let settings = || async { "the settings" };
///
/// let policies = Arc::new(PolicyStore::from_text(policy_text, schema)?);
/// let gates = AuthzGates::new(
///     policies.clone(),
///     Arc::new(MyEntities),
///     // The policies read `context`, so this is not optional.
///     Some(Arc::new(AssuranceContextProvider::new(clock))),
///     authn.session_validator(),
///     "MyApp",
/// )?;
/// let without_context =
///     AuthzGates::new(policies, Arc::new(MyEntities), None, authn.session_validator(), "MyApp");
/// assert!(matches!(without_context, Err(AuthzError::ContextProviderRequired)));
///
/// let routes: Router<Stacked<Guarded>> = Router::new()
///     .route("/settings", get(settings).gate(require_authz!(gates, "ManageSettings", "Platform:tenant")));
/// # Ok(())
/// # }
/// ```
///
/// A gate whose resource id is a path placeholder attaches through
/// [`route_gate!`](crate::route_gate), whose example shows the answers.
///
/// It is not a layer, and the gates read nothing of it from the request:
/// each gate holds the handle it was built from.
///
/// # The context provider
///
/// A store whose policies or templates read the `context` variable
/// ([`PolicyStore::mentions_context`]) cannot be decided without the
/// context: on an empty one a rule that requires `context.mfa_verified`
/// denies every request, and a `forbid` written as
/// `context has mfa_verified && !context.mfa_verified` stops matching, so
/// the `permit` beside it allows. [`new`](Self::new) therefore refuses such
/// a store without a provider. A store that never reads `context` takes
/// `None`, and its gates decide on an empty context.
///
/// # Policy reload
///
/// The store is held by `Arc`, so a reload through
/// [`AuthzStore::reload_policies`](super::session::AuthzStore::reload_policies)
/// on the same `Arc<PolicyStore>` reaches the gates. A handle built with
/// `None` holds its store for as long as it, a clone of it or a gate built
/// from it lives: a reload to a set that reads `context` is refused with
/// [`AuthzError::ContextProviderRequired`] and the set in force stays, so
/// its gates never decide such a set on an empty context. An application
/// whose reloads may bring a read of `context` in passes a provider from the
/// start.
///
/// Cloning is one reference count; every clone is the same handle.
#[derive(Clone)]
pub struct AuthzGates {
    inner: Arc<GatesInner>,
}

/// The inputs, behind one `Arc`, so a gate holds one pointer. With no
/// context provider they hold the store against a set that reads `context`,
/// from [`AuthzGates::new`] until the last clone drops.
struct GatesInner {
    store: Arc<PolicyStore>,
    entities: Arc<dyn RequestEntityProvider>,
    context: Option<Arc<dyn RequestContextProvider>>,
    validator: SessionValidator,
    namespace: Arc<str>,
}

impl AuthzGates {
    /// Put together what the gates decide with.
    ///
    /// - `store`: the compiled policies. Hand the same `Arc` to
    ///   [`AuthzStore::try_new`](super::session::AuthzStore::try_new) when
    ///   the application reloads policies, so a reload reaches the gates.
    /// - `entities`: builds the Cedar entities of each request. Wrap it in
    ///   the caching decorators of [`cache`](super::cache) where building
    ///   them is costly.
    /// - `context`: builds the Cedar context of each request. Required when
    ///   the store reads `context`; `None` for a store that never does.
    /// - `validator`: the session check every gate makes first, the
    ///   service's [`session_validator`](crate::authn::service::AuthnService::session_validator).
    ///   A session the registry no longer holds, or whose tenant the
    ///   identity store does not confirm, is ended and answered 401; one the
    ///   two could not be asked about is kept, and answered 503.
    /// - `namespace`: the Cedar namespace of the principal, the action and
    ///   the resource types, `"MyApp"` or `"MyApp::Sub"`; empty for names in
    ///   no namespace. [`in_namespace`](Self::in_namespace) derives a handle
    ///   for gates in another.
    ///
    /// # Errors
    ///
    /// - [`AuthzError::ContextProviderRequired`] when the store's policies
    ///   read `context` and `context` is `None`;
    /// - [`AuthzError::InvalidNamespace`] when `namespace` is not a Cedar
    ///   name.
    pub fn new(
        store: Arc<PolicyStore>,
        entities: Arc<dyn RequestEntityProvider>,
        context: Option<Arc<dyn RequestContextProvider>>,
        validator: SessionValidator,
        namespace: impl Into<Arc<str>>,
    ) -> Result<Self, AuthzError> {
        Self::build(store, entities, context, validator, namespace.into())
    }

    /// The same store, providers and validator, for gates whose names are in
    /// `namespace`. The handle holds the store as the first does.
    ///
    /// # Errors
    ///
    /// [`AuthzError::InvalidNamespace`] when `namespace` is not a Cedar name.
    pub fn in_namespace(&self, namespace: impl Into<Arc<str>>) -> Result<Self, AuthzError> {
        Self::build(
            Arc::clone(&self.inner.store),
            Arc::clone(&self.inner.entities),
            self.inner.context.clone(),
            self.inner.validator.clone(),
            namespace.into(),
        )
    }

    /// The handle of these inputs, once the namespace parses and, without a
    /// context provider, the store holds no read of `context`. The inputs
    /// become a handle, whose drop releases the store, only once the store
    /// has counted it: a refused handle releases nothing, and so cannot
    /// release another's hold.
    fn build(
        store: Arc<PolicyStore>,
        entities: Arc<dyn RequestEntityProvider>,
        context: Option<Arc<dyn RequestContextProvider>>,
        validator: SessionValidator,
        namespace: Arc<str>,
    ) -> Result<Self, AuthzError> {
        type_in(&namespace, "User")
            .map_err(|e| AuthzError::InvalidNamespace(format!("`{namespace}`: {e}")))?;
        // The one rule: a set that reads `context` is never decided on a
        // context nobody supplied. The store judges it, from the parsed
        // policies, now and at every reload while the handle lives; the
        // handle releases it when it drops.
        if context.is_none() {
            store.hold_context_free()?;
        }
        Ok(Self {
            inner: Arc::new(GatesInner {
                store,
                entities,
                context,
                validator,
                namespace,
            }),
        })
    }

    /// A gate that decides `action` on the resource `resource` names.
    /// `require_authz!(gates, "Action", "Type:{id}")` calls it, with the
    /// template checked in a `const`.
    ///
    /// The principal type (`<namespace>::User`), the action and the
    /// resource's type are parsed here, once, into the gate's own names; no
    /// parsed name is shared with another gate site.
    ///
    /// # Panics
    ///
    /// When the namespace and the template's type, which each passed their
    /// own check, do not join into a Cedar name: never for a handle
    /// [`new`](Self::new) built and a template
    /// [`ResourceTemplate::checked`] passed.
    pub fn gate<const PATH: bool>(
        &self,
        action: &'static str,
        resource: ResourceTemplate<PATH>,
    ) -> AuthGate<PATH> {
        AuthGate::authz(self.spec(action, resource))
    }

    /// What the gate of `action` on `resource` decides with: the handle and
    /// the names parsed for the site.
    fn spec<const PATH: bool>(
        &self,
        action: &'static str,
        resource: ResourceTemplate<PATH>,
    ) -> AuthzSpec {
        let namespace = &self.inner.namespace;
        let parsed = |name: &str| {
            type_in(namespace, name).unwrap_or_else(|e| {
                panic!("`{name}` in the namespace `{namespace}` is not a Cedar name: {e}")
            })
        };
        let (resource_type, id) = split_template(resource.as_str());
        let resource_type = parsed(resource_type);
        let resource_id = match id {
            TemplateId::Literal(literal) => SpecResource::Literal(
                EntityUid::from_type_name_and_id(resource_type, EntityId::new(literal)),
            ),
            TemplateId::Parameter(name) => SpecResource::Parameter {
                name,
                resource_type,
            },
        };
        AuthzSpec {
            gates: self.clone(),
            action_name: action,
            template: resource.as_str(),
            principal_type: parsed("User"),
            action: EntityUid::from_type_name_and_id(parsed("Action"), EntityId::new(action)),
            resource: resource_id,
        }
    }

    /// The policy store the gates decide with.
    pub fn store(&self) -> &Arc<PolicyStore> {
        &self.inner.store
    }
}

impl Drop for GatesInner {
    fn drop(&mut self) {
        if self.context.is_none() {
            self.store.release_context_free();
        }
    }
}

impl std::fmt::Debug for AuthzGates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthzGates")
            .field("namespace", &self.inner.namespace)
            .field("policy_digest", &self.inner.store.digest())
            .field("context_provider", &self.inner.context.is_some())
            .finish()
    }
}

/// The Cedar type `name` in `namespace`: `name` alone in no namespace. The
/// error is Cedar's account of why the name does not parse.
fn type_in(namespace: &str, name: &str) -> Result<EntityTypeName, String> {
    let parsed: Result<EntityTypeName, cedar_policy::ParseErrors> = if namespace.is_empty() {
        name.parse()
    } else {
        format!("{namespace}::{name}").parse()
    };
    parsed.map_err(|e| e.to_string())
}

/// What one gate site decides with: the handle and the names parsed for the
/// site.
pub(crate) struct AuthzSpec {
    gates: AuthzGates,
    /// The action, as written, for the log lines and the refusals of
    /// requests no name was built for.
    action_name: &'static str,
    /// The resource template, as written, likewise.
    template: &'static str,
    principal_type: EntityTypeName,
    action: EntityUid,
    resource: SpecResource,
}

impl AuthzSpec {
    /// The action and the template, for the gate's `Debug`.
    pub(crate) fn describe(&self) -> (&'static str, &'static str) {
        (self.action_name, self.template)
    }

    /// The principal of the session whose user is `user_id`: `User` in the
    /// namespace, with the id as it is, never parsed.
    fn principal(&self, user_id: &str) -> EntityUid {
        EntityUid::from_type_name_and_id(self.principal_type.clone(), EntityId::new(user_id))
    }
}

/// Where a site's resource comes from.
enum SpecResource {
    /// `Type:literal`: the whole name, built once.
    Literal(EntityUid),
    /// `Type:{name}`: the value of the path parameter `name`, under the type.
    Parameter {
        name: &'static str,
        resource_type: EntityTypeName,
    },
}

/// Why a gate did not let a request through.
pub(crate) enum AuthzRefused {
    /// The validator refused the session, or it is not signed in: 401, or
    /// the gate's login redirect.
    NotSignedIn,
    /// The policies, or a provider or the request's resource before them,
    /// deny: 403, or `step_up_required` with the step-up that would permit.
    /// Or the check could not be made: 503.
    Policy(AuthzRefusal),
}

/// The decision of one gate on one request: `Ok`, with the snapshot of the
/// principal it read, when the policies allow it.
///
/// The session is asked first: a caller the validator refuses is refused as
/// not signed in, whatever the path. Then the resource is built from the
/// request, the entities and the context are asked for, and the policies
/// decide. What does not answer on the way leaves the request undecided: it
/// is let through no more than a denied one, and is not called denied.
pub(crate) async fn decide(
    spec: &AuthzSpec,
    session: &AuthSession,
    parts: &mut Parts,
) -> Result<AuthSnapshot, AuthzRefused> {
    let inputs = &spec.gates.inner;
    match inputs.validator.enforce_read_only(session).await {
        Ok(true) => {}
        Ok(false) => return Err(AuthzRefused::NotSignedIn),
        Err(SessionUnverified) => {
            // The person is not known when the layer could not check the
            // session, and no name is built yet: the event carries the
            // strings the names would be built from.
            let user_id = session.user_id().await.map(|id| id.to_string());
            super::audit::emit_undecided(
                user_id.as_deref().unwrap_or_default(),
                spec.action_name,
                spec.template,
                "session_unverified",
            );
            return Err(AuthzRefused::Policy(AuthzUndecided::Session.into()));
        }
    }
    // One read of the session answers "as whom": the id cannot come from
    // another state than the check.
    let Some(snapshot) = session.snapshot().await else {
        return Err(AuthzRefused::NotSignedIn);
    };
    let user_id = snapshot.user_id.to_string();
    let params = match &spec.resource {
        SpecResource::Literal(_) => None,
        SpecResource::Parameter { .. } => Some(RouteParams::read(parts).await),
    };
    let resource = resource_of(spec, params.as_ref(), parts, &user_id)?;
    evaluate(spec, session, parts, &user_id, resource, params.as_ref()).await?;
    Ok(snapshot)
}

/// The request's resource, borrowed from the site's names and the request's
/// parameters: built into its name where it is asked for, so the policies
/// take the name by value, and the deny path, which asks the store again,
/// builds it again rather than every allowed request cloning it.
#[derive(Clone, Copy)]
enum Resource<'a> {
    /// The literal's name, built once with the gate.
    Literal(&'a EntityUid),
    /// The template's type, and the value of its path parameter.
    Value {
        resource_type: &'a EntityTypeName,
        value: &'a str,
    },
}

impl Resource<'_> {
    /// The resource's name: for a value, the value as it is, never parsed,
    /// so no character of it is refused and none can choose the type.
    fn uid(self) -> EntityUid {
        match self {
            Self::Literal(uid) => uid.clone(),
            Self::Value {
                resource_type,
                value,
            } => EntityUid::from_type_name_and_id(resource_type.clone(), EntityId::new(value)),
        }
    }
}

/// The route the request matched, as registered, for the gate's log lines:
/// never the path the client sent, which can carry a credential. Looked up
/// only where a line is logged.
fn route(parts: &Parts) -> &str {
    crate::logged_route::logged_route(&parts.extensions)
}

/// The resource of the request: the literal's name, or the template's type
/// with the value of its one path parameter in `params`, the matched
/// route's, taken whole as the route decoded it. A request whose parameters
/// cannot give that value is refused with 403 and an audited denial
/// (`invalid_resource`): the route has no such parameter, holds it more
/// than once, or its parameters are not UTF-8 once percent-decoded.
fn resource_of<'a>(
    spec: &'a AuthzSpec,
    params: Option<&'a RouteParams>,
    parts: &Parts,
    user_id: &str,
) -> Result<Resource<'a>, AuthzRefused> {
    let (name, resource_type) = match &spec.resource {
        SpecResource::Literal(uid) => return Ok(Resource::Literal(uid)),
        SpecResource::Parameter {
            name,
            resource_type,
        } => (*name, resource_type),
    };
    match params.map_or(PathValue::Missing, |params| params.value(name)) {
        PathValue::Found(value) => {
            return Ok(Resource::Value {
                resource_type,
                value,
            });
        }
        PathValue::Missing => tracing::error!(
            macro_name = "require_authz!",
            route = %route(parts),
            parameter = name,
            resource_template = spec.template,
            "the matched route has no path parameter the resource template names; the gate refuses every request on it"
        ),
        PathValue::Repeated => tracing::error!(
            macro_name = "require_authz!",
            route = %route(parts),
            parameter = name,
            resource_template = spec.template,
            "the matched route holds the path parameter the resource template names more than once, as a nest prefix and a route that name it alike do; the gate refuses every request on it"
        ),
        PathValue::Unreadable => tracing::debug!(
            macro_name = "require_authz!",
            route = %route(parts),
            parameter = name,
            "a path parameter is not UTF-8 once percent-decoded; refused"
        ),
    }
    // No name exists to render, so the decision event carries the strings
    // the names would have been built from.
    super::audit::emit_early_deny(user_id, spec.action_name, spec.template, "invalid_resource");
    Err(AuthzRefused::Policy(AuthzRefusal::Denied))
}

/// The parameters of the matched route, as axum hands them to a handler's
/// `Path`.
enum RouteParams {
    /// The parameters, percent-decoded; none when the request reached the
    /// gate without a route.
    Read(Option<RawPathParams>),
    /// A parameter of the matched route is not UTF-8 once percent-decoded,
    /// so axum hands none of them out.
    Unreadable,
}

impl RouteParams {
    /// The matched route's parameters, read once.
    async fn read(parts: &mut Parts) -> Self {
        match RawPathParams::from_request_parts(parts, &()).await {
            Ok(params) => Self::Read(Some(params)),
            Err(RawPathParamsRejection::MissingPathParams(_)) => Self::Read(None),
            Err(_) => Self::Unreadable,
        }
    }

    /// The parameters axum hands a handler: none outside a matched route or
    /// when one is not UTF-8.
    fn raw(&self) -> Option<&RawPathParams> {
        match self {
            Self::Read(params) => params.as_ref(),
            Self::Unreadable => None,
        }
    }

    /// The value of the parameter `name`, whole and never split, borrowed
    /// from the parameters. A name the route holds twice gives no value.
    fn value(&self, name: &str) -> PathValue<'_> {
        let Self::Read(params) = self else {
            return PathValue::Unreadable;
        };
        let mut values = params
            .iter()
            .flat_map(RawPathParams::iter)
            .filter(|(key, _)| *key == name)
            .map(|(_, value)| value);
        match (values.next(), values.next()) {
            (Some(value), None) => PathValue::Found(value),
            (Some(_), Some(_)) => PathValue::Repeated,
            (None, _) => PathValue::Missing,
        }
    }
}

/// What a request holds for the path parameter a resource names.
enum PathValue<'a> {
    /// The value, percent-decoded.
    Found(&'a str),
    /// The matched route has no such parameter, or the request reached the
    /// gate without a route.
    Missing,
    /// The matched route holds the parameter more than once: a route nested
    /// under a prefix that names a parameter alike, or a route that names
    /// it twice. A handler may read either value (a map keeps the last, a
    /// tuple reads both), so neither is the resource's id.
    Repeated,
    /// A parameter of the matched route is not UTF-8 once percent-decoded,
    /// so axum hands none of them out.
    Unreadable,
}

/// The policies' answer on the request's principal, the user `user_id`,
/// and its action and resource: `Ok` when they allow it, the refusal
/// otherwise. `params` are the route parameters the gate read for its
/// resource, handed to the context provider so it does not read them
/// again; `None` for a literal resource, which read none.
///
/// The principal and the resource are built once and moved into the
/// decision, so an allowed request clones three of the site's names: the
/// principal type, the resource type or literal name, and the action. A
/// denied one builds the principal and the resource again to ask which
/// step-up would permit it.
async fn evaluate(
    spec: &AuthzSpec,
    session: &AuthSession,
    parts: &mut Parts,
    user_id: &str,
    source: Resource<'_>,
    params: Option<&RouteParams>,
) -> Result<(), AuthzRefused> {
    let inputs = &spec.gates.inner;
    let action_uid_parsed = &spec.action;
    let principal = spec.principal(user_id);
    let resource = source.uid();
    let asked = Asked {
        principal: &principal,
        action: action_uid_parsed,
        resource: &resource,
    };

    // The entities, through the provider (and the caching decorators it may
    // be wrapped in). The provider reads the session, read only, for the
    // tenant and any other session state the principal's attributes need.
    //
    // A record that does not exist, which the provider denies, and one the
    // policies deny are answered alike. So a denial here is held until the
    // context is asked for, as it is for the other: a context provider that
    // cannot answer leaves both undecided, and its time is spent on both.
    let read: &ReadOnlySession = session;
    let entities = match inputs
        .entities
        .shared_entities_for(read, &principal, &resource, action_uid_parsed)
        .await
    {
        Ok(entities) => Ok(entities),
        Err(denied @ ProviderError::Deny(_)) => Err(denied),
        Err(error) => {
            let refusal = Provider::Entities.refusal(error, &asked, Some(route(parts)));
            return Err(AuthzRefused::Policy(refusal));
        }
    };

    // The request context. The handle's provider builds it from the session,
    // read only, and what the gate reads of the request. A handle without
    // one decides on an empty context: its store refuses a set that reads
    // `context` for as long as the handle lives.
    let answer = match &inputs.context {
        Some(provider) => {
            let request = ContextRequest::new(read, parts);
            let request = match params {
                Some(params) => request.with_params(params.raw()),
                None => request,
            };
            Some(provider.context_for(&request).await)
        }
        None => None,
    };
    let context = match answer {
        Some(Ok(c)) => c,
        Some(Err(error)) => {
            let refusal = Provider::Context.refusal(error, &asked, Some(route(parts)));
            return Err(AuthzRefused::Policy(refusal));
        }
        None => Context::empty(),
    };
    let entities = match entities {
        Ok(entities) => entities,
        Err(denied) => {
            let refusal = Provider::Entities.refusal(denied, &asked, Some(route(parts)));
            return Err(AuthzRefused::Policy(refusal));
        }
    };

    // A denial is the standard 403; one a step-up the policies name would
    // cure answers `step_up_required` with that step-up. The context is
    // kept for that question: its clone is one reference count. Both
    // questions are asked of one snapshot of the set, so a reload between
    // them cannot answer the second.
    let evaluator: Arc<dyn PolicyEvaluator> = Arc::<PolicyStore>::clone(&inputs.store);
    let snapshot = Snapshot::of(evaluator);
    let decision = snapshot.is_authorized(
        &entities,
        principal,
        action_uid_parsed.clone(),
        resource,
        context.clone(),
    );
    match decision {
        AuthzDecision::Allow => Ok(()),
        AuthzDecision::Deny => {
            let refused = refusal(
                &snapshot,
                &entities,
                spec.principal(user_id),
                action_uid_parsed.clone(),
                source.uid(),
                context,
            );
            if let AuthzRefusal::StepUpRequired(step_up) = &refused {
                tracing::debug!(
                    macro_name = "require_authz!",
                    %step_up,
                    route = %route(parts),
                    "denied; a step-up the policies name would permit"
                );
            }
            Err(AuthzRefused::Policy(refused))
        }
    }
}

/// The refusal of a denied request: `step_up_required` with the step-up
/// when the store says one would permit it
/// ([`PolicyEvaluator::step_up_for`]), the plain denial otherwise.
fn refusal(
    snapshot: &Snapshot,
    entities: &Entities,
    principal: EntityUid,
    action: EntityUid,
    resource: EntityUid,
    context: Context,
) -> AuthzRefusal {
    snapshot
        .step_up_for(entities, principal, action, resource, context)
        .map_or(AuthzRefusal::Denied, AuthzRefusal::StepUpRequired)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod handle_tests;
