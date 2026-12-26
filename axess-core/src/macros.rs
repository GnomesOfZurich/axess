//! The authorization macros (feature `authz`): `require_authz!` builds a
//! gate that asks the Cedar policies, and `route_gate!` routes a gate whose
//! resource id is a path placeholder, checking the placeholder against the
//! path. Both expand through `$crate` paths, so they work the same through
//! the `axess` facade.

/// A Cedar authorization gate: admits a signed-in session that the handle's
/// validator holds live, when the policies permit the action on the
/// resource; answers 401 to any other caller, and 403 to a caller the
/// policies deny.
///
/// `require_authz!(gates, "ViewLedger", "Ledger:{id}")` returns an
/// [`AuthGate`](crate::stack::AuthGate) of the kind `Authenticating`, which
/// is not a tower layer. A gate whose resource id is a literal attaches with
/// `.gate(..)` or `.gate_routes(..)` on a stacked router or method router,
/// with `.gate(..)` on one method's handler, or in a session assembly's
/// slot. A gate whose resource id is a path placeholder attaches through
/// [`route_gate!`](crate::route_gate), which checks the placeholder against
/// the route's path.
///
/// # Arguments
///
/// 1. **`gates`**: the [`AuthzGates`](crate::authz::gate::AuthzGates)
///    handle, a value or a reference: the policies, the providers, the
///    session validator and the namespace every gate built from it decides
///    with. The gate holds the handle; it reads nothing of it from the
///    request.
/// 2. **`action`**: the Cedar action name, a string literal, e.g.
///    `"ViewLedger"`, combined with the handle's namespace into
///    `Namespace::Action::"ViewLedger"`.
/// 3. **`resource`**: a string literal, `"<Type>:{<name>}"` or
///    `"<Type>:<literal>"`, e.g. `"Ledger:{id}"` or `"Platform:global"`.
///    - The type runs to the first single `:` (a `::` belongs to a
///      namespaced type such as `"Sub::Ledger:{id}"`), is a Cedar name, and
///      becomes `Namespace::Type`.
///    - The id is one placeholder `{name}`, `name` an ASCII identifier, read
///      whole from the matched route's path parameter `name`; or a literal
///      with no brace.
///    - The value reaches the policy as a Cedar entity id and is never
///      parsed (`doc:tpl:x`, or `a/b` sent as `a%2Fb`), so it cannot choose
///      the type. A value equal to a literal id names that literal's
///      resource: `/ledgers/main` under `"Ledger:{id}"` and a gate on
///      `"Ledger:main"` decide on one entity.
///    - The template is checked at compile time
///      ([`ResourceTemplate::checked`](crate::authz::gate::ResourceTemplate::checked)).
///      These do not compile: a session placeholder (`{$tenant}`,
///      `{$user}`), a second placeholder, text around one, a name that is
///      not an ASCII identifier (`{doc-id}`), a brace in a literal id
///      (`a}b`), an unclosed or empty brace, an empty id, no single `:`, and
///      a type that holds a placeholder or is not a Cedar name.
///
/// # Tenants
///
/// A resource's id says nothing about its tenant. The entity provider loads
/// the resource with its tenant as an attribute or a parent, read from where
/// the resource is stored, and the policy compares the two:
/// `resource.tenant == principal.tenant`. The stored tenant says where the
/// resource belongs. When the provider cannot find the resource, the gate
/// refuses with 403.
///
/// The principal is always `User:<id>` with the id the authenticated session
/// carries: user ids are issued by the application and held in the session,
/// never read from the request.
///
/// # The session check
///
/// The gate asks the handle's session validator first, and answers 401 to a
/// session it refuses: a guest, a login part-way through, and a signed-in
/// session the registry no longer holds or whose tenant the identity store
/// does not confirm, which it ends, clearing the stored session. So a
/// session ended by a password reset, a suspension or an administrator is
/// refused here even while its record remains.
///
/// # Request context
///
/// The handle's context provider builds the Cedar context
/// (`context.mfa_verified` and similar attributes) from the session and the
/// request head. No error of a provider lets a request through; see the
/// failure responses. A
/// handle built without one belongs to a policy store that never reads
/// `context`, and its gates evaluate with an empty context; the store
/// refuses a reload to a set that reads `context` for as long as the handle
/// lives.
///
/// # Failure responses
///
/// - **401 Unauthorized**: the caller is not signed in, or the validator
///   refused the session.
/// - **403 Forbidden**: Cedar policy denied the request
///   (`axess_core::authz::AuthzDenied`), or, when a step-up named by a
///   policy's `@step_up` annotation would permit it, answers
///   `{"error": "step_up_required", "step_up": "<name>"}`
///   (`axess_core::authz::AuthzRefusal::StepUpRequired`), naming the
///   step-up and nothing of the policy.
/// - **403 Forbidden**, recorded with `reason=entity_provider_denied` or
///   `context_denied`: a provider refused the request with
///   `axess_core::authz::ProviderError::Deny`.
/// - **503 Service Unavailable** with a `Retry-After`, recorded with
///   `decision=undecided`: the check could not be made, because a provider
///   could not answer (`ProviderError::Undecided`) or a store the session
///   check asks did not. The session is kept, and nothing was denied.
/// - **403 Forbidden**, recorded with `reason=invalid_resource`, when the
///   request cannot form the resource. An anonymous caller gets 401 first.
///   The cases:
///   - the matched route has no path parameter the placeholder names
///     (reachable only through `gate_unchecked_path`);
///   - it holds the parameter more than once, as a route nested under a
///     prefix with a parameter of the same name does; neither value is
///     taken;
///   - its path parameters are not valid UTF-8 after percent-decoding.
///
///   The first two are logged at `error!` with the route template and the
///   parameter.
///
/// # Examples
///
#[cfg_attr(all(feature = "testing", feature = "memory"), doc = "```")]
#[cfg_attr(not(all(feature = "testing", feature = "memory")), doc = "```ignore")]
/// use axess_core::authz::PolicyStore;
/// use axess_core::authz::gate::AuthzGates;
/// use axess_core::stack::prelude::*;
/// use axess_core::stack::{Guarded, Stacked};
/// use axess_core::{require_authz, route_gate};
/// use axum::{Router, routing::get};
/// use std::sync::Arc;
/// # use axess_core::authn::{AuthnService, FactorOutcome, RequestAudit};
/// # use axess_core::authz::{ProviderError, RequestEntityProvider};
/// # use axess_core::testing::{test_csrf, test_edge, test_signing_key};
/// # use axess_core::{AuthSession, AuthStack, ReadOnlySession, principal::SessionPrincipals};
/// # use axess_core::{InMemoryBackend, MemorySessionRegistry, MemorySessionStore};
/// # use axum::{body::Body, http::Request};
/// # use cedar_policy::{Entities, EntityUid};
/// # use std::pin::Pin;
/// # use tower::ServiceExt;
///
/// # struct MyEntityProvider;
/// # impl RequestEntityProvider for MyEntityProvider {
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
/// # #[tokio::main]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let schema = r#"{ "MyApp": {
/// #     "entityTypes": { "User": {}, "Platform": {}, "Ledger": {} },
/// #     "actions": {
/// #         "ManageUsers": { "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Platform"] } },
/// #         "ViewLedger": { "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Ledger"] } }
/// #     }
/// # } }"#;
/// # let policies = r#"
/// #     permit (principal, action == MyApp::Action::"ViewLedger", resource == MyApp::Ledger::"main");
/// # "#;
/// # let store = InMemoryBackend::new()
/// #     .with_default_tenant("acme", "Acme Inc.")
/// #     .with_user_password("alice", "acme", "Sample2+Sample");
/// # let authn = AuthnService::builder_from_backend(store)
/// #     .with_registry(MemorySessionRegistry::new())
/// #     .build();
/// # let list_users = || async { "every user" };
/// # let get_ledger = || async { "a ledger" };
///
/// let store = Arc::new(PolicyStore::from_text(policies, schema)?);
/// // `None`: these policies never read `context`. A store that does is
/// // refused here unless a context provider is passed.
/// let gates = AuthzGates::new(
///     store,
///     Arc::new(MyEntityProvider),
///     None,
///     authn.session_validator(),
///     "MyApp",
/// )?;
///
/// let routes: Router<Stacked<Guarded>> = Router::new()
///     // A literal resource id: no path parameter is read.
///     .route("/users", get(list_users).gate(require_authz!(
///         gates, "ManageUsers", "Platform:global")));
/// // The resource id is the `{id}` path parameter, checked against the route.
/// let routes = route_gate!(routes, "/ledgers/{id}",
///     get(get_ledger) => require_authz!(gates, "ViewLedger", "Ledger:{id}"),
/// );
/// # let logins = authn.clone();
/// # let login = move |session: AuthSession, audit: RequestAudit| async move {
/// #     let service = logins.with_audit_context(audit);
/// #     let login = service.login_with_password("alice", "acme", "Sample2+Sample", &session).await;
/// #     matches!(login, Ok(FactorOutcome::Authenticated)).to_string()
/// # };
/// # let routes = routes.route("/login", get(login));
/// # let sessions = authn.sessions(MemorySessionStore::new(), test_signing_key(42))?;
/// # let stack = AuthStack::new((), test_edge());
/// # let routes = stack
/// #     .guarded(routes)
/// #     .csrf(test_csrf())
/// #     .sessions(sessions, SessionPrincipals::session())?;
/// # let app = stack.edge(routes).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
/// # let answer = app.clone().oneshot(Request::get("/login").body(Body::empty())?).await?;
/// # let set = answer.headers().get_all("set-cookie").iter();
/// # let cookies: Vec<_> = set.filter_map(|c| c.to_str().ok()?.split(';').next()).collect();
/// # let cookie = cookies.join("; ");
/// # let status = async |path: &str, cookie: &str| {
/// #     let asked = Request::get(path).header("cookie", cookie).body(Body::empty());
/// #     Ok::<_, Box<dyn std::error::Error>>(app.clone().oneshot(asked?).await?.status())
/// # };
/// # assert_eq!(status("/ledgers/main", "").await?, 401);
/// # assert_eq!(status("/ledgers/main", &cookie).await?, 200);
/// # assert_eq!(status("/ledgers/other", &cookie).await?, 403);
/// # assert_eq!(status("/users", &cookie).await?, 403);
/// # Ok(())
/// # }
/// ```
///
/// # The resource id
///
/// A gate with a placeholder reads the one path parameter it names, from
/// the matched route's raw path parameters, once per request: the value a
/// handler's `Path` extractor gets, percent-decoded and never split. It
/// does not conflict with a handler's `Path<T>` extractor: both read the
/// same parsed path data. A gate with a literal id reads no path
/// parameter, so it decides alike on any route or a fallback.
#[cfg(feature = "authz")]
#[cfg_attr(docsrs, doc(cfg(feature = "authz")))]
#[macro_export]
macro_rules! require_authz {
    // The handle first: there is no form without one. `$action` and
    // `$resource` are literals, which identify the policy decision point,
    // and the template is checked in a `const`, where one that is not a
    // resource template fails to compile with its fault.
    ($gates:expr, $action:literal, $resource:literal $(,)?) => {{
        const RESOURCE: $crate::authz::gate::ResourceTemplate<
            { $crate::authz::gate::has_path_placeholder($resource) },
        > = $crate::authz::gate::ResourceTemplate::checked($resource);
        $crate::authz::gate::AuthzGates::gate(&$gates, $action, RESOURCE)
    }};
}

/// Routes `path` with method routers, each behind an authorization gate
/// whose resource id is a path placeholder, checked against `path` at
/// compile time.
///
#[cfg_attr(all(feature = "testing", feature = "memory"), doc = "```")]
#[cfg_attr(not(all(feature = "testing", feature = "memory")), doc = "```ignore")]
/// use axess_core::stack::GateState;
/// use axess_core::{gate_fn_with_state, require_authz, route_gate};
/// use axum::{extract::Request, middleware::Next, response::Response};
/// use axum::{http::StatusCode, routing::{get, post}};
/// # use axess_core::authz::{PolicyStore, gate::AuthzGates};
/// # use axess_core::stack::{Guarded, Stacked};
/// # use axum::Router;
/// # use std::sync::Arc;
/// # use axess_core::authn::{AuthnService, FactorOutcome, RequestAudit};
/// # use axess_core::authz::{ProviderError, RequestEntityProvider};
/// # use axess_core::testing::{test_csrf, test_edge, test_signing_key};
/// # use axess_core::{AuthSession, AuthStack, ReadOnlySession, principal::SessionPrincipals};
/// # use axess_core::{InMemoryBackend, MemorySessionRegistry, MemorySessionStore};
/// # use axum::body::Body;
/// # use cedar_policy::{Entities, EntityUid};
/// # use std::pin::Pin;
/// # use tower::ServiceExt;
///
/// /// Refuses every request while the review is closed.
/// async fn refuse_closed_review(
///     GateState(open): GateState<bool>,
///     request: Request,
///     next: Next,
/// ) -> Result<Response, StatusCode> {
///     if open { Ok(next.run(request).await) } else { Err(StatusCode::CONFLICT) }
/// }
/// # struct MyEntityProvider;
/// # impl RequestEntityProvider for MyEntityProvider {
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
/// # #[tokio::main]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let schema = r#"{ "MyApp": {
/// #     "entityTypes": { "User": {}, "Document": {} },
/// #     "actions": {
/// #         "ReadDocument": { "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Document"] } },
/// #         "WriteDocument": { "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Document"] } }
/// #     }
/// # } }"#;
/// # let policies = r#"permit (principal, action == MyApp::Action::"ReadDocument", resource);"#;
/// # let store = InMemoryBackend::new()
/// #     .with_default_tenant("acme", "Acme Inc.")
/// #     .with_user_password("alice", "acme", "Sample2+Sample");
/// # let authn = AuthnService::builder_from_backend(store)
/// #     .with_registry(MemorySessionRegistry::new())
/// #     .build();
/// # let list_reviewers = || async { "every reviewer" };
/// # let assign_reviewer = || async { "assigned" };
/// # let gates = AuthzGates::new(
/// #     Arc::new(PolicyStore::from_text(policies, schema)?),
/// #     Arc::new(MyEntityProvider),
/// #     None,
/// #     authn.session_validator(),
/// #     "MyApp",
/// # )?;
/// # let mut answers = Vec::new();
/// # for open in [true, false] {
/// # let routes: Router<Stacked<Guarded>> = Router::new();
///
/// let routes = route_gate!(routes, "/doc/{id}/reviewers",
///     get(list_reviewers)
///         => require_authz!(gates, "ReadDocument", "Document:{id}")
///         => gate_fn_with_state(open, refuse_closed_review),
///     post(assign_reviewer) => require_authz!(gates, "WriteDocument", "Document:{id}"),
/// );
/// # let logins = authn.clone();
/// # let login = move |session: AuthSession, audit: RequestAudit| async move {
/// #     let service = logins.with_audit_context(audit);
/// #     let login = service.login_with_password("alice", "acme", "Sample2+Sample", &session).await;
/// #     matches!(login, Ok(FactorOutcome::Authenticated)).to_string()
/// # };
/// # let routes = routes.route("/login", get(login));
/// # let sessions = authn.sessions(MemorySessionStore::new(), test_signing_key(42))?;
/// # let stack = AuthStack::new((), test_edge());
/// # let routes = stack
/// #     .guarded(routes)
/// #     .csrf(test_csrf())
/// #     .sessions(sessions, SessionPrincipals::session())?;
/// # let app = stack.edge(routes).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
/// # let answer = app.clone().oneshot(Request::get("/login").body(Body::empty())?).await?;
/// # let set = answer.headers().get_all("set-cookie").iter();
/// # let cookies: Vec<_> = set.filter_map(|c| c.to_str().ok()?.split(';').next()).collect();
/// # let cookie = cookies.join("; ");
/// # let status = async |path: &str, cookie: &str| {
/// #     let asked = Request::get(path).header("cookie", cookie).body(Body::empty());
/// #     Ok::<_, Box<dyn std::error::Error>>(app.clone().oneshot(asked?).await?.status())
/// # };
/// # answers.push(status("/doc/7/reviewers", "").await?.as_u16());
/// # answers.push(status("/doc/7/reviewers", &cookie).await?.as_u16());
/// # }
/// # // The outer gate decides first, for an anonymous caller too.
/// # assert_eq!(answers, [401, 200, 409, 409]);
/// # Ok(())
/// # }
/// ```
///
/// Each arm is a method router, then optionally `=>` and the authorization
/// gate, written `require_authz!(..)`, `axess::require_authz!(..)` or
/// `::axess::require_authz!(..)` (any other path does not match), then any
/// number of `=> gate`, each applied outside the ones before it. A gate the
/// method router already carries stands inside the authorization gate. An
/// arm without `=>` is an ungated method router.
///
/// A method no arm routes is answered 405 by the last arm, inside that
/// arm's gates, as merged method routers keep the later fallback: so its
/// authorization gate decides first, and under an ungated last arm the 405
/// meets no gate. Put the arm whose gate should stand before a wrong
/// method last.
///
/// So under a gated last arm, one arm alone included, a wrong method meets
/// the gate as any request does: an anonymous caller is answered 401, one
/// the policies deny 403 with its decision event, and only one they permit
/// 405. A gate on one method's handler leaves the 405 outside it, but takes
/// no placeholder, so a placeholder gate always stands around the 405.
///
/// A placeholder the path does not have does not compile: the gate would
/// refuse every request on the route. A placeholder that comes from a
/// `nest` prefix, which no macro can see, attaches by name with
/// `gate_unchecked_path` on the method router.
#[cfg(feature = "authz")]
#[cfg_attr(docsrs, doc(cfg(feature = "authz")))]
#[macro_export]
macro_rules! route_gate {
    // One arm without a gate: the method router as it is. First: the main
    // rule's `:expr` matcher fails the whole call on a token it cannot
    // parse.
    (@arm $path:literal; $mr:expr;) => {
        $crate::__private::GatedArm::ungated($mr)
    };

    // One arm with its gates: the placeholder checked against the path in
    // a `const`, the authorization gate around the method router, and each
    // outer gate around that.
    (@arm $path:literal; $mr:expr; ($gates:expr, $action:literal, $resource:literal) [] $( ($outer:expr) )*) => {{
        const _: () = $crate::__private::assert_placeholders_in_path($path, $resource);
        $crate::__private::GatedArm::new($mr, $crate::require_authz!($gates, $action, $resource))
            $( .outer($outer) )*
    }};

    // The same, with a limiter inside the authorization gate.
    (@arm $path:literal; $mr:expr; ($gates:expr, $action:literal, $resource:literal) [$limiter:expr] $( ($outer:expr) )*) => {{
        const _: () = $crate::__private::assert_placeholders_in_path($path, $resource);
        $crate::__private::GatedArm::new(
            $mr,
            $crate::require_authz!($gates, $action, $resource).then($limiter),
        )
            $( .outer($outer) )*
    }};

    ($router:expr, $path:literal, $(
        $mr:expr $( => $(::)? $(axess ::)? require_authz ! ( $gates:expr , $action:literal , $resource:literal $(,)? )
                     $( . then ( $limiter:expr ) )?
                     $( => $outer:expr )* )?
    ),+ $(,)?) => {
        $crate::__private::route_gated($router, $path, [
            $( $crate::route_gate!(@arm $path; $mr; $( ($gates, $action, $resource) [$($limiter)?] $( ($outer) )* )?) ),+
        ])
    };
}
