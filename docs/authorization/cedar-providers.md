# Entity providers and request context

A Cedar policy evaluates a request (principal, action, resource) against
an entity graph (roles, groups, owners) and a request context (per-request
facts). You supply both, per request: the graph through
`AuthzEntityProvider`, the context through `StandardRequestContext` or a
type of your own. The policy set is loaded at startup and can be replaced
live (see [Live policy reload](live-policy-reload.md), which also covers
registering entity caches so a reload drops them).

## The entity provider

```rust
# use axess::authz::{AuthzError, ProviderError};
# use cedar_policy::{Entities, EntityUid, Schema};
pub trait AuthzEntityProvider: Send + Sync {
    /// How your application names a resource: a `String` id, a typed
    /// key, whatever the domain uses.
    type ResourceId: Send + Sync;

    fn entities_for(
        &self,
        principal: &EntityUid,
        resource_id: &Self::ResourceId,
        action: &EntityUid,
    ) -> impl Future<Output = Result<Entities, ProviderError>> + Send;

    /// `entities_for` for a session opened in a tenant (`None` without one).
    fn entities_for_tenant(
        &self,
        principal: &EntityUid,
        tenant: Option<&str>,
        resource_id: &Self::ResourceId,
        action: &EntityUid,
    ) -> impl Future<Output = Result<Entities, ProviderError>> + Send;

    /// Turn one of your resource ids into the Cedar UID policies match on.
    fn resource_uid(&self, id: &Self::ResourceId) -> Result<EntityUid, AuthzError>;

    /// Check this provider's entity types against the schema.
    fn validate_schema(&self, schema: &Schema) -> Result<(), AuthzError>;
}
# axess_check_book::same_entity_provider!(AuthzEntityProvider);
```

- **One resource per call.** One call answers one question, so load what
  that decision needs.
- **The principal is an `EntityUid`**, not a `Principal`. Look up its
  `id()`; its type is whatever your schema calls a principal.
- **`action`** lets a provider load less; many ignore it (`_: &EntityUid`).
- **`entities_for_tenant`** has no default, so a provider cannot ignore
  the tenant silently. One that is not tenant-aware answers `None` by
  calling `entities_for` and refuses `Some(tenant)` with
  `ProviderError::deny`.
- **Return `Entities`**, Cedar's typed graph: each entity has a UID,
  attributes and parent UIDs.

Return enough to answer the policies, and no more. An entity a policy
needs but the provider omitted is absent, and the policy silently does not
match: it looks like a too-strict policy. Extra entities waste database
time.

### A denial, or no answer

No error of a provider lets a request through. An entity provider and a
context provider both return `ProviderError`, which says why there is no
answer, because the person at the other end is told one of two things:

| The provider returns | Because | Gate and session | Response | Decision event |
|---|---|---|---|---|
| `ProviderError::deny(why)` | the record does not exist or is not this caller's to name; a header or a path value of the request does not read | `AuthzRefusal::Denied` | 403 | `decision = "deny"` |
| `ProviderError::undecided(error)` | a database or a service did not answer; the entities or the context could not be built; the provider does not know the resource type it was asked for | `AuthzRefusal::Undecided` | 503 with a `Retry-After` | `decision = "undecided"` |

**A record that does not exist is a `deny`.** It then gets the same answer
as a record the policies forbid, and a stranger who tries ids does not
learn which exist. As `undecided` it would answer 503 beside the other's
403, and tell them.

There is no conversion from another error, so `?` on a query does not
compile until the provider has said which it is:

```rust
use axess::authz::ProviderError;
# use cedar_policy::EntityUid;
# struct Db;
# impl Db {
#     async fn document(&self, id: u64) -> std::io::Result<Option<&'static str>> {
#         match id {
#             1 => Ok(Some("report")),
#             2 => Ok(None),
#             _ => Err(std::io::Error::other("no connection")),
#         }
#     }
# }
# type DocumentId = u64;
# async fn title_of(db: &Db, resource: &EntityUid) -> Result<&'static str, ProviderError> {

// What the client chose, before anything is asked with it.
let id: DocumentId = resource
    .id()
    .unescaped()
    .parse()
    .map_err(|_| ProviderError::deny("not a document id"))?;
let row = db.document(id).await.map_err(ProviderError::undecided)?;
let Some(row) = row else {
    return Err(ProviderError::deny("no document has this id"));
};
# Ok(row)
# }
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let ask = async |id: &str| {
#     let uid = axess::authz::make_entity_uid("MyApp", "Document", id)?;
#     Ok::<_, axess::authz::AuthzError>(title_of(&Db, &uid).await)
# };
# assert_eq!(ask("1").await?.ok(), Some("report"));
# assert!(matches!(ask("2").await?, Err(ProviderError::Deny(_))));
# assert!(matches!(ask("a word").await?, Err(ProviderError::Deny(_))));
# assert!(matches!(ask("3").await?, Err(ProviderError::Undecided(_))));
# Ok(())
# }
```

**Check the id before the first query.** A path value reaches the provider
as the client sent it, any text at all, and a database refuses some: a NUL
in a text, a word where a number belongs. Asked without the check, it
answers with an error, the error is marked `undecided`, and anyone signed in
can cause a 503 at will and ring the alert on outages with it.

A provider with several errors of its own says it once, in
`impl From<MyError> for ProviderError`, as the provider below does. The
text and the error go to the log, and nothing of either to the response.

What still tells a missing record from a forbidden one:

- **The provider's own time.** A load that ends after its first query
  answers sooner than one that goes on to the owner and the folders. A gate
  asks the context provider in both cases, and that is all it can make
  alike.
- **A load in steps.** The first query finds no record: `deny`, 403. The
  record is there, and the next query, for its owner, fails: `undecided`,
  503. Someone who can exhaust the connection pool can bring that about.
- **An entity cache.** It keeps entity sets and no errors, so the second
  request for a forbidden record is quicker than the second for a missing
  one. While the database is down, the forbidden one is still a 403 and the
  missing one a 503.
- **A `@step_up` rule.** `step_up_required` is answered for a record that
  exists and that this caller would reach after the step-up.

Where ids can be guessed and this matters:

- Load what does not depend on the record first (the person's roles), and
  the record last, in one query with everything the decision reads of it (its
  owner, its folders). Then no query runs for a record that is there and not
  for one that is missing, and whatever fails, fails for both.
- To close the cache's difference too, do not deny a missing record: return
  the set with an entity for it that belongs to no one (no owner, no tenant).
  The policies deny it, and the cache keeps it as it keeps every other.

### What to load

- **The principal's parents:** its roles and groups.
  `principal in Role::"finance-viewer"` needs `Role::"finance-viewer"` in
  the principal's parents.
- **The principal's durable attributes:** tenant id, department,
  clearance, any custom attribute policies read. Facts about the session
  (MFA, authentication recency, impersonation) go in the context, because
  entity sets are cached across sessions.
- **The resource's parents:** its tenant, project or other grouping.
  `resource in TenantData::"acme"` needs `TenantData::"acme"` in the
  resource's parents.
- **The resource's attributes:** owner, visibility, classification.
- **Relationships:** `resource.owner == principal` needs `owner` set to
  the principal's UID. Express a share as a resource attribute
  (`shared_with`) or a parent (a viewers group).

### A worked provider

This is the provider from `examples/authz`, included from the file CI
compiles. It reads from an in-memory map; a database-backed provider
issues the same queries.

```rust,ignore
{{#include ../../examples/authz/src/provider.rs:provider}}
```

- Build the entities with the schema
  (`Entities::from_entities(entities, Some(&schema))`), so Cedar checks
  their shape.
- Do not build action entities. The policy store adds the schema's actions
  and action groups to every evaluation, so a `forbid` over
  `action in Action::"Mutating"` applies whatever the provider builds.
- Build every entity any policy can reach from the principal or resource.
- Batch loads per request (one query for memberships, one or two for
  resources), not per policy or entity.

## Caching entities, not decisions

axess caches entity graphs and never decisions. A decision depends on the
entities, the policy set and the context, and any of them can change
between cache write and read. An entity graph is a function of the
database at a point in time, so it can be cached for as long as the
application tolerates staleness.

`EntityCache` is an LRU-plus-TTL decorator around a
`RequestEntityProvider`, the form of the provider that the gates of
`require_authz!` take:

```rust
use axess::authz::cache::EntityCache;
use std::time::Duration;
# use axess::authz::{RequestEntityProvider, make_action_uid, make_entity_uid};
# use axess_check_book::setup::authorization::Documents;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let provider = Documents;
let cached = EntityCache::new(provider)
    .with_capacity(10_000)
    .with_ttl(Duration::from_secs(60));
# let session = axess::testing::test_session();
# let user = make_entity_uid("MyApp", "User", "alice")?;
# let report = make_entity_uid("MyApp", "Document", "report")?;
# let view = make_action_uid("MyApp", "View")?;
# let first = cached.entities_for(&session, &user, &report, &view).await?;
# assert_eq!(cached.entities_for(&session, &user, &report, &view).await?, first);
# assert_eq!((cached.stats().misses, cached.stats().hits), (1, 1));
# cached.invalidate_resource(&report);
# cached.entities_for(&session, &user, &report, &view).await?;
# assert_eq!((cached.stats().misses, cached.stats().hits), (2, 1));
# Ok(())
# }
```

Hand it to `AuthzGates::new` as the entity provider. An `AuthzStore` takes
your `AuthzEntityProvider` itself: its sessions keep the entities of a
repeated check for one request and share nothing between requests.

- The key is `(principal, tenant, resource, action)`. Every session of one
  user and tenant asking the same question gets the same entity set for
  the TTL.
- TTL decisions go through an injected `Clock`, so tests drive expiry
  without sleeping.
- Entities must hold durable facts only. If they held session state, a
  password-only session would read the entities built after another
  session's MFA and pass a `principal.mfa_verified` policy. Put such facts
  in the context (`context.mfa_verified`), which is built per request and
  never cached.
- A provider that must put session state in its entities overrides
  `RequestEntityProvider::cache_discriminator`, returning a string naming
  that state (`"mfa=1"`). The caches add it to the key (hashed in
  Valkey). The default is `None`. Caching decorators forward the call.
- Errors are not cached, neither a denial nor a missing answer.

**Invalidation is yours.** axess cannot know when your data changed. The
`CacheInvalidator` trait, on the in-process and the Valkey cache alike:

- `EntityCache::invalidate`: call it from whatever changes a principal's
  roles or a resource's authorization attributes;
- `invalidate_resource(uid)`: drops every entry built for that resource,
  and every entry whose entity set holds that UID, so it also serves a
  changed parent (a folder, group or role). The Valkey cache keeps a
  per-UID index set to find them. Each new entry takes the names of expired
  ones out of it, with a Lua script, so the cache's Valkey user needs
  `+@scripting`, or [its rights one by one](../sessions/backends.md#what-the-valkey-user-needs):
  without them nothing is cached, and each load logs a `warn`;
- `invalidate_principal` and `invalidate_tenant`.

An invalidation also discards a load running when it was called, so a
stale build cannot refill the entry. It reaches the cache it is called on
alone. With `EntityCache` over `ValkeyEntityCache`, invalidate the inner cache
first (`outer.inner()`) and then the outer one: in the other order, or without
the inner one, the next check fills the outer cache with the old entry.

The TTL is the lever: 60 seconds suits a deployment where a role change
may take a minute to apply. Anything tighter needs your role-change code to
invalidate.

**Valkey clusters.** Every key the cache writes begins with its prefix in
braces (`{axess}` by default), its hash tag, so all entries and index
keys share one slot and an invalidation's `SCAN` and `DEL` reach them all.
It is good practice to name the prefix in braces of your own as well
(`ValkeyEntityCache::with_prefix("{axess}")`): the text up to the first `}`
stays the tag, and the keys share a slot under every release. Before 0.20.0
a prefix without special characters was not enough for that. A
prefix that is empty or begins with `}` leaves the tag empty: on a
clustered client the cache then stores nothing, every check reads the
provider, and the first check logs why at `warn`.

**A server that is down.** Set `default_command_timeout` in the
`PerformanceConfig` of the cache's `fred` client: its default is none, and an
authorization check then waits for the server instead of asking the provider.

## Request context

The context carries what differs between two sessions of one user: MFA
status, IP address, request time, keys of your own.

```rust
# use axess::{Timestamp, authz::AssuranceContext};
# use std::net::IpAddr;
pub struct StandardRequestContext {
    pub mfa_verified: bool,
    pub ip_address: Option<IpAddr>,
    pub timestamp: Option<Timestamp>,
    pub assurance: Option<AssuranceContext>,
    pub key_bound: Option<bool>,
}
# axess_check_book::same_struct!(axess::authz::StandardRequestContext => StandardRequestContext {
#     mfa_verified, ip_address, timestamp, assurance, key_bound,
# });
```

It is built with `new` or `at`, and takes the two optional facts after
that:

```rust
use axess::authz::{AssuranceContext, StandardRequestContext};
# use axess::Clock;
# use axess::authz::{AuthzError, BuildRequestContext};
# fn main() -> Result<(), AuthzError> {
# let (session_assurance, clock) = (Vec::new(), axess::testing::MockClock::at_reference());
# let (mfa_verified, key_bound) = (true, true);
# let address = std::net::SocketAddr::from(([10, 0, 0, 7], 443));

let context = StandardRequestContext::new(mfa_verified, Some(address.ip()));
# let named = |context: StandardRequestContext| -> Result<Vec<String>, AuthzError> {
#     let mut names: Vec<_> = context.to_cedar_context()?.into_iter().map(|(name, _)| name).collect();
#     names.sort();
#     Ok(names)
# };
# assert_eq!(named(context)?, ["ip_address", "mfa_verified"]);

let context = StandardRequestContext::at(mfa_verified, Some(address.ip()), clock.now())
    .with_assurance(AssuranceContext::from_session(&session_assurance, clock.now()))
    .with_key_bound(key_bound);
# let all = ["assurance", "ip_address", "key_bound", "mfa_verified", "timestamp"];
# assert_eq!(named(context)?, all);
# Ok(())
# }
```

- `new` takes the MFA status and the client IP, which the `ClientAddress`
  handler argument carries from the edge (`Some(address.ip())`). What counts
  as MFA is your rule. The session records which factors it verified:
  `session.has_completed_factor(&FactorKind::Totp)` answers for one kind,
  and `session.assurance()` gives what each factor proved.
- `at` adds the request time from your `Clock`.
- The context carries `mfa_verified` always, `ip_address` when `Some`,
  `timestamp` only from `at`, and `assurance` and `key_bound` only when
  added. Other keys need a type of your own (see
  [Your own keys](#your-own-keys)).

```cedar,ignore
permit (
    principal,
    action == Action::"write",
    resource
) when {
    context.mfa_verified
    && context.ip_address like "10.*"
};
```

Declare the context in each action's schema (Cedar's JSON schema format,
which `PolicyStore::from_text` reads):

```json
"context": {
  "type": "Record",
  "attributes": {
    "mfa_verified": { "type": "Boolean" },
    "ip_address": { "type": "String" }
  }
}
```

- Policies are validated against the schema when the set is loaded or
  reloaded. Strict validation refuses a read of an undeclared attribute,
  or of an optional one without a `has` guard.
- A request is checked at evaluation. One that omits a required attribute,
  or carries an undeclared one, is denied.
- A request that omits an optional attribute makes every `context has`
  guard false: a `permit` no longer grants and a `forbid` no longer
  forbids.
- Neither raises an `AuthzError`. The reason for a denial is on the
  `axess::authz::decision` target.

### The context in `require_authz!`

A `require_authz!` gate decides with an `AuthzGates` handle built with the
router. A gate reads no store or provider from the request, and a gate
without its handle does not compile.

```rust
use axess::authn::FactorKind;
use axess::authz::{
    AuthzGates, BuildRequestContext, ContextRequest, ProviderError, RequestContextProvider,
    StandardRequestContext,
};
use axum::routing::delete;
use cedar_policy::Context;
use std::pin::Pin;
use std::sync::Arc;
# use axess_check_book::setup::authorization::{Alice, Documents, policies, service_of, site_of};
# use axess_check_book::setup::factors::Acme;

/// The facts the policies read: whether the session proved a second factor,
/// and the client address.
struct MfaContext;

impl RequestContextProvider for MfaContext {
    fn context_for<'a>(
        &'a self,
        request: &'a ContextRequest<'_>,
    ) -> Pin<Box<dyn Future<Output = Result<Context, ProviderError>> + Send + 'a>> {
        Box::pin(async move {
            let session = request.session();
            let mfa = session.has_completed_factor(&FactorKind::Totp).await
                || session.has_completed_factor(&FactorKind::Fido2).await;
            let address = request.address().map(|a| a.ip());
            StandardRequestContext::new(mfa, address)
                .to_cedar_context()
                .map_err(ProviderError::undecided)
        })
    }
}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (policy_store, entities) = (policies()?, Arc::new(Documents));
# let acme = Arc::new(Acme::new().await?);
# let authn = service_of(&acme);
# let (routes, remove) = (axum::Router::new(), async || "deleted");
let gates = AuthzGates::new(
    policy_store.clone(),        // Arc<PolicyStore>
    entities,                    // Arc<dyn RequestEntityProvider>
    Some(Arc::new(MfaContext)),  // Arc<dyn RequestContextProvider>
    authn.session_validator(),   // asked before the policies
    "MyApp",                     // the namespace of the gates' names
)?;
let routes = axess::route_gate!(routes, "/documents/{id}",
    delete(remove) => axess::require_authz!(gates, "Delete", "Document:{id}"),
);
# let site = site_of(&acme, &authn, (), routes)?;
# assert_eq!(site.delete(Alice::Unknown, "/documents/report").await?, 401);
# assert_eq!(site.delete(Alice::ByPassword, "/documents/report").await?, 403);
# assert_eq!(site.delete(Alice::ByTwoFactors, "/documents/report").await?, 200);
# assert!(AuthzGates::new(policy_store, Arc::new(Documents), None, authn.session_validator(), "MyApp").is_err());
# Ok(())
# }
```

`route_gate!` checks `{id}` against the path it is given. A placeholder
from a `nest` prefix is not in that path: attach such a gate with
`gate_unchecked_path` ([The stack](../intro/stack.md), "Gates").

The gate calls the context provider's `context_for(&request)` per request. The
`ContextRequest` holds:

- the session, read only (`request.session()`);
- the method, URI and headers;
- the matched route's parameters as `Path` sees them
  (`request.path_param("id")`; `None` for a name the route holds twice);
- the client address the edge resolved (`request.address()`; `None`, with
  an error line, only where a layer between the edge and the session layer
  rebuilt the request without its extensions).

Nothing else attached to the request reaches it. The provider is async, so
a lookup belongs in it. It returns `ProviderError`, as an entity provider
does: `ProviderError::undecided(err)` for a lookup that failed (503), which
keeps `err` as the source for the log, and `ProviderError::deny(why)` for a
header or a parameter of the request that does not read (403), so that a
malformed request is not told to try again.

**The third argument** may be `None` only for a store in which no policy or
template reads `context`. Otherwise `AuthzGates::new` returns
`AuthzError::ContextProviderRequired` and the application does not start,
because an empty context turns a guarded `forbid` into nothing. The check
is per store, not per action. A handle built with `None` also refuses a
reload that would add a read of `context`
(`AuthzError::ContextProviderRequired`; the set in force stays). If reloads
may add one, pass a provider from the start.

`PolicyStore::mentions_context` decides from the parsed policies and
templates, not their text. The word in a comment, string, attribute name,
entity id or annotation is not a read; a read in `when` or `unless`, a
`context has ..` test alone, and a nested read each count, and a template
counts whether or not a policy is linked to it. Declare the attributes
policies rely on as required. `examples/authz` shows the `DeleteDocument`
rule that needs `mfa_verified`.

`axess::authz::require`, the function form, takes the `Context` as its
last argument. Pass `Context::empty()` only when no policy reads
`context`.

### Authentication assurance

`context.assurance` carries what each factor of the session proved: user
verification, synced or device-bound credential, the attested
authenticator's trust anchor, and its age in seconds.
`AssuranceContextProvider` installs it for `require_authz!`;
`StandardRequestContext::with_assurance` adds it beside `mfa_verified`. The
schema types are `ASSURANCE_SCHEMA_FRAGMENT`. A rule annotated
`@step_up("<name>")` makes a gate answer `step_up_required` with that name
when only the assurance is short. See
[Authentication assurance and ceremonies](assurance.md).

### Device-bound sessions

`StandardRequestContext::with_key_bound` adds `context.key_bound`: whether
the request ran as a session bound to a device key and proved it, as
`ReadOnlySession::key_bound` answers. Declare it as `key_bound: Bool`. To
prefer device keys without requiring them, demand one where it matters
with `forbid ... unless { context.key_bound }`. See
[Design: device-bound sessions](../sessions/device-bound-sessions.md).

### Your own keys

Keys of your own come from a type that implements `BuildRequestContext`
(for an `AuthzSession`) or `RequestContextProvider` (for a
`require_authz!` gate). Examples:

- `context.beta`, from the tenant's feature flags;
- `context.region`, from the load balancer's geo-IP data or a header;
- `context.password_challenge_at`, from a store of recent challenges your
  application keeps.

## Failure modes and visibility

The policies answer `Allow` or `Deny`, so both common mistakes show as a
deny:

- **A policy reads an entity the provider did not load.** Load it, or stop
  reading it.
- **A policy reads a context key you do not supply.** Supply it. Declare a
  key optional only where its absence is safe for every policy that reads
  it, since a `forbid` guarded with `context has` stops applying when it
  is missing.

A context that fails to build is `AuthzError::Context` where an
`AuthzSession` is begun, before evaluation.

A check that could not be made is neither: a provider, the session registry
or the identity store did not answer. Nothing is let through, no session is
ended, and the person is not told that access is denied. The answer is 503
with a `Retry-After` and `{"error": "service busy, retry later"}`, as from
any busy service, and the same request may pass a moment later. In a
handler it is `AuthzRefusal::Undecided`, whose response is that 503; a page
that words a refusal for a person words this one apart.

Every decision emits on the `tracing` target `axess::authz::decision` with
`principal`, `action`, `resource`, `decision`, `reasons` and `latency_us`;
a validation failure emits `decision = "deny"` with a `reason`, and a check
that could not be made `decision = "undecided"` with one. Route that target
and alert on the two apart: a spike of `deny` usually means the policy set
has drifted from the data model, a spike of `undecided` is an outage.

## Further reading

- [Live policy reload](live-policy-reload.md): replacing the policy set
  and keeping instances in step.
- [Cedar policy fundamentals](cedar-fundamentals.md): the policy lifecycle
  and the evaluator.
- [RBAC, ReBAC, and ABAC patterns](cedar-patterns.md): worked policies.
- [Audit events](../production/audit-events.md): the decision events.
