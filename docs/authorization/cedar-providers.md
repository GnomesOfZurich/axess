# Entity providers and request context

A Cedar policy evaluates a request (principal, action, resource) against
an entity graph (roles, groups, owners) and a request context (per-request
facts). You supply both, per request: the graph through
`AuthzEntityProvider`, the context through `StandardRequestContext` or a
type of your own. The policy set is loaded at startup and can be replaced
live (see [Live policy reload](live-policy-reload.md), which also covers
registering entity caches so a reload drops them).

## The entity provider

```rust,ignore
pub trait AuthzEntityProvider: Send + Sync {
    /// How your application names a resource: a `String` id, a typed
    /// key, whatever the domain uses.
    type ResourceId: Send + Sync;
    type Error: std::error::Error + Send + Sync + 'static;

    fn entities_for(
        &self,
        principal: &EntityUid,
        resource_id: &Self::ResourceId,
        action: &EntityUid,
    ) -> impl Future<Output = Result<Entities, Self::Error>> + Send;

    /// `entities_for` for a session opened in a tenant (`None` without one).
    fn entities_for_tenant(
        &self,
        principal: &EntityUid,
        tenant: Option<&str>,
        resource_id: &Self::ResourceId,
        action: &EntityUid,
    ) -> impl Future<Output = Result<Entities, Self::Error>> + Send;

    /// Turn one of your resource ids into the Cedar UID policies match on.
    fn resource_uid(&self, id: &Self::ResourceId) -> Result<EntityUid, AuthzError>;

    /// Check this provider's entity types against the schema.
    fn validate_schema(&self, schema: &Schema) -> Result<(), AuthzError>;
}
```

- **One resource per call.** One call answers one question, so load what
  that decision needs.
- **The principal is an `EntityUid`**, not a `Principal`. Look up its
  `id()`; its type is whatever your schema calls a principal.
- **`action`** lets a provider load less; many ignore it (`_action`).
- **`entities_for_tenant`** has no default, so a provider cannot ignore
  the tenant silently. One that is not tenant-aware answers `None` by
  calling `entities_for` and refuses `Some(tenant)` with its own error,
  which the session treats as a denial.
- **Return `Entities`**, Cedar's typed graph: each entity has a UID,
  attributes and parent UIDs.

Return enough to answer the policies, and no more. An entity a policy
needs but the provider omitted is absent, and the policy silently does not
match: it looks like a too-strict policy. Extra entities waste database
time.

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
`RequestEntityProvider`:

```rust,ignore
let cached = EntityCache::new(provider)
    .with_capacity(10_000)
    .with_ttl(Duration::from_secs(60));
```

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
- Errors are not cached.

**Invalidation is yours.** axess cannot know when your data changed. The
`CacheInvalidator` trait, on the in-process and the Valkey cache alike:

- `EntityCache::invalidate`: call it from whatever changes a principal's
  roles or a resource's authorization attributes;
- `invalidate_resource(uid)`: drops every entry built for that resource,
  and every entry whose entity set holds that UID, so it also serves a
  changed parent (a folder, group or role). The Valkey cache keeps a
  per-UID index set to find them;
- `invalidate_principal` and `invalidate_tenant`.

An invalidation also discards a load running when it was called, so a
stale build cannot refill the entry.

The TTL is the lever: 60 seconds suits a deployment where a role change
may take a minute to apply. Anything tighter needs your role-change code to
invalidate.

**Valkey clusters.** Every key the cache writes begins with its prefix in
braces (`{axess}` by default), its hash tag, so all entries and index
keys share one slot and an invalidation's `SCAN` and `DEL` reach them all.
Give the prefix (`ValkeyEntityCache::with_prefix`) without braces. A
prefix that is empty or begins with `}` leaves the tag empty: on a
clustered client the cache then stores nothing, every check reads the
provider, and the first check logs why at `warn`.

## Request context

The context carries what differs between two sessions of one user: MFA
status, IP address, request time, keys of your own.

```rust,ignore
pub struct StandardRequestContext {
    pub mfa_verified: bool,
    pub ip_address: Option<IpAddr>,
    pub timestamp: Option<Timestamp>,
    pub assurance: Option<AssuranceContext>,
    pub key_bound: Option<bool>,
}

impl StandardRequestContext {
    pub fn new(mfa_verified: bool, ip_address: Option<IpAddr>) -> Self { /* ... */ }
    pub fn at(mfa_verified: bool, ip_address: Option<IpAddr>, timestamp: Timestamp) -> Self { /* ... */ }
    pub fn with_assurance(self, assurance: AssuranceContext) -> Self { /* ... */ }
    pub fn with_key_bound(self, key_bound: bool) -> Self { /* ... */ }
}
```

- `new` takes the MFA status and the client IP, which the `ClientAddress`
  handler argument carries from the edge (`Some(address.ip())`). Derive
  the MFA status from what your application recorded when the user
  completed the factors; the session holds authentication state, not an
  MFA flag.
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

```rust,ignore
let gates = AuthzGates::new(
    policy_store.clone(),        // Arc<PolicyStore>
    entities,                    // Arc<dyn RequestEntityProvider>
    Some(context),               // Arc<dyn RequestContextProvider>
    authn.session_validator(),   // asked before the policies
    "DocApp",                    // the namespace of the gates' names
)?;
let routes = axess::route_gate!(routes, "/documents/{id}",
    delete(remove) => axess::require_authz!(gates, "DeleteDocument", "Document:{id}"),
);
```

`route_gate!` checks `{id}` against the path it is given. A placeholder
from a `nest` prefix is not in that path: attach such a gate with
`gate_unchecked_path` ([The stack](../intro/stack.md), "Gates").

The gate calls the provider's `context_for(&request)` per request. The
`ContextRequest` holds:

- the session, read only (`request.session()`);
- the method, URI and headers;
- the matched route's parameters as `Path` sees them
  (`request.path_param("id")`; `None` for a name the route holds twice);
- the client address the edge resolved (`request.address()`; `None`, with
  an error line, only where a layer between the edge and the session layer
  rebuilt the request without its extensions).

Nothing else attached to the request reaches it. The provider is async, so
a lookup belongs in it. A provider error makes the gate answer 403.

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

`is_authorized` returns `Allow` or `Deny`, so both common mistakes show as
a deny:

- **A policy reads an entity the provider did not load.** Load it, or stop
  reading it.
- **A policy reads a context key you do not supply.** Supply it. Declare a
  key optional only where its absence is safe for every policy that reads
  it, since a `forbid` guarded with `context has` stops applying when it
  is missing.

A context that fails to build is `AuthzError::Context`, raised before
evaluation.

Every decision emits on the `tracing` target `axess::authz::decision` with
`principal`, `action`, `resource`, `decision`, `reasons` and `latency_us`;
a validation failure emits `decision = "deny"` with a `reason`. Route that
target and alert on the deny rate: a spike usually means the policy set has
drifted from the data model.

## Further reading

- [Live policy reload](live-policy-reload.md): replacing the policy set
  and keeping instances in step.
- [Cedar policy fundamentals](cedar-fundamentals.md): the policy lifecycle
  and the evaluator.
- [RBAC, ReBAC, and ABAC patterns](cedar-patterns.md): worked policies.
- [Audit events](../production/audit-events.md): the decision events.
