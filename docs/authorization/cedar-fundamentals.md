# Cedar policy fundamentals

[Cedar](https://cedarpolicy.com/) is a declarative, deny-by-default policy
language, checked against a schema, that expresses RBAC, ReBAC and ABAC in
one set of rules. axess loads a Cedar policy set, validates it against a
schema, and evaluates it per request through a small typed interface. It
replaces `if user.role == "admin"` checks scattered across handlers with
one policy set that can be reviewed as a whole.

The feature flag is `authz`, on by default in the `axess` facade.

## The lifecycle

- **Load**, at startup. Build a `PolicyStore` from the policy text and the
  schema (the constructor validates the policies against the schema), and
  an `AuthzStore` that holds it with your entity provider. A malformed
  policy, a policy or schema type deeper than its limit, a type mismatch or
  an undefined entity type is a startup failure: the process does not
  start.
- **Evaluate**, per check. Begin an `AuthzSession` from the `AuthzStore`
  with the caller, a tenant where the provider needs one, and a request
  context. The `AuthzEntityProvider` is bound to the store, not passed per
  request.
- **Reload**, when policies change. `AuthzStore::reload_policies` runs the
  same parsing and strict validation against the new schema, checks the
  entity provider against it, and only then swaps. A failed reload leaves
  the previous set in force and names the step. Decisions in flight see
  the old set; later ones the new. See [Live policy reload](live-policy-reload.md).

axess caches no decisions, since a cached decision would outlive a reload;
it caches entity graphs (see
[Entity providers and request context](cedar-providers.md)).

## Loading policies

```rust,ignore
use std::sync::Arc;
use axess::authz::{AuthzStore, PolicyStore};

let policy_text = std::fs::read_to_string("./policies/app.cedar")?;
let schema_json = std::fs::read_to_string("./policies/app.cedarschema.json")?;
// Parses both and validates the policies against the schema.
let policy_store = Arc::new(PolicyStore::from_text(&policy_text, &schema_json)?);

let authz_store = Arc::new(AuthzStore::try_new(policy_store, Arc::new(provider), "MyApp")?);
```

- `PolicyStore::from_text` takes one string. Join policies kept in several
  files before the call; Cedar has no `import`, and the whole text is one
  policy set.
- Strict validation checks that every entity type a policy references is
  in the schema, every attribute access is declared, and types align
  (`principal.age > "old"` is refused when `age` is a number).
- The schema names principal types (`User`, `Workload`, `Role`, `Group`),
  actions, resource types and parent relationships. The Cedar
  documentation covers schema authoring.

### Depth limits

Cedar parses, validates, evaluates and drops a policy by recursion, so a
deep enough policy or schema type would overflow the loading thread's
stack and abort the process. axess refuses one past its limit instead, at
startup and on reload.

- **Policies:** `PolicyStore::POLICY_DEPTH_LIMIT` (28 levels), refused with
  `AuthzError::PolicyParse`. Cedar counts a level for each operator,
  attribute access, parenthesis, set, record and `if`, and two for each
  method call (`.contains(..)`) and each `!=`, `>`, `>=` and `is T in e`.
  An `unless` clause counts one more than a `when`; each clause after the
  first adds one; the scope adds three.
- A chain `a || b || c` nests a level per operator, so put a long list of
  alternatives in one set: `principal in [Role::"a", Role::"b", Role::"c"]`
  stays a few levels deep however many roles it names.
- At the limit, a policy loads and decides within 2 MiB less 256 KiB of
  stack, a Tokio worker's default less a margin for the caller's frames.
- **Schemas:** `PolicyStore::SCHEMA_DEPTH_LIMIT` (128 levels), refused with
  `AuthzError::SchemaParse`. A level counts for each record, set and
  reference to a common type, with common types expanded as Cedar expands
  them, so a chain of common types each referring to the next is measured
  at its full depth. `from_text` measures the JSON before Cedar reads it.

## Evaluating

```rust,ignore
// One `AuthzStore` for the process, built from the policy set, the
// schema and your entity provider. It is held in an `Arc`.
let session = authz_store.for_user_id_with_context(
    &user_id.to_string(),
    StandardRequestContext::new(mfa_verified, client_ip),
)?;

if session.is_permitted("View", &doc_id).await {
    proceed()
} else {
    render_forbidden()
}
```

### Beginning a session

- `for_user_id` turns the user id into the `User` UID your schema
  declares. It supplies no context, for a policy set that never reads
  `context`.
- `for_user_id_with_context` adds a context. Use it whenever policies read
  request attributes.
- `for_user_in_tenant`, `for_user_in_tenant_with_context` and
  `for_session` add a tenant. `for_session` reads the user and tenant from
  a `ReadOnlySession` and refuses one that is not authenticated with
  `AuthzError::NoPrincipal`.
- `for_principal` and `for_principal_with_context` take a `Principal`, a
  human or a workload, as the `axess::Human` or `axess::Workload` entity
  of [The principal model](../authentication/principal.md), in the
  principal's tenant.

When the policies in force read `context`, `for_user_id` and
`for_user_in_tenant` return `AuthzError::ContextRequired` and begin
nothing, as does `NoContext` passed to a form that takes a context: on an
empty context a `forbid` guarded with `context has ..` stops applying, and
the `permit` beside it allows. A session still held when a reload adds a
read of `context` has its next check denied.

`StandardRequestContext::new(mfa_verified, ip_address)` covers the common
keys. For more, implement `BuildRequestContext`; the session is generic
over it.

The resource is your provider's `ResourceId`; the provider's
`resource_uid` makes the UID policies match. The action is a `&str` naming
an action in your schema. The session caches entities per
`(action, resource)` for its lifetime, so a repeated check loads once.

### The four checks

All four are async, since the provider usually reads a database. A denial
is never an `AuthzError`.

- `require(action, resource)` returns `Result<(), AuthzDenied>`, so a
  handler can `?` it into a 403. `AuthzDenied` is a unit type and says
  nothing about why, since the reason is what an attacker probing policies
  wants. Log detail on your side.
- `require_with_step_up(action, resource)` returns
  `Result<(), AuthzRefusal>`: `AuthzRefusal::StepUpRequired` when the
  policies would permit after the step-up their `@step_up` annotations
  name, `AuthzRefusal::Denied` otherwise. It needs a context with
  `assurance` (see [Authentication assurance and ceremonies](assurance.md)).
- `is_permitted(action, resource)` returns a `bool`, for code that branches
  (hiding a button, listing what a user may do).
- `batch_check(&[(action, resource)])` returns
  `Vec<(String, AuthzDecision)>`, sharing the session's entity cache.

```rust,ignore
let authz = authz_store.for_session(&session, context).await?;

// Stop on a denial.
authz.require("Delete", &doc_id).await?;

// Branch on the answer.
let can_create = authz.is_permitted("Create", &template_id).await;
```

There is no wildcard resource. `template_id` is a `ResourceId` like any
other, and "may the user create documents at all?" holds only if your
provider and policies give it that meaning.

## What policies are not for

- **Rate limiting** is stateful; use `RateLimiter` (see
  [Rate limiting](../production/rate-limiting.md)).
- **Input validation** belongs in deserialisation.
- **State transitions** (`Pending` to `Approved` but not to `Closed`) are
  a state machine in code; Cedar gates who may invoke a transition.
- **Caching decisions** gives stale answers; cache entity graphs.

## Further reading

- [Entity providers and request context](cedar-providers.md): the
  provider trait, the context and caching.
- [RBAC, ReBAC, and ABAC patterns](cedar-patterns.md): worked policies.
- [The principal model](../authentication/principal.md): the principal
  types.
