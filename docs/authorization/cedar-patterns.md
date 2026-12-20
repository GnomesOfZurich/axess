# RBAC, ReBAC, and ABAC patterns

Cedar expresses role-based, relationship-based and attribute-based access
control in one policy set. Each example below type-checks against a
matching schema.

## RBAC: roles as groups

Users are assigned roles, and roles hold permissions. It is the right
starting point for most applications.

```cedar,ignore
entity User {
    tenant_id: String,
};

entity Role;

entity Document {
    tenant_id: String,
    owner: User,
};

action read appliesTo {
    principal: [User],
    resource: [Document],
};

action edit appliesTo {
    principal: [User],
    resource: [Document],
};
```

```cedar,ignore
permit (
    principal in Role::"viewer",
    action == Action::"read",
    resource
);

permit (
    principal in Role::"editor",
    action in [Action::"read", Action::"edit"],
    resource
);
```

The entity provider attaches the user's roles as parents. An editor gets
`read` through the second rule's action set.

## ReBAC: relationships as paths

Permissions follow the relationship between principal and resource, such
as ownership.

```cedar,ignore
entity Document {
    tenant_id: String,
    owner: User,
    shared_with: Set<User>,
};
```

```cedar,ignore
permit (
    principal,
    action == Action::"edit",
    resource
) when {
    resource.owner == principal
};

permit (
    principal,
    action == Action::"read",
    resource
) when {
    resource.owner == principal
    || principal in resource.shared_with
};
```

The owner may edit; the owner or anyone in `shared_with` may read.
`principal in resource.shared_with` is the ReBAC primitive.

Relationships can span several hops: a user belongs to a team, the team
owns a project, the project contains the document.

```cedar,ignore
entity Team;

entity Project {
    owner_team: Team,
};

entity Document {
    project: Project,
};

entity User in [Team];
```

```cedar,ignore
permit (
    principal,
    action == Action::"read",
    resource
) when {
    principal in resource.project.owner_team
};
```

`in` follows the entity graph: `resource.project.owner_team` yields a
`Team`, and `principal in` checks the principal's parents. The provider
loads the document, its project and the user's teams.

Past two or three hops a policy is hard to review. Have your data layer
compute the relationship ahead of time (a `can_view` set on the document)
and match on that.

## ABAC: attributes as conditions

Conditions read attributes of the principal (department, clearance), the
resource (classification) or the request (MFA, authentication age, IP,
time of day).

```cedar,ignore
entity User {
    tenant_id: String,
};

entity Document {
    tenant_id: String,
    classification: String, // "public" | "internal" | "secret"
};

type Context = {
    ip: String,
    mfa_verified: Bool,
    authn_age_secs: Long, // seconds since this session authenticated
};
```

```cedar,ignore
permit (
    principal,
    action == Action::"read",
    resource
) when {
    principal.tenant_id == resource.tenant_id
    && (
        resource.classification == "public"
        || (
            resource.classification == "internal"
            && context.mfa_verified
        )
        || (
            resource.classification == "secret"
            && context.mfa_verified
            && context.authn_age_secs < 900  // last 15 min
        )
    )
};
```

Public documents are readable by anyone in the tenant, internal ones after
MFA, secret ones after MFA within 15 minutes.

Use ABAC for conditions of time, place and context, RBAC for static
permissions, ReBAC for relationships. Read a rule back: "users in role X
may do Y" is RBAC; "users with relationship Z to this resource" is ReBAC;
"users may do Y when W" is ABAC.

## Composing the three

Editors may edit any document (RBAC), owners their own (ReBAC), and a
secret document needs MFA within 15 minutes (ABAC):

```cedar,ignore
// RBAC layer: editors get full access.
permit (
    principal in Role::"editor",
    action in [Action::"read", Action::"edit", Action::"delete"],
    resource
);

// ReBAC layer: owners get full access to their own.
permit (
    principal,
    action in [Action::"read", Action::"edit", Action::"delete"],
    resource
) when {
    resource.owner == principal
};

// ReBAC layer: shared-with users get read access.
permit (
    principal,
    action == Action::"read",
    resource
) when {
    principal in resource.shared_with
};

// ABAC layer: secret documents require fresh MFA, forbid otherwise.
forbid (
    principal,
    action,
    resource
) when {
    resource.classification == "secret"
    && (
        !context.mfa_verified
        || context.authn_age_secs > 900
    )
};
```

A `forbid` overrides every `permit`: the decision is `Allow` when some
`permit` matches and no `forbid` does. Grant with `permit` rules (role,
relationship, context), then state the few absolute constraints, about
high-sensitivity resources or high-risk states, as `forbid` rules.

## Tenant isolation

One top-level `forbid` keeps every policy within its tenant:

```cedar,ignore
forbid (
    principal,
    action,
    resource
) when {
    principal.tenant_id != resource.tenant_id
};
```

It applies to every action on every resource and overrides any `permit`
that would cross tenants.

axess validates policies in strict mode, so this rule loads only when every
principal and resource type it can match declares `tenant_id` as required.
An entity that still arrives without it makes the rule fail to evaluate.
Cedar alone would skip a failing `forbid`; axess denies any request on
which a policy failed to evaluate. Make `tenant_id` a required attribute of
every multi-tenant entity type.

## Step-up as a policy

The state machine runs the step-up (see
[Factors and methods](../authentication/factors.md#step-up)); the policy
says when it is needed:

```cedar,ignore
@step_up("passkey")
forbid (
    principal,
    action == Action::"delete-account",
    resource
) unless {
    context.assurance has fido2
};
```

A password-and-TOTP session is denied. Because of `@step_up("passkey")`, a
`require_authz!` gate or `require_with_step_up` answers with a step-up
refusal naming `passkey` instead of a plain deny. After the FIDO2 ceremony,
`context.assurance` holds a `fido2` proof and the request passes. The
proof is read from the context, not the principal entity, because entity
sets are cached across sessions. See
[Authentication assurance and ceremonies](assurance.md).

Combined with a `permit` for the account's own user (ReBAC) and one for an
administrator role (RBAC), this reads: the user or an administrator may
delete the account, after completing FIDO2 in this session.

## Pitfalls

- **Ownership as a per-resource role.** One role per resource is hard to
  invalidate and hides the relationship. Write
  `resource.owner == principal`.
- **State machines in policies.** A rule such as
  `permit ... when { resource.state == "draft" && action == "submit" }`
  makes the policy set the source of truth for valid transitions. Keep
  the state machine in code, and use Cedar for who may invoke a
  transition.

## Schema discipline

The schema names every entity type, attribute, action and context key; a
good schema is most of the work.

- **Name entities by domain meaning** (`User`, not `usersRow`).
- **Declare an attribute required when a policy relies on it.** Strict
  validation refuses an unguarded read of an optional attribute, and a
  guarded one lets a `forbid` stop applying when the attribute is
  missing. A required attribute must always be supplied, which may mean a
  default in your data layer.
- **Update the schema when a policy needs a new attribute.** The validator
  then catches a mismatch at load, not as a runtime deny.

## Further reading

- [Cedar policy fundamentals](cedar-fundamentals.md): the policy
  lifecycle and the evaluator.
- [Entity providers and request context](cedar-providers.md): the data
  these policies read.
- [Audit events](../production/audit-events.md): decisions as `tracing`
  events on `axess::authz::decision`.
- The [Cedar documentation](https://docs.cedarpolicy.com/), the reference
  for syntax and semantics.
