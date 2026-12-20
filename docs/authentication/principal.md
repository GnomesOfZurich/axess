# The principal model

A `Principal` answers "who is making this request?". One type covers
human users and service-to-service workloads: a signed-in employee and a
CI job are two variants of `Principal`, with the same authorisation
contract and the same place in the audit trail.

## The type

`Principal` lives in `axess-identity`:

```rust,ignore
pub enum Principal {
    Human(HumanPrincipal),
    Workload(WorkloadPrincipal),
}

pub struct HumanPrincipal {
    pub user_id: UserId,
    pub tenant_id: TenantId,
    pub session_key: Option<SessionKey>,
    pub impersonator: Option<UserId>,
    pub attributes: BTreeMap<String, serde_json::Value>,
}

pub struct WorkloadPrincipal {
    pub workload_id: WorkloadId,
    pub trust_domain: TrustDomain,
    pub issuer: Issuer,
    pub tenant_id: TenantId,
    pub tenant_slug: String,
    pub service_name: String,
    pub attributes: BTreeMap<String, serde_json::Value>,
}
```

Each variant carries what its kind of caller has:

- A human has a `user_id`, and `session_key` when it acts inside a session
  (some flows act for a user with no live HTTP session).
- A workload has a `workload_id` (a SPIFFE-format URI), a trust domain, and
  an issuer saying how it was authenticated (which OIDC provider, JWKS or
  SPIFFE control plane).
- Both carry a `tenant_id`, since every request runs in a tenant, and a
  JSON-valued `attributes` map for what the fixed fields cannot hold (a
  hardware-key serial, a CI build hash).

## Where each variant comes from

Each resolver implements `PrincipalResolver`, whose async `resolve`
answers a `Principal` or an `IdentityError`.

**`SessionResolver`** builds a `HumanPrincipal` from an `AuthSession`. It
answers `Err(IdentityError::NotAuthenticated)` unless the state is
`Authenticated`, and otherwise reads the user, tenant, impersonating
administrator and session key, with no store lookup. The attributes map is
empty.

The principal names the session by the 64 hexadecimal characters of its
key, never by the id its cookie carries. The field is `session_key`,
serialised as `session_id`, and the Cedar attribute is `session_id`. A
serialised principal whose `session_id` holds a session id reads it as
that id's key.

**Workload resolvers** (`JwtSvidResolver`, `MtlsResolver`,
`WorkloadResolver` and others) build a `WorkloadPrincipal` from an inbound
credential: a bearer JWT, an mTLS client certificate, a Kubernetes
service-account token, a GitHub Actions OIDC token. They verify signature,
audience and expiry, which may fetch the issuer's JWKS or call a Security
Token Service. See the
[workload identity overview](../workload-identity/README.md).

An application with no workloads never wires a workload resolver; one with
only workloads never wires `SessionResolver`. One with both gives the
session assembly a session step and workload steps in one
`SessionPrincipals`.

## Resolving in a handler

The extractors `AuthPrincipal`, `AuthHumanPrincipal` and
`AuthWorkloadPrincipal` resolve through the `SessionPrincipals` given to
the assembly's `sessions(..)`:

```rust,ignore
use axess::{Presented, SessionPrincipals, WorkloadSteps};

let workloads = WorkloadSteps::new(move |presented: &Presented<'_>| {
    // `None` when the request presents no bearer token: the step passes.
    let token = bearer_token(presented.headers())?;
    Some(
        JwtSvidResolver::new(verifier.clone(), trust_domain.clone(), token)
            .with_tenant_lookup(lookup.clone()),
    )
});
let routes = stack
    .guarded(Router::new().route("/reports", get(reports)))
    .csrf(csrf_config)
    .sessions(sessions, SessionPrincipals::session_and(workloads))?;
```

- `SessionPrincipals::session()` is the session step alone;
  `SessionPrincipals::session_and(steps)` adds workload steps after it.
  None lacks the session step, no `WorkloadSteps` is empty, and neither is
  `Clone`, so no layer can pass a copy to another.
- A step made with `WorkloadSteps::with_certificates` or `and_certificates`
  (feature `mtls`) also gets the client certificate chain, is skipped for a
  request with none, and compiles only under an edge with a certificate
  source.

How the steps decide:

- The session step resolves the human of an authenticated session and
  passes any other.
- A workload step builds a resolver from what the request presents, or
  answers `None` and passes. Once a resolver runs, a credential it refuses
  refuses the request (401), whatever another step resolved.
- Steps that resolve different principals (a session beside a workload
  credential, two workloads) refuse the request with 401
  (`PrincipalRejection::ConflictingCredentials`). Two credentials of one
  principal (one workload by certificate and token) are one principal.
- Workload steps run once per request, for the first extractor that reads
  a principal, and the answer is kept. A gate and a handler both reading
  the principal present the credential once, so a replay store sees each
  `jti` once. A credential rewritten after the first read is not presented
  again.
- The session is read afresh by each extractor, so a sign-in a handler
  made is seen by a later reader.

What each extractor admits:

- `AuthPrincipal`: any principal the request resolves to.
- `AuthHumanPrincipal`, `AuthWorkloadPrincipal`: their own kind; the other
  answers 403 (`PrincipalRejection::WrongKind`).
- All three answer 401 when nobody is resolved.
- They compile only on routes inside the session and at the workload
  level; `AuthHumanPrincipal` only inside the session.

**Workload-only routes** need no session. `stack.workloads(steps, routes)`
takes a `level::Workload` router and its `WorkloadSteps` and returns a
sessionless router. Its handlers use `AuthWorkloadPrincipal` or
`AuthPrincipal`; `AuthHumanPrincipal` does not compile there.

```rust,ignore
let services = Router::new().route("/ledger", post(append));
let services = stack.workloads(workloads, services);
let served = stack.edge(services.merge(public_routes)).serve();
```

## Why one type

A billing endpoint may be called by a finance employee or by the monthly
invoicing job. The rule is the same: this caller, in this tenant, may read
this resource. With one type it is one policy rule; with two it is
duplicated or branches on the caller kind. An audit log of "principal X did
Y to Z at T" and a SIEM alert on request rates likewise cover both kinds
with one rule.

The cost is that code which loads the principal matches both arms. Policy
evaluation and audit use the accessors (`tenant_id()`) and
`ToCedarEntity`.

## SPIFFE shape for workloads

A SPIFFE identity is `spiffe://<trust_domain>/<path>`. The trust domain
(`prod.example.com`) selects the signing keys; the path (`/billing/acme`)
names the workload and supports pattern matches (`/billing/*`).

Resolvers build a SPIFFE-format `WorkloadId` even from credentials that
are not SVIDs, such as Kubernetes service-account tokens and GitHub
Actions OIDC tokens. Policies tell identity sources apart by `issuer`
("only our production control plane may write") and `trust_domain` ("any
workload in the finance domain may read").

## The Cedar bridge

`ToCedarEntity` is implemented for both variants.

- `HumanPrincipal` becomes `axess::Human::"<user_id>"` with attributes
  `user_id`, `tenant_id`, `session_id` when present, `impersonator` for an
  impersonated session, and the keys of `attributes` (a key that collides
  with a built-in name is dropped). Completed factors and authentication
  time are not attributes. It has no parents; tenants and groups come from
  your `AuthzEntityProvider` (see
  [Entity providers and request context](../authorization/cedar-providers.md)).
- `WorkloadPrincipal` becomes `axess::Workload::"<spiffe-uri>"` with
  `workload_id`, `trust_domain`, `issuer`, `tenant_id`, `tenant_slug`,
  `service_name` and the keys of `attributes`, and no parents. Match a
  domain with `principal.trust_domain == "prod.example.com"`, a pattern
  with `principal.workload_id like "spiffe://prod.example.com/billing/*"`.

`AuthzStore::for_principal` (and `for_principal_with_context`, for
policies that read `context`) begins an authorization session for any
`Principal`. The session runs in the principal's tenant and adds the
principal's entity to the provider's, so the provider does not build it. A
provider entity with the same UID must be identical, or the check is
denied. The user-id constructors (`for_user_id` and its siblings) use a
`User` principal whose entity the provider supplies.

With a schema, declare `axess::Human` and `axess::Workload` with the
attributes above and list them among each action's principal types. This
policy:

```cedar,ignore
permit (
  principal,
  action == Action::"read",
  resource in TenantData::"acme"
) when {
  principal.tenant_id == resource.tenant_id
};
```

admits a human or a workload of tenant acme to acme's data and refuses a
workload of another tenant, because `principal.tenant_id` is the tenant's
id on both kinds. Where a rule must tell them apart (MFA for humans only),
it says so locally.

### Groups

In a `for_principal` session the principal's entity is the library's and
has no parents. A provider entity of the same UID that differs denies the
check (`principal_entity_conflict`), so a provider cannot add the principal
to a group by giving it a parent.

Supply groups as entities instead: each group (`Group::"payroll"`), its
parent groups (`Group::"payroll"` within `Group::"finance"`), and its
members as an attribute holding their principal entities (`members`):

```cedar,ignore
permit (
  principal,
  action == Action::"read",
  resource
) when {
  principal in Group::"payroll".members && Group::"payroll" in Group::"finance"
};
```

`principal in Group::"finance"` asks for the principal's own parents and
is never satisfied in such a session. A membership the resolver already
knows, such as a token's group claim, can go in
`HumanPrincipal::attributes` and be read as
`principal.groups.contains("finance")`.

## No principal

A health check, a metrics endpoint or the login page runs without a
principal. There is no `Principal::None`.

- `SessionResolver::resolve` answers `Err(IdentityError::NotAuthenticated)`
  for a session that is not authenticated.
- The extractors refuse such a request with 401
  (`PrincipalRejection::NotAuthenticated`). An open endpoint takes no
  principal extractor.
- `AuthzStore::for_session` refuses it with `AuthzError::NoPrincipal`.

A resolver that returned a stub principal instead would let policies
evaluate against it and widen what unauthenticated callers can do.
Without a principal, a request never reaches a policy.

## Further reading

- [Workload identity overview](../workload-identity/README.md): the
  workload resolvers.
- [Cedar policy fundamentals](../authorization/cedar-fundamentals.md):
  `AuthzSession::require` (`Err(AuthzDenied)` on denial) and
  `AuthzSession::is_permitted` (a `bool`).
- [Audit events](../production/audit-events.md): how decisions and
  principals are logged.
