# Scope hierarchy

Factor configurations live at three tiers: System, Tenant and User.
Methods live at the two narrower ones. The narrowest tier that holds a
configuration wins.

## The tiers

`AuthnScope` is in
[`axess-core/src/authn/types.rs`](https://github.com/GnomesOfZurich/axess/blob/main/axess-core/src/authn/types.rs),
broadest to narrowest:

```rust
# use axess::authn::{TenantId, UserId};
pub enum AuthnScope {
    System,
    Tenant(TenantId),
    User { tenant_id: TenantId, user_id: UserId },
}
# axess_check_book::same_enum!(axess::authn::AuthnScope => AuthnScope {
#     System, Tenant(tenant), User { tenant_id, user_id },
# });
```

- `System`: platform-owned factor templates. No methods live here.
- `Tenant(TenantId)`: applies to every user of the tenant.
- `User { tenant_id, user_id }`: applies to one user.

### Adoption, not inheritance

A System factor does not become a login option for every tenant. A tenant
adopts a template at provisioning or by reconfiguration: platform
operators curate the `FactorTemplate` catalog in `axess-core::authn::factor`,
and provisioning materialises tenant-scoped rows from the templates it
selects. A tenant admin never meets a factor they did not opt into, and a
platform-wide edit does not silently change a tenant.

At runtime, once a user's method includes a factor kind, the store may
still resolve that factor's config from the System row. The System row is
then the config source, never the grant.

## Resolution

At `prepare_factor`, for a factor with a challenge, and at each
`verify_factor`, the service asks the factor store for the config of the
step's factor kind.
`AuthnScope::resolution_chain` gives the order: for tenant `T` and user
`U`, `[User { T, U }, Tenant(T), System]`. The store resolves it in one
query and returns the config with the tier it came from:

```rust
# use axess::authn::{AuthnScope, FactorConfig};
pub struct ResolvedFactor {
    pub config: FactorConfig,
    pub resolved_from: AuthnScope,
}
# axess_check_book::same_struct!(axess::authn::ResolvedFactor => ResolvedFactor {
#     config, resolved_from,
# });
```

A tenant's LDAP settings answer for a user who has no row of their own:

```rust
use axess::authn::{AuthnScope, FactorConfig, FactorKind, FactorStore};
# use axess::authn::LdapBindFactorConfig;
# use axess_check_book::setup::authentication::acme;
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = acme();
# let (factors, tenant_id) = (acme.store, acme.tenant_id);
# let user_id = axess::testing::user("bob");

let tenant = AuthnScope::Tenant(tenant_id);
let ldap = FactorConfig::LdapBind(LdapBindFactorConfig { bind_dn: None });
factors.save_factor(&tenant, ldap).await?;

let user = AuthnScope::User { tenant_id, user_id };
let resolved = factors.resolve_factor(&user, FactorKind::LdapBind).await?;
assert!(resolved.is_some_and(|factor| factor.resolved_from == tenant));

let totp = factors.resolve_factor(&user, FactorKind::Totp).await?;
assert!(totp.is_none(), "no tier configures it");
# Ok(())
# }
```

- Backends implement `resolve_factor` as one ordered `SELECT`; the SQLite
  example uses `UNION ALL` with a `rank` column and `LIMIT 1`.
- `resolved_from` tells the service whether a factor's update after
  verification (a spent TOTP step, a password rehash) compares and swaps
  the user-scope row or creates one from the inherited template.
- `load_factor` returns the config at exactly one scope, with no fallback,
  for admin and display code. Do not use it on the login path.
- Each factor of a method resolves on its own: a user's own TOTP secret
  beside the tenant's password policy.

### Storage encoding

The factor store has `tenant_id` (NOT NULL) and `user_id` (nullable):

| `tenant_id`     | `user_id` | Scope                            |
|-----------------|-----------|----------------------------------|
| `TenantId::SYSTEM` | `NULL`   | `System`                         |
| `<tenant>`      | `NULL`    | `Tenant(tenant)`                 |
| `<tenant>`      | `<user>`  | `User { tenant, user }`          |

Platform rows live under the reserved `TenantId::SYSTEM`, so
`tenant_id REFERENCES tenants(id)` holds for every row and queries need no
`IS NULL` cases. `ScopeColumns` (in the same file) is the pair in code:
`tenant_id: TenantId`, always set, and `user_id: Option<UserId>`, set only
for User scope.

Audit storage differs: there a NULL `tenant_id` means "tenant not yet
known" (an event before authentication, a failed login for an unknown
user), never System.

## What is scoped

- **Factor configurations** resolve through the chain. Credentials (a
  password hash, a TOTP secret, FIDO2 public keys) are user-scoped.
  Policy-shaped configs (password rules, TOTP drift) are tenant- or
  system-scoped. The Argon2id cost and the LDAP connection are set on the
  service.
- **Methods** live at User or Tenant scope. `available_methods` returns
  the enabled methods of the user and the user's tenant. The SQLite
  example refuses System scope in `save_method`, `remove_method` and
  `set_method_enabled`.
- **Lockout policies** do not use the chain: the identity store answers
  `lockout_policy_for_tenant`, one per tenant (`LockoutPolicy::default` is
  five failures within an hour, then 15 minutes). There is no user-scoped
  lockout policy.

No other subsystem uses these tiers. Audit retention (`AuditRetentionPolicy`)
is one value, rate limits are set per layer, and Cedar policies have no
scope tiers.

Configure a default at the broadest scope that holds it (System for a
factor, Tenant for a method), and use User scope only when policy demands
it for an individual.

## Rolling out a method

To introduce a change, start narrow and widen. Replacing
password-plus-TOTP with password-plus-FIDO2:

1. **User pilot.** Configure `Required(Password)` then `Required(Fido2)` at
   user scope for a few internal users and check the ceremony end to end.
2. **Tenant pilot.** Configure it for one early-adopter tenant, and remove
   the phase-one user overrides.
3. **Per-tenant rollout.** Update each remaining tenant's method, with an
   audit event per change. A tenant that does not adopt it keeps its old
   method.

To roll back, override at tenant or user scope for the affected users; no
redeploy is needed.

## Cedar and the hierarchy

The hierarchy decides how a user authenticates; Cedar decides what the
user may then do. Use Cedar to require an outcome, not to choose a method:
a policy can require `context.assurance has fido2` for a sensitive action
(see [Authentication assurance and ceremonies](../authorization/assurance.md)).
A user whose method lacks FIDO2 is denied, offered a step-up
([Factors and methods](factors.md#step-up)), and then passes.

## Pitfalls

- **Too much user scope.** A user-scoped row does not follow later tenant
  changes, and drifts. Use it only when policy requires it, and record why
  beside the row.
- **System as a broadcast tier.** Materialise a tenant row on adoption.
  Treat runtime fallback to System as a convenience, not a way to manage
  tenants.
- **Method scope is not tenant identity.** Provisioning, suspension and
  deletion are in [Multi-tenancy](../identity/tenancy.md).

## Further reading

- [Multi-tenancy](../identity/tenancy.md): provisioning, cross-tenant
  refusal and lockout.
- [Authentication assurance and ceremonies](../authorization/assurance.md):
  policies over `context.assurance`.
- [Identity store implementation](../identity/store.md): a storage adapter
  against a relational schema.
