# Multi-tenancy

A tenant is the unit of isolation. Users, factor configurations,
sessions, devices, policies and audit events all carry a `TenantId`.

Tenancy is always on; no feature flag turns it off. A single-tenant
deployment uses one fixed `TenantId` (a UUID like every id; `"default"`
is a common lookup `identifier`, not an id).

## The tenant record

```rust
# use axess::Timestamp;
# use axess::authn::{EntityState, TenantId, UserId};
# use std::sync::Arc;
pub struct Tenant {
    pub id: TenantId,
    pub identifier: Arc<str>,      // slug or domain used for lookup
    pub display_name: Arc<str>,
    pub status: EntityState,       // same lifecycle enum a user's status uses
    pub created_by: UserId,
    pub created_at: Timestamp,
    pub updated_by: UserId,
    pub updated_at: Timestamp,
}
# axess_check_book::same_struct!(axess::authn::Tenant => Tenant {
#     id, identifier, display_name, status, created_by, created_at, updated_by, updated_at,
# });
```

- `status` is the `EntityState` users have too (`Guest`, `Candidate`,
  `Pending`, `Active`, `Suspended`, `Terminated`, `Archived`), so "is this
  principal usable" is one question at both levels. A tenant whose status
  is not `Active` (at `effective_at(now)`) refuses its users before any
  factor is checked, with the same `InvalidCredentials` an unknown tenant
  gets; the audit row records the reason. To show "your organisation is
  suspended", check the tenant's status yourself.
- `created_by` and `updated_by` name the actor: `UserId::system()` for an
  operator-onboarded tenant, typically the first admin for a self-service
  signup.
- The `TenantId` is a typed UUID.

Per-tenant settings live outside the struct:

- lockout, password and IP policy come from the required
  `IdentityLookup` methods `lockout_policy_for_tenant`,
  `password_rules_for_tenant` and `ip_policy_for_tenant`. They have no
  default, so a decorator cannot drop a tenant's policy by forgetting to
  forward it;
- the device fingerprint pepper comes from the `TenantPepperResolver`
  ([Device identity](device.md));
- device retention comes from the `SweepConfig` passed to the device
  store.

There is no `TenantStore` trait. `IdentityLookup::find_tenant` and
`default_tenant` read, `IdentityAdmin::create_tenant` writes, and the
three policy methods read from wherever you keep the configuration. A
deployment with one policy returns it from each; one that varies policy
per tenant reads its own column or table.

## Cross-tenant refusal

Every operation on a user, session, device, factor or event carries a
tenant scope, and the library refuses a mismatch:

- `begin_login` resolves the tenant from its lookup identifier and looks
  the user up in that tenant only;
- `verify_factor` works in the session's tenant and never reads another
  tenant's factor configuration.

One exception: `find_sessions_for_user` takes a user id and a limit, no
tenant, and lists that user id's sessions in any tenant. It is scoped
only as far as user ids are unique. The memory store implements it; the
SQL and Valkey stores return `Unsupported`.

Add a top-level Cedar `forbid` to catch an application bug that
authorises across tenants:

```cedar,ignore
forbid (
    principal,
    action,
    resource
) when {
    principal.tenant_id != resource.tenant_id
};
```

## Provisioning

`create_tenant` is a free function over an `IdentityStore` and a
`FactorStore`, since provisioning touches both. It returns the tenant and
the `AuthMethod` it installed.

```rust
use axess::authn::{TenantBootstrap, create_tenant, default_catalog};
# use axess::authn::{
#     AuthMethod, AuthnScope, EntityState, FactorKind, FactorStep, Tenant, TenantId, UserId,
# };
# use axess::{Clock, InMemoryBackend, SystemClock, SystemRng};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (identity_store, factor_store) = (InMemoryBackend::new(), InMemoryBackend::new());
# let (tenant_id, clock) = (TenantId::new(&SystemRng), SystemClock);
let tenant = Tenant::new(
    tenant_id.to_string(),
    "acme",                      // lookup identifier
    "Acme Inc.",                 // display name
    EntityState::Active,         // status
    UserId::system(),            // created_by
    clock.now(),
)?;

let (tenant, method) = create_tenant(
    &identity_store,
    &factor_store,
    TenantBootstrap {
        tenant,
        // Which factors this tenant may use. `default_catalog()` is the
        // shipped set; filter or extend it per tenant.
        factors: default_catalog(),
        // `None` takes a method derived from the factors.
        method: Some(AuthMethod {
            name: "password-then-totp".into(),
            steps: vec![
                FactorStep::Required(FactorKind::Password),
                FactorStep::Required(FactorKind::Totp),
            ],
            scope: AuthnScope::Tenant(tenant_id),
        }),
    },
)
.await?;
# assert_eq!(&*tenant.identifier, "acme");
# assert_eq!(method.steps.len(), 2);
# Ok(())
# }
```

- It refuses an empty `factors` list
  (`ProvisioningError::NoFactorsSpecified`) and the reserved system tenant
  id before writing anything.
- It writes the tenant row, one `save_factor` per template, then
  `save_method`, which marks the method enabled. This is not a
  transaction: on failure it returns the error and leaves the earlier
  writes. Retry or compensate, or make the three calls share one
  transaction inside your backend.
- It creates no administrator. Create the first user with `create_user`,
  in your own transaction if tenant and admin must exist together.
- It does not check that the first user has a factor configuration for
  every factor the method requires; whatever creates the user does.

## Lockout

Three levers stop credential guessing:

1. **Per-user lockout.** After `max_attempts` failures within
   `attempt_window`, the account is locked for `duration`. Default: five
   failures within an hour, then 15 minutes.
2. **The throttle**, before the lockout. Consecutive failures under a key
   of account and address each earn a delay, one second doubling to 64 by
   default. It slows a guesser without locking the owner out from another
   address.
3. **The rate limiter**, `RateLimiter`, a gate you mount; nothing limits
   requests unless you attach it. Default: 100 requests per minute per key.
   Its constructor names the key: client address, tenant, or the account a
   login names (`RateLimiter::by_login_identifier`). It rejects before any
   verifier runs, which catches one source trying many accounts.

```rust
# use axess::authn::{CounterUnavailable, Throttle};
# use std::time::Duration;
pub struct LockoutPolicy {
    pub max_attempts: u32,             // default 5
    pub duration: Option<Duration>,    // default 15 min; None = indefinite
    pub attempt_window: Duration,      // default 1 hour
    pub on_counter_unavailable: CounterUnavailable,   // default Lock
    pub throttle: Option<Throttle>,    // default 1 s doubling to 64 s,
                                       // keyed on account and address
}
# axess_check_book::same_struct!(axess::authn::LockoutPolicy => LockoutPolicy {
#     max_attempts, duration, attempt_window, on_counter_unavailable, throttle,
# });
```

- `max_attempts` is compared with the count
  `IdentityAuthnLog::record_failed_attempt` returns.
- `duration: None` never expires; an administrator clears it.
- `attempt_window` is how far back failures count.
- The lock is per user only. A per-IP threshold that locks accounts would
  be a denial-of-service tool; rate-limit by address instead (see
  [Rate limiting](../production/rate-limiting.md)).
- `throttle` is the only place the address enters this type, and it locks
  nothing. A throttled guess answers
  `FactorOutcome::Throttled { retry_after }`, never a sleep. A right
  guess clears it, a known device is exempt as from the lock, and
  `max_attempts` still caps the total. `ThrottleKey::Account` drops the
  address from the key; `LockoutPolicy::without_throttle()` turns it off.
  [Factors and methods](../authentication/factors.md) has the schedule
  and pipeline order.
- A service built under a security profile serves each tenant's policy at
  the profile's attempts and delays or tighter; see
  [The strict security profile](../production/strict-profile.md).

### When the counter is down

`record_failed_attempt` is a write. With reads on a replica and writes on
the primary, a primary outage leaves logins working and the counter dead,
so `max_attempts` is never reached. `on_counter_unavailable` decides:

- `CounterUnavailable::Lock` (default) treats the attempt as locked.
  Guessing stays bounded; a user who mistypes waits out `duration`.
- `CounterUnavailable::Allow` disables lockout until the counter returns:
  an unbounded guessing window. Use it only with a compensating control,
  such as a `by_login_identifier` rate limit.
- `Lock` with `duration: None` needs an administrator to clear each
  account a lasting outage locked. Alert on
  `FactorMetrics::factor_counter_store_outage`, which fires on this path.

Neither setting affects an unknown identifier: `begin_login` refuses it
with equalised timing before the counter.

## Suspending and deleting a tenant

**axess ships no operation to suspend or delete a tenant.**
`IdentityStore` has `suspend_user`, `activate_user` and `delete_user`, with
no tenant equivalents; the session registry invalidates by user and by
session, not by tenant; and the audit vocabulary has no tenant lifecycle
event.

`RequestAuthnService::suspend_user` sets the status, revokes the user's
refresh tokens (given the refresh store), ends the user's sessions through
the session registry (if configured), and emits `AccountSuspended`
attributed to the actor. The store's own `IdentityAdmin::suspend_user`
only sets the status.
`delete_user` is the GDPR erasure for one user: afterwards the user row,
factor configurations, refresh tokens, sessions and password history are
gone, and audit events stay, with identifying columns pseudonymised, under
their own lawful basis.

To suspend a tenant, set its status in your `IdentityStore` and end its
users' sessions yourself. To delete one, delete each user with
`delete_user`, then the tenant row. In addition:

- **Mark the tenant `Suspended` first.** A large cascade takes time, and
  that gap is the only window to undo an accidental deletion without a
  backup.
- **Write your own audit row** naming the operator, the time and the
  counts.

## Reserved principals

`UserId::system()` is the actor of work no person performs: rows written
by seeding or operator onboarding, and the tenant and user rows the
in-memory backend installs. It pairs with `TenantId::SYSTEM`.
`UserId::is_system` and `TenantId::is_system` test for them.

`ensure_user_id_not_reserved(user_id, tenant_id)` returns
`IdError::Reserved` for either, so no application user can act as the
system. Nothing calls it on the `IdentityAdmin::create_user` path, since
you build the row; call it at the top of your `create_user`.
`create_tenant` refuses the reserved tenant id itself.

## Further reading

- [Scope hierarchy](../authentication/scope.md): which configuration
  applies to which user.
- [Device identity](device.md): the per-tenant pepper and the retention
  sweep.
- [Identity store implementation](store.md): storage for tenants and
  users.
- [Cedar policy fundamentals](../authorization/cedar-fundamentals.md):
  policy scoping.
