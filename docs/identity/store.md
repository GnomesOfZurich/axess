# Identity store implementation

axess prescribes no user, tenant or factor schema. It prescribes traits
you implement against the schema you already have.

## The traits

The traits come in three tiers, in order of privilege: reads, the writes a
login makes as it runs, and administrative writes. `AuthnService`, its
builder and the request-scoped handle are bounded on `IdentityStore`, all
three together, because one login reads the user, counts the attempt,
writes the audit row and may suspend the account. The narrower tiers are
bounds for your own code: a function that renders a profile can take
`&impl IdentityLookup` and has no way to write.

```rust
# use axess::Timestamp;
# use axess::authn::{
#     AuditOutcome, AuthEvent, EntityState, IpPolicy, LockoutPolicy, PasswordRules, StatusDetail,
#     Tenant, TenantId, Throttle, ThrottleState, ThrottleSubject, User, UserId,
# };
// Tier 1: read-only.
pub trait IdentityLookup: Send + Sync + 'static {
    /// Your error type, not ours. Every method below returns it.
    type Error: std::error::Error + Send + Sync + 'static;

    fn find_user(
        &self,
        identifier: &str,
        tenant_id: &TenantId,
    ) -> impl Future<Output = Result<Option<User>, Self::Error>> + Send;

    fn get_user(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<Option<User>, Self::Error>> + Send;

    fn get_tenant(
        &self,
        tenant_id: &TenantId,
    ) -> impl Future<Output = Result<Option<Tenant>, Self::Error>> + Send;

    fn find_tenant(
        &self,
        identifier: &str,
    ) -> impl Future<Output = Result<Option<Tenant>, Self::Error>> + Send;

    fn account_status(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<EntityState, Self::Error>> + Send;

    fn default_tenant(&self) -> impl Future<Output = Result<Tenant, Self::Error>> + Send;

    /// The tenant's policies. Required, with no permissive default: a
    /// decorator that forgot to forward one would switch the tenant's
    /// policy off without a compile error.
    fn lockout_policy_for_tenant(&self, tenant_id: &TenantId) -> LockoutPolicy;

    fn password_rules_for_tenant(
        &self,
        tenant_id: &TenantId,
    ) -> impl Future<Output = Result<PasswordRules, Self::Error>> + Send;

    fn ip_policy_for_tenant(
        &self,
        tenant_id: &TenantId,
    ) -> impl Future<Output = Result<IpPolicy, Self::Error>> + Send;

    // `get_user_tenant` and `get_user_in_tenant` have defaults derived from
    // `get_user`; override them for a narrower query.
}

// Tier 2: read + the writes the login flow makes as it runs.
pub trait IdentityAuthnLog: IdentityLookup {
    fn record_event(
        &self,
        event: AuthEvent,
    ) -> impl Future<Output = Result<AuditOutcome, Self::Error>> + Send;

    /// Returns the running count *after* this failure, and stores the time
    /// of the failure beside it.
    fn record_failed_attempt(
        &self,
        user_id: &UserId,
        policy: &LockoutPolicy,
    ) -> impl Future<Output = Result<u32, Self::Error>> + Send;

    /// The count and the time of the last failure, `(0, None)` for none.
    /// The library derives the lockout from this and the policy it passes,
    /// which is the policy in force (a security profile's held one included),
    /// never the store's own: expire failures by `policy.attempt_window`.
    fn failed_attempts(
        &self,
        user_id: &UserId,
        policy: &LockoutPolicy,
    ) -> impl Future<Output = Result<(u32, Option<Timestamp>), Self::Error>> + Send;

    /// Atomically count one guess before the credential is checked:
    /// `Some(count)` while the account is under its limit, `None` (and no
    /// change) at it. Failures older than the attempt window, and a timed
    /// lockout that has run out, start the count over.
    fn reserve_attempt(
        &self,
        user_id: &UserId,
        policy: &LockoutPolicy,
    ) -> impl Future<Output = Result<Option<u32>, Self::Error>> + Send;

    /// Give a reservation back after the credential verified.
    fn release_attempt(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn reset_failed_attempts(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// The pre-lockout throttle: `None` when the key has no failures.
    fn throttle_state(
        &self,
        key: &ThrottleSubject,
    ) -> impl Future<Output = Result<Option<ThrottleState>, Self::Error>> + Send;

    /// Add one failure at the store's own clock's time.
    fn record_throttle_failure(
        &self,
        key: &ThrottleSubject,
        throttle: &Throttle,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn clear_throttle(
        &self,
        key: &ThrottleSubject,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Required as well; a store without a last-login column answers
    /// `Ok(())`.
    fn record_last_login(
        &self,
        user_id: &UserId,
        at: Timestamp,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

// Tier 3: read + audit + administrative writes.
pub trait IdentityAdmin: IdentityAuthnLog {
    fn create_tenant(
        &self,
        tenant: Tenant,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn create_user(
        &self,
        user: User,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn activate_user(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn suspend_user(
        &self,
        user_id: &UserId,
        detail: StatusDetail,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn delete_user(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    // Plus `delete_candidates_created_before(before, limit)` and
    // `assign_webauthn_id(user_id, minted)`, both required. See below.
}

// The umbrella for production: all three tiers.
pub trait IdentityStore: IdentityAdmin {}
impl<T: IdentityAdmin> IdentityStore for T {}

// Separate, and required rather than defaulted. Only the password-reset
// flow asks for it, and only a store that implements it can call that
// flow.
pub trait IdentityPasswordReset: IdentityLookup {
    // Adds a token unless the user already holds `max_live` live ones
    // (`Ok(false)`); never replaces a live one. A successful
    // `verify_reset_token` deletes all of the user's tokens.
    fn store_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        expires_at: Timestamp,
        now: Timestamp,
        max_live: usize,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send;

    fn verify_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        now: Timestamp,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send;

    // Same comparison, but the row stays: the flow checks with this
    // first and spends the token with `verify_reset_token` last.
    fn check_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        now: Timestamp,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send;
}
# axess_check_book::same_identity_traits!();
```

- The futures are native `impl Future`, not `#[async_trait]` boxes, so a
  method is an ordinary `async fn` with no allocation per call.
- The error is the associated `Self::Error`, declared once on
  `IdentityLookup`. axess never asks you to convert into its own type;
  `sqlx::Error` is a valid `Self::Error`.
- There is no `AttemptRecord`, `LockoutRecord` or `NewUser`. Audit is one
  flat `AuthEvent`; failure counting is numeric verbs; lockout is derived,
  never stored or reported through `account_status`. `create_user` takes a
  complete `User`, so ids and defaults are set in your code.
- A primary or replica split is routing inside your one implementation.

### Capability traits

Five methods a store may not support live on two capability traits with no
default bodies. The flows that need them are bounded on them, so a missing
implementation is a compile error, not a panic.

`IdentityPasswordReset` holds `store_reset_token`, `verify_reset_token` and
`check_reset_token`. A default that panicked would fail only for a known
identifier, a user-enumeration oracle; a default that succeeded would make
recovery look like it works while storing nothing. `begin_password_reset`
answers `Ok(None)` for an unknown identifier and makes the same store
writes against a dummy user, so both paths take the same time.

`IdentityPasswordHistory` holds `record_password_hash` and
`password_history`. `record_password_hash` runs on every password change.

The reset flow is bounded on both, so a store that offers
`begin_password_reset` also implements `IdentityPasswordHistory`. With no
reuse policy, record the hash and answer an empty history. A deployment
with no password reset implements neither.

### Password reset

**Cooldown.** `begin_password_reset` refuses a second request for the same
tenant and identifier within 60 seconds, answering `Ok(None)` as for an
unknown identifier. `AuthnServiceBuilder::with_password_reset_cooldown`
sets another window; `without_password_reset_cooldown` removes it.

- The key is the normalised identifier (NFKC, lower case, invisible format
  characters dropped, trimmed), whether or not an account has it. Two
  spellings of one address are one request, and the cooldown reveals
  nothing about who is registered.
- The record is per process and holds at most 100,000 identifiers. When
  full, the oldest cooldown is dropped, so minting identifiers can cut a
  cooldown short but never block a real user's reset.
- Put the route behind a shared rate limit too: it bounds identifier
  minting and holds across instances.

**Refresh tokens.** A completed reset ends the user's cookie sessions. A
refresh token is a separate credential, so hand the service the refresh
store with `AuthnServiceBuilder::with_refresh_store`. Then
`complete_password_reset` and the `suspend_user` family revoke every
refresh token of the user through `revoke_user_tokens` once the change is
made, and return an error if the revocation fails. A suspension revokes
tokens before it ends sessions. Without that store, a refresh token stolen
before a reset keeps working.

A password the application changes itself (a signed-in person choosing a
new one) goes through neither. Call
`RequestAuthnService::invalidate_other_sessions` after the change: it ends
the person's other sessions and revokes their refresh tokens.

## The verbs

### Reads: `IdentityLookup`

- `get_user`: by `UserId`.
- `find_user`: by identifier and tenant, for sign-in.
- `get_user_tenant`, `get_user_in_tenant`: narrower forms of `get_user`,
  with defaults; override them for a narrower query.
- `get_tenant`, `find_tenant`, `default_tenant`, `account_status`, and the
  three per-tenant policy methods.

There is no lookup by email or federated identity and no user listing:
those are your own queries.

### Login writes: `IdentityAuthnLog`

These run on every login attempt, so keep them fast. There are ten, in
four groups:

- `record_event` appends one `AuthEvent`;
- `record_failed_attempt`, `failed_attempts`, `reserve_attempt`,
  `release_attempt` and `reset_failed_attempts` keep one counter, and the
  time of its last increment, on the user;
- `throttle_state`, `record_throttle_failure` and `clear_throttle` keep the
  pre-lockout throttle;
- `record_last_login` stamps a successful login.

**`record_event`.** The event carries its type, status, a timestamp in
epoch microseconds, and whatever attribution exists: user, tenant,
session, factor kind, client address (`IpAddr`), user agent, request id,
and an `AuthFailureReason`. It is the same type the audit query returns.

- Give the address, user agent and request id nullable columns. A flow run
  through `AuthnService::without_client()` attributes no client. A
  request's events carry its `RequestAudit`
  (`AuthnService::with_audit_context`); the address comes from the stack's
  edge, resolved from the TCP peer and the trusted-proxy set. See
  [Cookies, fingerprinting, hijack detection](../sessions/security.md).
- **Your return decides the login.** `Err` fails the authentication: a
  login that leaves no evidence has not happened. Reserve it for a broken
  sink. `Ok(Shed)` drops the event deliberately under load, and the flow
  continues; only a provider change made through an `_as` method is undone,
  and an operator's attestation of a client or hand-over of a pair refused.
- Shed on something independent of the identifier (a global rate, a queue
  depth, a disk watermark). A shed decision that depends on the identifier
  is observable per identifier and rebuilds a user-enumeration oracle.

**The lockout counter.** `record_failed_attempt` increments the counter,
stores the failure time and returns the new count; `failed_attempts`
returns both; `reset_failed_attempts` zeroes both. The increment and the
read are one atomic step.

- The library reads `failed_attempts` at every gate before a verifier
  (`begin_login`, `prepare_factor`, `verify_factor`, the passkey login) and
  applies the tenant's `LockoutPolicy`. Lockout keeps no record of its own,
  and the store need not suspend anything.
- An account at `max_attempts` (zero reads as the default of five) is
  locked until `duration` after the last failure, or, when `duration` is
  `None`, until an administrator resets the counter.
- When the store cannot report the time of the last failure, the account
  stays locked.
- A password reset still works for a locked account and clears the
  counter.
- Below the limit, report failures older than `policy.attempt_window` as
  zero; that gives a sliding window. At the limit, report the raw count and
  time whatever their age: the lockout ends by `duration`, not by the
  window. The sqlite example's `failed_attempts` and `reserve_attempt` show
  the condition.
- The policy passed in is the one in force (including a security profile's
  held policy), never the store's own.

**The throttle.** Three methods keyed on a `ThrottleSubject`: tenant, user
and, under the default `ThrottleKey::AccountAndAddress`, the client
address.

- `throttle_state` reads the consecutive failures and the last one's time
  as a `ThrottleState`.
- `record_throttle_failure` adds one at the store's current time,
  atomically.
- `clear_throttle` forgets the key after a correct guess.

None has a default: a store that reported nothing would leave every
account unthrottled. An entry older than `Throttle::forget_after` (twice
the longest delay) counts as absent. Do not let such entries grow without
bound: the sqlite example deletes them in `record_throttle_failure` before
its upsert, and the in-memory stores drop them on every record.

### Administration: `IdentityAdmin`

- `create_tenant` and `create_user` provision.
- `activate_user` moves a user out of the pending state.
- `assign_webauthn_id` stores the WebAuthn user handle a FIDO2
  registration minted for a user who has none, in one conditional write,
  so a stored handle is never replaced and two concurrent registrations
  agree. It returns the handle the user holds, or `None` for an unknown
  user or a store that keeps no handles; the registration is then refused.
- `suspend_user` stores a `Suspended` status with the detail it is given.
- `delete_user` erases the user. It has no default body: a backend that
  cannot erase does not compile.
- `delete_candidates_created_before(before, limit)` deletes `Candidate`
  accounts older than `before` and returns them, for the
  `purge_expired_candidates` sweep. `begin_signup` creates no candidates;
  the sweep removes rows a deployment upgraded from an earlier release
  may still hold.

### A suspension says why

`Pending`, `Suspended`, `Terminated` and `Archived` carry a `StatusDetail`:
a display `reason`, `since`, an optional `until`, and a `StatusCause`:

- `Administrative`: an operator's `suspend_user`. Ends when an operator
  ends it, or at `until`.
- `Verification`: awaiting activation, an email or a document check.
  `activate_user` ends it.
- `Lockout`: a store that keeps a lockout in its status column. axess
  never writes it; its own lockout is derived from `failed_attempts`.
- `Closure`: the account is closed; `Terminated` and `Archived` carry it.
- `Other(key)`: your own cause under a short machine key. A row stored
  without a cause reads as `Other("unspecified")`.

Build a detail with the constructor that names its cause:
`StatusDetail::administrative(reason, since)`, `verification`, `lockout`,
`closure` or `other(key, reason, since)`, and `.with_until(Some(t))` for a
timed one. A store with its own status columns stores the cause beside
them; the sqlite example keeps a `status_cause` column.

Two methods on `EntityState` answer eligibility, so no decision keys on the
text of `reason`:

- `is_administratively_disabled()`: true for any state with a detail whose
  cause is `Administrative`.
- `can_self_recover()`: may the person start a second-factor or password
  reset themselves? True only for `Active` and for `Suspended` with cause
  `Lockout`.

Ask them of `effective_at(now)`, so an expired timed suspension reads as
`Active`.

The login error merges states: `AuthnError::Locked` covers the counter's
lockout and a `Suspended` account; `NotActive` covers every other state.
One message serves a login screen. An eligibility decision reads the
`EntityState` instead.

## Implementing against SQL

Each verb is one query or one transaction. The reference implementation is
[`examples/sqlite/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/sqlite):

```rust
use axess::authn::{IdentityLookup, TenantId, User, UserId};
use sqlx::SqlitePool;

# use axess_check_book::setup::identity::store::{BackendError, user_from_row, users_table};
struct OurBackend {
    pool: SqlitePool,
}

impl IdentityLookup for OurBackend {
    type Error = BackendError;

    async fn get_user(&self, user_id: &UserId) -> Result<Option<User>, Self::Error> {
        let row = sqlx::query(
            "SELECT id, tenant_id, identifier, display_name, status, status_cause, failed_attempts,
                    locked_until, webauthn_id, created_by, created_at, updated_by, updated_at
             FROM users
             WHERE id = ?1",
        )
        .bind(user_id.to_string())
        .fetch_optional(&self.pool)
        .await?;

        row.map(|r| user_from_row(&r)).transpose()
    }

    async fn find_user(
        &self,
        identifier: &str,
        tenant_id: &TenantId,
    ) -> Result<Option<User>, Self::Error> {
        let row = sqlx::query(
            "SELECT id, tenant_id, identifier, display_name, status, status_cause, failed_attempts,
                    locked_until, webauthn_id, created_by, created_at, updated_by, updated_at
             FROM users
             WHERE tenant_id = ?1 AND identifier = ?2",
        )
        .bind(tenant_id.to_string())
        .bind(identifier)
        .fetch_optional(&self.pool)
        .await?;

        row.map(|r| user_from_row(&r)).transpose()
    }
    // ... get_tenant, find_tenant, default_tenant, account_status, and the
    // three tenant policies
#     axess_check_book::rest_of_identity_lookup!();
}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let backend = OurBackend { pool: users_table().await? };
# let acme = axess::testing::tenant("acme");
# let alice = backend.find_user("alice", &acme).await?.ok_or("alice is in acme")?;
# assert!(alice.webauthn_id.is_some());
# assert_eq!(backend.get_user(&alice.id).await?.map(|user| user.id), Some(alice.id));
# assert!(backend.find_user("alice", &axess::testing::tenant("other")).await?.is_none());
# Ok(())
# }
```

- **Read `webauthn_id` in every query that builds a `User`.** A `User` with
  `None` there compiles and signs in with a password; its passkeys are the part
  that fails (see [The user handle](../factors/fido2.md#the-user-handle)).
- **Scope every query by tenant.** `find_user` filters on identifier and
  tenant id, so the same identifier in another tenant is not returned.
- **Identifier comparison is yours.** The example is case-sensitive. For
  case-insensitive matching apply `LOWER()` to both sides and index
  `LOWER(identifier)`.
- **The error is yours.** `?` on a `sqlx` call works because
  `BackendError` implements `From<sqlx::Error>`. Keep failure kinds
  distinguishable for your own callers; axess only logs them.
- **A missing user is `Ok(None)`.** The login treats "no such user" and
  "wrong password" alike, so a failed login reveals no identifiers.

### The login writes

```rust,ignore
{{#include ../../examples/sqlite/src/models/backend/identity.rs:authn_log}}
```

- `auth_events` is one flat, append-only table; each row carries
  `event_type`, `event_status` and nullable attribution. Index
  `(user_id, tenant_id, event_time DESC)` for an account's history and
  `(tenant_id, event_time DESC)` for the tenant's.
- The failure counter is a column on `users`, not a count over
  `auth_events`. There is no lockout table and no `clear_lockout` verb.
  The example increments and reads in one statement
  (`UPDATE ... RETURNING failed_attempts`), so two concurrent failures
  cannot read the same count.
- The throttle is its own table keyed on tenant, user and address (the
  empty string for the account-only key), since one account has as many
  throttle keys as addresses that guessed at it. The example's
  `login_throttle` migration uses
  `INSERT ... ON CONFLICT DO UPDATE SET failures = failures + 1`, with the
  stale-row delete beside it.
- The login never reads `auth_events`. Your audit tooling does, through
  `AuditQuery::query_events`.

The audit query returns an `AuditTrail`: the events, and in
`UnreadableRows` the count of matching rows it could not read, by
`UnreadableReason` (a session field that names no session, an unknown
event type, any other field that does not decode). Such a row is counted,
never dropped silently, never fails the query, and its text is neither
returned nor logged. Show the count when it is not zero.
`testing::store_contract::assert_unreadable_rows_contract` checks a store
against this; the sqlite example runs it.

`auth_events` grows; [Audit pipeline](../production/audit-pipeline.md)
covers retention.

### Factors: `FactorStore`

`AuthnService` also asks for a `FactorStore`, usually implemented by the same
type with the same `Error`. It holds two tables: factor configurations, one
row per scope and `FactorKind`, and methods, one row per scope and name. Both
are JSON of axess types (`FactorConfig`, and an `AuthMethod`'s `steps`), under
the scope columns of [Scope hierarchy](../authentication/scope.md#storage-encoding).
All eleven methods are required.

| Method | What it must do |
|---|---|
| `resolve_factor` | Walk user, tenant, system in one query and name the scope of the hit. The login path reads this one, and login and step-up accept what it returns: of a user's own rows, only a factor the user has confirmed (see [TOTP enrolment](../factors/password-totp.md#totp-enrolment)) |
| `load_factor` | The row at exactly this scope, with no fallback |
| `save_factor` | Insert or replace the row at this scope |
| `compare_and_save_factor` | Replace the row only while it still holds `prior`, compared as a value and not as text; `Ok(false)` when it does not. One guarded `UPDATE` (see [Replay](../factors/password-totp.md#replay)) |
| `insert_factor_if_absent` | `INSERT ... ON CONFLICT DO NOTHING`; `Ok(false)` when a row was there |
| `available_methods` | The enabled methods of the user, then of the tenant. A login takes the first usable one, so the user's own come first |
| `save_method` | Insert or replace by scope and name, enabled |
| `remove_method` | Delete by scope and name; `Ok(())` when there was none |
| `set_method_enabled` | `Ok(false)` when no row matched |
| `claim_fido2_credential`, `release_fido2_credential` | One holder per tenant and credential id (see [One credential id, one account](../factors/fido2.md#one-credential-id-one-account)). A store that keeps no passkeys answers `Fido2CredentialClaim::Refused` |

A unique key on scope and kind must treat an absent `user_id` as a value: SQL
holds two `NULL`s to be different, so a tenant's row could be stored twice.
The sqlite example's `unique_tenant_scope_rows` migration uses a partial
index. Its `src/models/backend/factors.rs` is a complete implementation.

### The example on PostgreSQL

The example's statements are SQLite's. These differ on PostgreSQL:

| In the example | On PostgreSQL |
|---|---|
| `?1`, `?2` | `$1`, `$2` |
| `BEGIN IMMEDIATE` (the reset tokens) | Lock the user's row first: `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`. Without it two requests spend one token |
| `DO UPDATE SET user_id = user_id` (`claim_fido2_credential`) and other bare column names on the right-hand side of a `DO UPDATE` | Name the table, `fido2_credential_claims.user_id`; the bare name is ambiguous |
| `MAX(a, b)` with two arguments | `GREATEST(a, b)` |
| `ORDER BY rowid` | An order column of your own |
| `datetime('now')` | `now()`, or the time bound from the store's clock |
| The trigger that moves `factor_configs.version` | A trigger function, or `version = version + 1` in every statement that writes the row |

The contract checks below run on either database, and a pool of several
connections on the database you deploy is where they say something.

### Checking a store

`axess::testing::store_contract` (feature `testing`) holds checks to run from
your own tests. Give them a store opened as in production, and a tenant and
users that exist in it if your tables have foreign keys:

```rust,test_harness
use axess::testing::store_contract::{
    assert_compare_and_save_factor_contract, assert_fido2_claim_contract,
    assert_reset_token_contract,
};
use std::sync::Arc;

# use axess::InMemoryBackend;
# use axess::authn::{IdentityLookup, TenantId, UserId};
# async fn seeded_store() -> (InMemoryBackend, TenantId, UserId, UserId) {
#     let store = InMemoryBackend::new()
#         .with_default_tenant("acme", "Acme")
#         .with_user_password("alice", "acme", "Sample2+")
#         .with_user_password("bob", "acme", "Sample2+");
#     let tenant = store.default_tenant().await.expect("acme").id;
#     let user = async |name| store.find_user(name, &tenant).await.expect("a read");
#     let (alice, bob) = (user("alice").await.expect("alice"), user("bob").await.expect("bob"));
#     (store, tenant, alice.id, bob.id)
# }

// Swaps and resets are raced on several threads, so the runtime needs them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_store_meets_its_contracts() {
    let (store, tenant, alice, bob) = seeded_store().await;
    assert_compare_and_save_factor_contract(Arc::new(store.clone()), &tenant, &alice).await;
    assert_fido2_claim_contract(&store, &tenant, &alice, &bob).await;
    assert_reset_token_contract(Arc::new(store.clone()), &alice).await;
}
```

With `assert_unreadable_rows_contract` ([above](#the-login-writes)) these are
all the checks there are for these traits. **None covers the failed-attempt counter or
the throttle.** Hold `record_failed_attempt`, `reserve_attempt`,
`release_attempt`, `failed_attempts` and the throttle verbs to their rustdoc
with tests of your own: when a count starts again, and that racing calls take
no more than the limit.

### The NoopAuthnLog adapter

`NoopAuthnLog<L>` wraps an `IdentityLookup` and adds no-op
`IdentityAuthnLog` verbs, for a read-only source (a replica, a directory
export) passed to code bounded on the middle tier, when audit goes another
way (a log shipper, a Kafka topic, a SIEM). It does not implement
`IdentityAdmin`, so it cannot back an `AuthnService`. Tests of an
`AuthnService` use `MockIdentityStore`, which implements every tier.

**Lockout does not work under `NoopAuthnLog`.** It discards the increment
and reports zero, so no threshold is ever reached, not even one. Do not use
it in production without another lockout source.

## Fitting an existing system

- **Schema.** axess knows only the traits; your data model stays the
  source of truth.
- **Migrations** are yours (`sqlx::migrate!`, Diesel, Atlas, plain SQL).
  axess never sees them. `examples/sqlite/` keeps its SQL in `migrations/`
  and runs it at startup in `main.rs`.
- **Workloads** are not in these traits. Workload identity has its own
  resolvers, audit routing and no lockout (see the
  [workload identity overview](../workload-identity/README.md)). The
  `Principal` enum has two variants, read through two stores you
  implement.

## Further reading

- [Multi-tenancy](tenancy.md): the per-tenant configuration the store
  reads.
- [Audit events](../production/audit-events.md): the `AuthEventType`
  variants.
- [Audit pipeline](../production/audit-pipeline.md): retention of the
  events table.
- [Migration guide](../production/migrating.md): changes to the user table
  between versions.
