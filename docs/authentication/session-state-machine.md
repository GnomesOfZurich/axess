# The session state machine

`AuthState` says where a session stands. Authentication is an enum, not a
boolean or a flag column: a partial login is its own variant, never a
"finished" session with a field missing. Each variant carries only the data
its phase needs.

## The five variants

The enum is in
[`axess-core/src/session/data.rs`](https://github.com/GnomesOfZurich/axess/blob/main/axess-core/src/session/data.rs):

```rust,ignore
pub enum AuthState {
    Guest,

    Identifying {
        user_id: UserId,
        tenant_id: TenantId,
    },

    Authenticating {
        user_id: UserId,
        tenant_id: TenantId,
        method_name: Arc<str>,
        remaining: Vec<FactorStep>,
        completed: Vec<(FactorKind, Timestamp)>,
        attempt_count: u32,
        last_attempt: Option<Timestamp>,
        ldap_groups: Option<Vec<String>>,
        impersonator: Option<Impersonation>,
        assurance: Vec<FactorAssurance>,
        flow: AuthFlow,
    },

    Authenticated {
        user_id: UserId,
        tenant_id: TenantId,
        authn_time: Timestamp,
        signed_in_at: Timestamp,
        factors_completed: Vec<(FactorKind, Timestamp)>,
        impersonator: Option<Impersonation>,
        ldap_groups: Option<Vec<String>>,
        assurance: Vec<FactorAssurance>,
    },

    PendingWorkflow {
        user_id: UserId,
        tenant_id: TenantId,
        workflow: WorkflowState,
    },
}
```

### `Guest`

The default: no cookie, or a session that was logged out or expired. No
user is in scope.

### `Identifying`

For a two-page login that asks for the identifier before any credential.
It records who is being identified and nothing about credentials. Most
applications go from `Guest` straight to `Authenticating`.

### `Authenticating`

Factors are verified in this state. It records:

- the user and tenant;
- `method_name`, fixed before any factor runs, since a tenant may have
  several methods;
- `remaining` and `completed` steps;
- `attempt_count` and `last_attempt`;
- `flow`, an `AuthFlow`: `Login` for a login, or `StepUp` for a signed-in
  session asked for another factor. `ReadOnlySession::step_up_pending`
  reads it, so a route that finishes a step-up can refuse a login in
  progress.

A step-up carries the `signed_in_at` of the session it began from
(`AuthFlow::StepUp { signed_in_at }`). Until its factor is verified the
session is still that signed-in session, and the session layer checks it as
one on every load: against the registry, the absolute age cap and the
impersonation cap. A login in progress is in no registry and is not
checked.

### `Authenticated`

Success. It carries the user, tenant, the factors used with the time each
was verified, and two times:

- `signed_in_at`: when the login completed. The absolute age cap counts
  from it; a step-up or an id rotation leaves it unchanged, so step-ups
  never extend a session.
- `authn_time`: when the person last proved presence, at login or the
  latest step-up. Recency checks read it
  (`ReadOnlySession::authenticated_within`, a FIDO2 `max_authn_age`, the
  recency an impersonation asks of the administrator).

A route can check `factor_completed_at(&FactorKind::Fido2)` or
`has_completed_factor` without another store. Audit events record the
factor list.

Both `Authenticating` and `Authenticated` also carry:

- `assurance`: what each factor proved, read by Cedar as
  `context.assurance` (see
  [Authentication assurance and ceremonies](../authorization/assurance.md));
- `impersonator`: the administrator during an impersonation;
- `ldap_groups`: the groups an LDAP bind returned.

### `PendingWorkflow`

A user identified but in the middle of a ceremony, not yet signed in.
`verification_digest` and `verification_expires_at` hold a signup's
verification secret, as a digest, and its expiry:

```rust,ignore
pub struct WorkflowState {
    pub kind: WorkflowKind,
    pub current_step: u32,
    pub total_steps: u32,
    pub initiated_at: Timestamp,
    pub verification_digest: Option<String>,
    pub verification_expires_at: Option<Until>,
    // and the pending signup, private to the crate
}

pub enum WorkflowKind {
    Signup,
    PasswordReset,
    EmailVerification,
    Custom(Arc<str>),
}
```

- `begin_signup` puts the session in `PendingWorkflow { kind: Signup, .. }`
  and `complete_signup` moves it to `Authenticated` (see
  [Factors and methods](factors.md#signup)).
- An application's own ceremony (KYC, a recovery flow) enters it with
  `AuthSession::set_pending_workflow`, naming it with
  `WorkflowKind::Custom`, and leaves it with `AuthSession::clear`.
- `is_authenticated()` is true only for `Authenticated`, so a guarded route
  stays closed while a workflow is pending. Use `PendingWorkflow` when the
  user must not count as signed in during the step; otherwise use
  `Authenticated` and a flag on your user record.

## Transitions

Every transition is `pub(crate)`. A factor goes through
`AuthState::advance_factor`, which takes a `FactorAssurance` (the
`FactorKind` and the `Timestamp` it was verified at):

```rust,ignore
impl AuthState {
    pub(crate) fn advance_factor(&mut self, proof: FactorAssurance) -> AdvanceOutcome { ... }
}

pub(crate) enum AdvanceOutcome {
    NotApplicable,
    StillAuthenticating,
    Completed,
}
```

- `NotApplicable`: the state accepts no factor (a `Guest` session).
- `StillAuthenticating`: the factor passed and more are required.
- `Completed`: the last factor passed; the state is now `Authenticated`
  with `authn_time`, `signed_in_at` and `factors_completed` set.

Application code calls `RequestAuthnService::verify_factor`, which locks
the session, verifies through `axess-factors`, calls `advance_factor` and
acts on the outcome.

The pure state machine is tested without async, locks or a store. Side
effects (id rotation, fingerprint binding, write-back) live in the
`AuthSession` handle and `SessionService::call()` (see
[Session lifecycle and crypto envelope](../sessions/lifecycle.md)).

## Id rotation and logout

The session id rotates, and the fingerprint is bound, whenever a login,
step-up or workflow begins and when a login completes. An id an attacker
planted or saw while the visitor was a guest is never the one that carries
the signed-in session.

`AuthSession::clear` resets the session to `Guest` and rotates its id.
`RequestAuthnService::logout` drops the session's registry entry, calls
`clear`, then writes the audit event. The user is logged out even if the
audit write fails; the call then returns the store error. Only this
session ends; `invalidate_user_sessions` ends all of a user's sessions.

## Custom session data

`SessionData::custom` is a `serde_json::Value` object for data axess does
not model (a preference, a form draft). Write it through the handle's
accessors (`set_custom`, `take_custom`, `remove_custom`, `mutate_custom`).
Its serialised size is capped at 64 KiB by default;
`SessionConfigBuilder::max_custom_bytes` sets the cap, and zero removes
it. Data larger than that belongs in your database, keyed by user.
[Schema migration](../sessions/migration.md) covers upgrades that keep
sessions working.

## Further reading

- [Factors and methods](factors.md): the factors and how methods compose.
- [Scope hierarchy](scope.md): how `begin_login` picks the method.
- [Refresh tokens and session continuity](refresh-tokens.md): long-lived
  sessions.
- [Session lifecycle and crypto envelope](../sessions/lifecycle.md): the
  cookie, the envelope and write-back.
