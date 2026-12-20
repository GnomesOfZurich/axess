# Factors and methods

A factor is one credential check: a password, a TOTP code, a WebAuthn
assertion, an LDAP bind, an OAuth login. A method is a sequence of factors
that together make a successful login.

## Vocabulary

- **Factor**: one verifier, named by a `FactorKind`. Each has a config
  struct (`PasswordConfig`, `TotpConfig`, and so on), seeded at
  provisioning and read at verification.
- **Step**: one position in a method. `Required(kind)` demands one factor;
  `AnyOf(vec![kind1, kind2, ...])` lets the user choose.
- **Method**: an ordered list of steps with a stable name, such as
  "password-then-TOTP". The session records which method is in progress,
  and audit rows name it.
- **Scope**: the tier a configuration is set at: `System`, `Tenant` or
  `User`. The narrowest tier that holds a config wins. See
  [Scope hierarchy](scope.md).

## The factor list

The enums are in
[`axess-core/src/authn/factor.rs`](https://github.com/GnomesOfZurich/axess/blob/main/axess-core/src/authn/factor.rs):

```rust,ignore
pub enum FactorKind {
    Password,
    Totp,
    Hotp,
    EmailOtp,
    Fido2,
    LdapBind,
    RecoveryCode,
    Federated(FederatedProvider),
}

pub enum FederatedProvider {
    Github,
    Google,
    Microsoft,
    Custom(String),
}

pub enum FactorConfig {
    Password(PasswordConfig),
    Totp(TotpConfig),
    Hotp(HotpConfig),
    EmailOtp(EmailOtpConfig),
    Fido2(Fido2Config),
    LdapBind(LdapBindFactorConfig),
    RecoveryCodes(RecoveryCodesConfig),
    // Federated configs live with their provider's verifier crate.
}
```

`FactorKind` is what the state machine carries; `FactorConfig` is what the
verifier needs. Verifiers and their configs live in `axess-factors`; the
kinds and composition live in `axess-core` (see
[Architecture at a glance](../intro/architecture.md)).

`Federated` is parameterised because each provider's configuration and
wire format differ.

- The kind a login records comes from the provider's registration, never
  from its issuer URL. A provider registered with
  `AuthnServiceBuilder::with_oauth_provider_of_kind(provider, FederatedProvider::Google)`
  records `Federated(Google)` on every login through it: in the session's
  assurance and in the audit rows of the finish, the login, a refused
  callback, the refresh and the revocation. A tenant's provider names
  its kind in the `kind` field of its `TenantOAuthProviderRecord`.
- `Custom(String)` is the default, for any IdP axess does not name (Okta,
  Auth0, an in-house IdP). Register it under a stable name with
  `AuthnServiceBuilder::with_oauth_provider`, or per tenant through
  `with_tenant_oauth_providers` with no `kind`; a login records
  `Federated(Custom(name))`. A method step or a policy names the kind the
  login records.
- Bearer tokens from such an IdP for inbound workloads are verified by
  `WorkloadResolver` (see the
  [workload identity overview](../workload-identity/README.md)).

## Composing factors

```rust,ignore
pub enum FactorStep {
    Required(FactorKind),
    AnyOf(Vec<FactorKind>),
}

pub struct AuthMethod {
    pub name: Arc<str>,
    pub steps: Vec<FactorStep>,
    pub scope: AuthnScope,
}
```

A method `Required(Password)` then `AnyOf(vec![Totp, Fido2])` asks for a
password and then either second factor. During the login,
`AuthState::Authenticating` carries the steps still to do in `remaining`;
after the password it is `[AnyOf(vec![Totp, Fido2])]`, and the login page
renders the choice.

- A choice that needs a challenge (an email code) is made with
  `prepare_factor_choice(session, kind)`. The session remembers it for the
  step, and `verify_factor` checks the code as that factor. Without a
  choice, a code is checked as the first listed factor it fits.
- `Required(kind)` behaves like `AnyOf(vec![kind])` but reads plainly in
  the audit log. Use `Required` when there is no choice.
- There are no expression trees ("two of these three"). Methods are short
  sequences with at most one choice per step.

## Verifying a factor

Drive verification with `RequestAuthnService::verify_factor`, on the
request-scoped handle `AuthnService::with_audit_context` returns:

```rust,ignore
pub async fn verify_factor(
    &self,
    credential: &FactorCredential,
    session: &AuthSession,
) -> Result<FactorOutcome, AuthnError<I::Error>>;
```

```rust,ignore
pub enum FactorCredential {
    Password(ZeroizedString),
    OtpCode(Arc<str>),
    RecoveryCode(Arc<str>),
    Fido2Assertion(serde_json::Value),
}
```

```rust,ignore
pub enum FactorOutcome {
    Authenticated,
    FactorRequired(FactorKind),
    InvalidCredential,
    Locked { until: Option<Until> },
    Throttled { retry_after: std::time::Duration },
}
```

Your handler reads the credential from the request, wraps it in the right
`FactorCredential`, and calls `verify_factor`. The service:

1. returns an `AuthnError` unless the session is `Authenticating`;
2. returns `FactorOutcome::InvalidCredential` without running a verifier
   when the credential does not fit the expected factor, so a failed
   attempt costs a predictable amount;
3. runs the verifier in `axess-factors` (Argon2id for a password, RFC 6238
   for TOTP, the WebAuthn ceremony for FIDO2 through the session's
   challenge);
4. on success calls `AuthState::advance_factor`: `Completed` promotes the
   session to `Authenticated`; `StillAuthenticating` returns
   `FactorOutcome::FactorRequired(kind)` with the next kind;
5. on failure increments `attempt_count`, updates `last_attempt`, and
   returns `InvalidCredential` or `Locked`.

### Locked

`Locked { until }` is the lockout decision:

- `Until::At` is a scheduled end (by default 15 minutes after the fifth
  failure);
- `Until::Forever` is an end past the range of a reading;
- `None` means an administrator must clear it.

`until` carries an end only for the counter's lockout and for a suspension
stored with `StatusCause::Lockout`. An administrative hold, a pending
verification or a closure met on a later step answers
`Locked { until: None }`, so a caller who passed one factor does not learn
that an operator holds the account. The audit row records which it was.

Anyone who knows a username can lock its account.
`AuthnServiceBuilder::with_device_store` narrows that: a login from a
device the account has `Seen` or `Trusted` still works while the lock
holds every other origin out (see `LockoutPolicy`).

### Throttled

Progressive throttling is on by default. `LockoutPolicy::throttle` holds a
`Throttle`: after `n` consecutive wrong guesses under one key, a guess
before `last_failure + min(first_delay * 2^(n-1), max_delay)` is refused as
`FactorOutcome::Throttled { retry_after }` (from `prepare_factor`,
`Err(AuthnError::Throttled { retry_after })`). The default delays are 1, 2,
4, 8, 16, 32, 64, 64 seconds.

- The key is `ThrottleKey::AccountAndAddress`: tenant, user and the client
  address the edge resolved, so a guesser on one address does not delay
  the owner on another. `ThrottleKey::Account` shares one delay across
  addresses. A handle with no client (`AuthnService::without_client()`)
  keys on the account, and the service logs an error once saying so.
- The refusal runs before the guess is reserved: no counter write, no
  hash. A correct guess clears the key.
- A session on a device the account has used is exempt, as from the lock.
- `max_attempts` still caps the total, so cycling addresses meets the lock.
- **On a password step, answer `Throttled` as a wrong password.** Only an
  existing account can be throttled, so a 429 or `Retry-After` reveals
  which usernames exist. Run the skipped check with
  `burn_password_check` and log `retry_after` on the server.
  `login_with_password` does all of this in one call.
- After the first factor has passed, the delay may be shown; the default
  `IntoResponse` maps `AuthnError::Throttled` to 429 with `Retry-After`.
- `LockoutPolicy::without_throttle()` turns it off, for a deployment whose
  limiter already slows guessing. A service under a security profile
  restores the profile's throttle and holds its attempts and delays unless
  the setting is waived by name (see
  [The strict security profile](../production/strict-profile.md)).

### Policy bounds

The policy's fields are public so a store can build one from a tenant row.

- `duration` may not exceed `LockoutPolicy::MAX_DURATION` (100 years). A
  lockout until an administrator acts is `duration: None`.
- `LockoutPolicy::validate` refuses a value past its bound with a
  `LockoutPolicyError` naming the field and bound. Call it where the policy
  is loaded.
- The service reads every policy through `LockoutPolicy::bounded`, which
  clamps a value to its bound and logs the clamp once per service at
  error level. A mistyped stored value never panics a login or disables
  the lock.
- `LockoutPolicy::lockout_until` gives the end of a lockout starting now;
  `LockoutPolicy::derived_lockout` the end of one already counted (last
  failure plus `duration`). Both use `Until::after`, so an overflow is
  `Until::Forever`, and the default response then sends no `Retry-After`.

## Beginning a login

`RequestAuthnService::begin_login` moves a `Guest` session to
`Authenticating`:

1. **Looks up the user** in the named tenant. An unknown identifier
   answers `LoginOutcome::InvalidCredentials`, as a wrong password does,
   after the same store queries against a dummy id.
2. **Loads the method** under the [scope hierarchy](scope.md).
3. **Sets `remaining`** to the method's steps.

A locked account also answers `InvalidCredentials` by default, with an
audit row that says `Locked`. `AuthnServiceBuilder::with_lockout_revealed_on_begin`
makes it answer `LoginOutcome::Locked { until }`, for a first-party form
where showing the end is worth revealing that the account exists. It
reveals a lockout only; an administrative suspension, a pending
verification or a closure answers `InvalidCredentials` either way.

`begin_login` is identifier-first: a known account answers
`FactorRequired` and an unknown one `InvalidCredentials`. A
username-and-password form calls `login_with_password`, which answers
every path alike.

The last factor promotes the session to `Authenticated`, or to
`PendingWorkflow` while a workflow runs.

## Signup

`begin_signup(user, password, tenant, &session)`:

- admits the password under the tenant's rules and the breached-password
  check (`SignupOutcome::PasswordRefused` names a refusal);
- hashes it once, keeps the account and hash in the session, and mints a
  single-use verification secret, keeping only its digest;
- answers `SignupOutcome::Started(Some(verification))`. It writes no user.
  Mail the secret to the given address, off the request path.

`complete_signup(&session, secret)`:

- compares the secret in constant time and refuses a wrong or expired one
  (24 hours by default, `with_signup_verification_ttl`);
- creates the account, active, stores its password factor, and moves the
  session from `PendingWorkflow { kind: Signup, ... }` to `Authenticated`.
  Write your own rows for the user (a method, a profile) after it returns.

A taken identifier answers `Started(None)` after the same store calls and
hash; there is nothing to mail. Its session looks like a free identifier's,
and `complete_signup` refuses any secret on both. Only the outcome, which
only the application sees, says no secret was issued.

- An identifier taken by another account between begin and complete
  answers as a wrong secret.
- Submitting again from the same session replaces the secret.
- The session a signup leaves has no completed factors
  (`factors_completed` is empty): the secret proves control of the
  address, not a factor. `has_completed_factor`, or a policy asking
  `context.assurance has fido2`, is not met until a login or step-up.
- The session is registered with the session registry before the account
  is created. If registration fails, `complete_signup` answers
  `AuthnError::ExternalService`, writes a failed `SignupCompleted` row
  (`session_not_registered`), writes nothing else, and leaves the session
  pending so the same link works again. A store failure creating the
  account or password leaves the same state with `AuthnError::Store`.

## Step-up

`begin_step_up(session, factors)` asks an `Authenticated` session to prove
itself again before a sensitive action. The session becomes
`Authenticating` with one step offering `factors`; earlier factors are
remembered. `prepare_factor` and `verify_factor` then work as at login,
with counting, audit and lockout.

On success the session:

- holds the earlier factors plus the new one in `factors_completed`, each
  a `(FactorKind, Timestamp)` pair;
- has a fresh `authn_time`, which recency checks read;
- keeps the login's `signed_in_at`, which the absolute age cap counts
  from, so a step-up does not extend the session;
- has a rotated id.

Until the step ends the session is not authenticated, so show the prompt
on its own page.

Three gates on `ReadOnlySession` decide when to ask. When one says no,
call `begin_step_up`:

- `authenticated_within(max_age, now)`: the age of `authn_time`, the most
  recent factor;
- `has_completed_factor(kind)`: a kind among the completed ones, of any
  age;
- `completed_factor_within(kind, max_age, now)`: one factor's own age.
  After a TOTP step-up, `completed_factor_within(&FactorKind::Password, ..)`
  reports the original password's age.

### Step-up by device

`decide_step_up_for_user` takes a `Device`, the user and a `StepUpPolicy`,
and returns `Some(factors)` when the device's trust level calls for them.
`StepUpPolicy` is a factor list per `DeviceTrustLevel`.

- Every list demands a factor by default. A device is matched on a
  fingerprint the client controls, so a `Trusted` device skips step-up
  only if you set `trusted` to an empty list.
- An empty `revoked` list applies the `unknown` list, so a `Revoked`
  device is never judged more leniently than an `Unknown` one.
- `decide_step_up_for_optional` judges a request with no device as
  `Unknown`.
- A device owned by another user, or nobody, counts as `Unknown`.

`LoginOutcome::StepUpRequired { device_id, allowed_factors }` is a shape
the application builds from that answer; `begin_login` never returns it.
It enforces nothing. Enforce with `begin_step_up` once the session is
authenticated, and withhold what the login grants until the step ends.

Cedar can express "this action requires `fido2` in `context.assurance`"
(see [Authentication assurance and ceremonies](../authorization/assurance.md)),
or a handler can demand it directly.

## Adding a factor

`FactorKind`, `FactorConfig` and `FactorCredential` are enums in
`axess-core`, so a new factor is added to axess itself, in four parts:

1. **The verifier**, in `axess-factors` or a crate that depends on it: the
   stored config plus the credential in, a result out. A ceremony (FIDO2,
   OAuth) threads through the session's challenge.
2. **A `FactorKind` variant.** This is a breaking change: every `match` on
   `FactorKind` gains a missing arm.
3. **A `FactorConfig` variant**, loaded through the factor store, which
   resolves the scope.
4. **A `FactorCredential` variant**, only for a new input shape. A
   password-like factor reuses `Password`; a code reuses `OtpCode`.

## Further reading

- [Scope hierarchy](scope.md): the tiers and how `begin_login` resolves
  them.
- [Authentication assurance and ceremonies](../authorization/assurance.md):
  policies over the session's verified factors.
- Part III has a chapter per factor, from
  [Password and TOTP](../factors/password-totp.md) to
  [LDAP bind](../factors/ldap.md).
