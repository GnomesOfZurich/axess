# Password and TOTP

`axess-factors` ships four factors on by default: `password`, `totp`, `hotp`
and `email_otp`. They need no external IdP, hardware or extra infrastructure,
and no `Cargo.toml` change. Password (Argon2id) and TOTP (RFC 6238) are the
common pairing, and the pattern generalises to every other factor.

## Password (Argon2id)

The password factor verifies a secret against a stored Argon2id hash. Its
cost, set on the service builder, is the main operational lever.

The configuration struct is `PasswordConfig`:

```rust
# use axess::authn::{PasswordRules, ZeroizedString};
pub struct PasswordConfig {
    /// Argon2id PHC hash string, zeroized on drop.
    pub hash: ZeroizedString,
    /// Strength rules applied when setting a new password.
    pub rules: PasswordRules,
    /// Which password this is, kept across a rehash; `None` for a new one.
    pub password_id: Option<String>,
}
# axess_check_book::same_struct!(axess::authn::PasswordConfig => PasswordConfig {
#     hash, rules, password_id,
# });
```

### Hashing and cost

The config holds no Argon2 parameters and no pepper. `generate_password_hash`
and `verify_password` hash with Argon2id under a pinned parameter set (19 MiB
of memory, two passes, one lane: `ARGON2_M_COST_KIB`, `ARGON2_T_COST`,
`ARGON2_P_COST`), with a fresh 16-byte salt per hash, and write the parameters
into the hash in PHC string format (`$argon2id$v=19$m=...`). The parameters
are written out in the crate, so a dependency release cannot change them.

Verification reads the parameters from the stored hash. To raise the cost,
name a higher one with
`AuthnServiceBuilder::with_argon2_cost(Argon2Cost::new(m_cost_kib, t_cost, p_cost)?)`;
each next login rehashes. `Argon2Cost::new` refuses memory below the pinned
19 MiB (`Argon2CostError::BelowFloor`), and a security profile raises the cost
to its own floor (64 MiB under `SecurityProfile::Strict`).

An old hash verifies as long as the service names its parameters
(`AuthnServiceBuilder::with_previous_argon2_costs`, one per generation the
deployment hashed under). To keep a refusal from revealing which cost an
account's hash uses, every refusal on the form spends the same work: one run
at the current cost and one at each earlier cost, each its own executor job.

- An unknown identifier runs them all against dummy hashes.
- A wrong password against a current hash runs its check and a dummy run at
  each earlier cost.
- A wrong password against an earlier hash runs its check and a dummy run at
  every other cost, the current one included.

A dormant account answers in the same work as an unknown identifier. The
earlier costs default to the library's pinned cost whenever the service's cost
differs from it (a security profile included), and to none while it is the
pinned one. Name every generation when hashes came from other costs (the list
replaces the default), or call `without_previous_argon2_costs` when every hash
is current, which brings a refusal back to one run.

### Hashes the service will not check

The service classifies a stored hash before checking a password against it
(`axess_factors::password::classify_password_hash`): made under the current
cost, under a named earlier cost, or neither. Only the first two are verified,
and only an Argon2id hash at version 19 can be either.

A hash under other Argon2id parameters, another algorithm or version (Argon2i,
Argon2d, Argon2id at version 16, an imported bcrypt hash), or a value that
does not parse is never checked. The attempt is answered as for an unknown
identifier, with the same work and `InvalidCredential`; it counts toward
neither the lockout nor the throttle; the failed audit row carries the reason
`password_hash_unusable`; and `FactorMetrics::password_hash_unusable` counts
it. An account whose Argon2id v19 hash uses parameters the service does not
name signs in again once that cost is named (`with_previous_argon2_costs`);
any other account only after a password reset.

### Rehash on login

After a password verifies, the service asks `password_needs_rehash_for`
whether the stored hash differs from the service's cost in algorithm,
version, memory, iterations or parallelism. If so it hashes the password
again (fresh salt from the injected RNG, on the KDF executor) and replaces the
row with a compare-and-swap against the config it checked, so a password
changed in the meantime is never overwritten.

The new config carries the password's identity in `password_id` (for a row
without one, a digest of the hash it replaced). The login flow's credential
epoch covers that identity, not the hash, so every half-finished login of the
user carries on. A new or changed password is written with `password_id:
None`. A hash inherited from a tenant or system scope is left alone. A failure
to hash or store is logged and does not fail the login; the next login tries
again.

The salt comes from the service's `SecureRng`, and every hash and
verification runs on a blocking pool, so a burst of logins does not hold the
async workers. `AuthnServiceBuilder::with_rng` and `with_kdf_executor` set
them. A `KdfExecutor` limits concurrent hashes to the CPU count by default;
`KdfExecutor::inline` runs them on the calling task and counts them, for
deterministic tests.

A pepper is yours to apply before `generate_password_hash`; store the result
in `hash`.

### Hashing a new password

`generate_password_hash` checks nothing and hashes at the pinned cost. For a
password a person has just chosen (signup, enrolment, a change form):

- Inside a service, call `AuthnService::hash_chosen_password(password, &rules)`.
  It runs the rules and the service's breached-password check with the
  service's policy, and hashes at the service's `Argon2Cost` (from
  `with_argon2_cost` or a security profile).
- Outside a service, call `hash_new_password(password, &rules, cost)` with the
  cost the deployment verifies under. It refuses a password over
  `MAX_PASSWORD_BYTES` (`NewPasswordError::TooLong`) or one that fails the
  rules (`NewPasswordError::RulesNotMet`), then hashes at `cost`. It consults
  no breach list; `hash_new_password_checked` does (see *Breached passwords*).

No form omits the cost, so a chosen password is never hashed below the
deployment's cost by oversight. Recovery codes are hashed at the pinned cost:
each is a high-entropy random value, so the hash cost does not protect it.
`PasswordRules::accepts` runs the rules without hashing, for a form that shows
its own message first.

### Strength rules

What `PasswordConfig` does carry is the strength rules:

```rust
pub struct PasswordRules {
    pub min_length: usize,        // default 12
    pub require_uppercase: bool,  // default true
    pub require_lowercase: bool,  // default true
    pub require_digit: bool,      // default true
    pub require_special: bool,    // default false
    pub history_count: usize,     // default 5; 0 turns the reuse check off
    pub breached_check: bool,     // default true; false exempts the tenant
}
# axess_check_book::same_struct!(axess::authn::PasswordRules => PasswordRules {
#     min_length, require_uppercase, require_lowercase, require_digit, require_special,
#     history_count, breached_check,
# });
```

The defaults ask for twelve characters with upper case, lower case and a
digit, so a long passphrase in lower case alone is refused; a deployment that
wants passphrases raises `min_length` and turns the classes off.
`require_special` is off: demanding punctuation is what most reliably produces
`Password1!`.

A refusal is `NewPasswordError::RulesNotMet`, which does not say what the rules
are. The rules do: `PasswordRules` implements `Display`, and the defaults read
"at least 12 characters, with an upper-case letter, a lower-case letter and a
digit". Build the form's hint and its refusal from the tenant's rules, so
neither goes stale when the rules change:

```rust
use axess::authn::IdentityLookup;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let store = axess_check_book::setup::factors::Acme::new().await?.store;
# let tenant = store.default_tenant().await?;
let rules = store.password_rules_for_tenant(&tenant.id).await?;
let hint = format!("The password needs {rules}.");
# assert_eq!(hint, "The password needs at least 12 characters, with an upper-case letter, \
#                   a lower-case letter and a digit.");
# Ok(())
# }
```

`history_count` is the reuse check, on by default at five. A non-zero value
makes the flow call `IdentityPasswordHistory::password_history` and
`record_password_hash`; the trait has no default bodies, so a store that does
not implement it does not compile against the flow. Set it to `12` for a
"cannot reuse the last twelve" rule, or `0` to turn the check off.

Rules resolve per tenant through `IdentityLookup::password_rules_for_tenant`,
which every store implements: answer `PasswordRules::default()`, or a tenant's
own.

The rules have no maximum length. The library caps passwords at
`MAX_PASSWORD_BYTES` (1024 bytes): `PasswordRules::accepts` and
`hash_new_password` refuse a longer one, and `verify_factor` refuses it
without checking the stored hash. Bound the field where the request is
parsed too, so an oversized body never reaches the service.

## Resetting a forgotten password

A reset is two calls on the request's service. The store implements
`IdentityPasswordReset` and `IdentityPasswordHistory` (see
[Password reset](../identity/store.md#password-reset), which also covers the
cooldown and refresh tokens).

```rust
use std::time::Duration;

use axess::authn::{IdentityLookup, NewPasswordError};
# use axess::authn::{TenantId, UserId};
# use axess_check_book::setup::factors::{Acme, Answer, PASSWORD, RequestAuthn, request};
# struct Forgot { identifier: &'static str }
# struct Reset { token: String, password: &'static str }
# fn try_again(message: String) -> Answer<String> { Ok(message) }

// POST /forgot-password
# async fn forgot(authn: &RequestAuthn, form: Forgot) -> Answer<Option<String>> {
let ttl = Duration::from_secs(15 * 60);
if let Some(token) = authn.begin_password_reset(form.identifier, "acme", ttl).await? {
    // Mail a link with the user's id, the tenant's id and the token,
    // off the request path.
#     return Ok(Some(token));
}
// Answer the same page either way.
# Ok(None)
# }

// POST /reset-password
# async fn reset(
#     authn: &RequestAuthn, store: &impl IdentityLookup, tenant_id: TenantId, user_id: UserId,
#     form: Reset,
# ) -> Answer<String> {
let rules = store.password_rules_for_tenant(&tenant_id).await?;
if let Err(refused) = authn.check_chosen_password(form.password, &rules).await {
    return try_again(match refused {
        NewPasswordError::RulesNotMet => format!("The password needs {rules}."),
        other => other.to_string(),
    });
}
let changed = authn
    .complete_password_reset_in_tenant(&user_id, &tenant_id, &form.token, form.password)
    .await?;
# Ok(if changed { "changed" } else { "refused" }.to_owned())
# }
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let Acme { store, alice, clock } = Acme::new().await?;
# let authn = request(&axess::authn::AuthnService::builder_from_backend(store.clone())
#     .with_clock(clock).build());
# assert_eq!(forgot(&authn, Forgot { identifier: "nobody" }).await?, None);
# let mailed = forgot(&authn, Forgot { identifier: "alice" }).await?.ok_or("no token")?;
# let choose = async |token: &str, password| {
#     let form = Reset { token: token.to_owned(), password };
#     reset(&authn, &store, alice.tenant_id, alice.id, form).await
# };
# assert!(choose(&mailed, "short").await?.starts_with("The password needs at least 12"));
# assert_eq!(choose("another-token", "Another5+Sample").await?, "refused");
# assert_eq!(choose(&mailed, PASSWORD).await?, "refused"); // used before
# assert_eq!(choose(&mailed, "Another5+Sample").await?, "changed");
# Ok(())
# }
```

- `begin_password_reset` answers `Ok(None)` for an unknown identifier, an
  account that may not log in, and a request inside the cooldown. It does not
  return the user, so look the user up for the link only after `Some`.
- `complete_password_reset_in_tenant` answers `Ok(false)` for every refusal: a
  bad or expired token, an unknown user, and a password that breaks the rules,
  is breached or was used before. The reason is in the audit row and not in
  the answer, which is why the handler calls `check_chosen_password` first.
  A refused password does not spend the token, so the link still works.
- A completed reset ends every session of the user, clears the failure counter
  and does not sign the person in: send them to the login page. The method is
  unchanged, so an account with TOTP is still asked for its code.
- A store that fails the write of the new password, or does not answer it
  within ten seconds, may have it in force all the same: every session of the
  user ends and the call answers an error. The token is spent, so the person
  asks for a new link if the new password does not sign them in.
  A write that was not answered goes on for five minutes; when the store answers
  in that time, every session of the user ends once more, and the audit row is
  written if the password was.

## Breached passwords

A password that meets every rule can still be `Password1234`, which is in
every breach corpus. The check is a trait, because axess ships no corpus:

```rust
# use std::pin::Pin;
# use axess::BreachCheckError;
pub trait BreachedPasswordCheck: Send + Sync + 'static {
    fn is_breached<'a>(&'a self, password: &'a str)
        -> Pin<Box<dyn Future<Output = Result<bool, BreachCheckError>> + Send + 'a>>;
}
# axess_check_book::same_breached_password_check!(BreachedPasswordCheck);
```

Answer `Ok(true)` for a password the corpus holds, `Ok(false)` for one it
does not, and `Err(BreachCheckError::new(sentence))` when the question could
not be asked (a timeout, a status code). The sentence goes to the operator's
log, never to the user.

Give the check to the service with
`AuthnServiceBuilder::with_breached_password_check(check)`. Every path that
accepts a chosen password then consults it:

- `complete_password_reset` refuses a known password with the audit reason
  `password_breached`. It asks after checking the token and before spending
  it, so an unauthenticated caller cannot make the server call the check, and
  a refused password keeps the link usable.
- Your own signup, change or enrolment form calls
  `AuthnService::check_chosen_password(password, &rules)` before touching the
  account and `AuthnService::hash_chosen_password` when storing the factor.
  Both answer `NewPasswordError::Breached`, whose `Display` is a sentence fit
  for the form. The reset form above calls the first one too, before the
  token is checked, so anyone can have it ask: limit the rate of that route.

The password goes to the check only after the rules pass, so one that fails
them never leaves the host. Without a check nothing is screened, and `build`
logs a warning once.

The check fails closed. When it errs, the password is refused with
`NewPasswordError::BreachCheckUnavailable` (the reset audits
`breach_check_unavailable`). To accept unscreened passwords during an outage
instead, call `allow_unchecked_when_breach_check_unavailable()` on the
builder; each such acceptance is logged at `warn` with the check's sentence.
Outside a service, `hash_new_password_checked(password, &rules, cost, check, policy)`
is `hash_new_password` with the check in front, and its
`BreachCheckUnavailable` argument makes the same choice.

A tenant is screened unless its `PasswordRules::breached_check` is `false`.
The default is `true`, and a stored row without the field reads as `true`, so
a tenant is exempted only on purpose.

### A range lookup adapter

Large corpora are queried with the k-anonymity range protocol: the client
sends the first five upper-case hex digits of the password's SHA-1 digest, the
service answers every digest suffix in that range with its count, and the
client looks for its own suffix. SHA-1 is the protocol's identifier, not a
protection; only a 20-bit prefix leaves the host. `axess-factors` ships the
two pure halves, `range_prefix(password) -> (prefix, suffix)` and
`count_in_range(&body, &suffix) -> Option<u64>`, and no HTTP client, so an
adapter is the HTTP call alone:

```rust
use std::pin::Pin;

use axess::{BreachCheckError, BreachedPasswordCheck, count_in_range, range_prefix};

struct RangeLookup { http: reqwest::Client, base: String }

impl BreachedPasswordCheck for RangeLookup {
    fn is_breached<'a>(&'a self, password: &'a str)
        -> Pin<Box<dyn Future<Output = Result<bool, BreachCheckError>> + Send + 'a>>
    {
        let (prefix, suffix) = range_prefix(password);
        Box::pin(async move {
            let body = self.http.get(format!("{}/range/{prefix}", self.base))
                .send().await.and_then(|r| r.error_for_status())
                .map_err(|e| BreachCheckError::new(e.to_string()))?
                .text().await.map_err(|e| BreachCheckError::new(e.to_string()))?;
            Ok(count_in_range(&body, &suffix).is_some_and(|n| n > 0))
        })
    }
}
# use axess::NewPasswordError;
# use axess_check_book::setup::factors::{Acme, breach_corpus};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# axess::tls::install_default_provider()?;
# let base = breach_corpus("Password1234", "Another5+Sample").await?;
# let rules = axess::authn::PasswordRules::default();
# let check = RangeLookup { http: reqwest::Client::new(), base };
# let authn = Acme::new().await?.service().with_breached_password_check(check).build();
# let known = authn.check_chosen_password("Password1234", &rules).await;
# assert_eq!(known, Err(NewPasswordError::Breached));
# assert_eq!(authn.check_chosen_password("Another5+Sample", &rules).await, Ok(()));
# let check = RangeLookup { http: reqwest::Client::new(), base: "http://127.0.0.1:1".into() };
# let authn = Acme::new().await?.service().with_breached_password_check(check).build();
# let unasked = authn.check_chosen_password("Another5+Sample", &rules).await;
# assert_eq!(unasked, Err(NewPasswordError::BreachCheckUnavailable));
# Ok(())
# }
```

`count_in_range` answers `None` when the suffix is absent, and `Some(0)` for
the padding rows of a padded answer, so test `n > 0`.

`BreachedPasswordList::new([..])` is a fixed deny-list, compared exactly: the
passwords a deployment knows to refuse (the most common ones, its own product
names). It is a floor under the range lookup, not a substitute. The SQLite
example screens with a list of six and shows the refusal on its signup page.
`BreachCheckOutage`, under the `testing` feature, is a check that never
answers, for testing behaviour during an outage.

## TOTP (RFC 6238)

The TOTP factor verifies a six-digit code derived from a shared secret and the
current time step. The secret is twenty random bytes, generated at enrolment
and stored with the user's other factor configurations.

The configuration struct is `TotpConfig`:

```rust
# use std::time::Duration;
# use axess::authn::{FactorSecret, OtpAlgorithm};
pub struct TotpConfig {
    pub secret: FactorSecret,        // Plain (base32 text) or Sealed
    pub digits: u8,                  // default 6
    pub period: Duration,            // default 30 s; stored as period_secs
    pub algorithm: OtpAlgorithm,     // Sha1 | Sha256 | Sha512, default Sha1
    pub past_window: u32,            // default 1
    pub future_window: u32,          // default 1
    pub last_step: Option<u64>,      // last validated counter; blocks replay
}
# axess_check_book::same_struct!(axess::authn::TotpConfig => TotpConfig {
#     secret, digits, period, algorithm, past_window, future_window, last_step,
# });
```

- `secret` is a `FactorSecret`. Plain, it holds the base32 text of twenty
  random bytes (`generate_totp_secret` draws them from a `SecureRng`),
  zeroized on drop; the same text goes into the provisioning URI for a QR
  code or manual entry. Sealed, it holds that text encrypted (see *Where the
  OTP secret sits*).
- `digits` is six, as every TOTP app in wide use expects. RFC 6238 allows up
  to eight.
- `period` is how long each code is valid, a whole number of seconds
  (`verify_totp` refuses a fraction or zero). Thirty seconds is the RFC
  default and what every app expects. A longer period helps slow typists and
  keeps an intercepted code valid longer.
- `algorithm` is `Sha1`, `Sha256` or `Sha512`. SHA-1 is the RFC default and
  the only one guaranteed to interoperate; most apps handle SHA-256, few
  SHA-512. Stay on SHA-1 unless you control the app.
- `past_window` and `future_window` count the adjacent steps accepted on each
  side, for a client clock behind or ahead of the server. Both default to 1,
  since phone clocks run ahead as often as behind; at a 30-second period that
  accepts 90 seconds in total. A wider window lets more intercepted or guessed
  codes through. A window above two steps is clamped to two and logged at
  `warn`.

### Replay

`last_step` records the counter of the last accepted code, so a code that
worked cannot be used again. That makes `TotpConfig` mutable state: your
factor store must persist the updated value after a successful verification,
or an intercepted code stays usable for the rest of its window.

The write is `FactorStore::compare_and_save_factor`: replace the row only if
it is still what this request loaded. Two requests with one code both verify
against the same stored step, and the swap lets one through; the loser is
answered `Ok(false)`, which the service reads as a replay. The same swap spends
an HOTP counter and a recovery code.

Two store designs break it. A read followed by a separate write lets both
requests through. A transaction that takes its write lock late (a deferred
transaction in SQLite) answers the loser with a lock error, which the service
turns into a failed login instead of a replay. Make it one guarded `UPDATE`,
as the `sqlite` example does, and run
`axess::testing::store_contract::assert_compare_and_save_factor_contract`
against the store in its tests, on a multi-thread runtime and opened as in
production (same file, journal mode and pool size; a one-connection pool
cannot race itself). The check races sixteen swaps on one stored value for
each of a TOTP step, an HOTP counter with its attempt count, and a recovery
code's spent mark, and fails a store that answers more than one `true` or any
error.

## Composing password and TOTP

A method that combines password and TOTP is two `FactorStep`s:

```rust
use axess::authn::{AuthMethod, FactorKind, FactorOutcome, FactorStep, FactorStore, LoginOutcome};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = axess_check_book::setup::factors::Acme::new().await?;
# let (store, scope) = (&acme.store, acme.scope());
# let password = axess::authn::FactorCredential::Password("Sample2+Sample".into());
# let code = acme.enrol_totp().await?;
# let authn = axess_check_book::setup::factors::request(&acme.service().build());
# let session = axess::testing::test_session();
let password_plus_totp = AuthMethod {
    name: "password-then-totp".into(),
    steps: vec![
        FactorStep::Required(FactorKind::Password),
        FactorStep::Required(FactorKind::Totp),
    ],
    scope: scope.clone(),
};
store.save_method(&scope, password_plus_totp).await?;

let begun = authn.begin_login("alice", "acme", &session).await?;
assert!(matches!(begun, LoginOutcome::FactorRequired(FactorKind::Password)));
let next = authn.verify_factor(&password, &session).await?;
assert!(matches!(next, FactorOutcome::FactorRequired(FactorKind::Totp)));
let done = authn.verify_factor(&code, &session).await?;
assert!(matches!(done, FactorOutcome::Authenticated));
# assert!(session.is_authenticated().await);
# Ok(())
# }
```

The method is stored at tenant or user scope (see *Scope hierarchy*). At
`begin_login` the resolver loads it, and the session moves to
`Authenticating` with `remaining = [Password, Totp]`. The login page shows the
prompt for `remaining[0]` and submits each credential with `verify_factor`.
After the password it answers `FactorOutcome::FactorRequired(FactorKind::Totp)`;
after a right TOTP code, `FactorOutcome::Authenticated`, and the session is
`Authenticated`.

To offer a choice of second factor:

```rust
use axess::authn::{AuthMethod, FactorKind, FactorStep};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = axess_check_book::setup::factors::Acme::new().await?;
# let scope = acme.scope();
let password_plus_2fa_choice = AuthMethod {
    name: "password-then-2fa-choice".into(),
    steps: vec![
        FactorStep::Required(FactorKind::Password),
        FactorStep::AnyOf(vec![
            FactorKind::Totp,
            FactorKind::Fido2,
            FactorKind::EmailOtp,
        ]),
    ],
    scope,
};
# let (code, session) = (acme.enrol_totp().await?, axess::testing::test_session());
# acme.sign_in(password_plus_2fa_choice, &code, &session).await?;
# assert!(session.is_authenticated().await);
# Ok(())
# }
```

After the password the page shows the three options, and the application
calls `verify_factor` with the credential the user chose.

A form that posts the identifier and the password together calls
`login_with_password(identifier, tenant, password, &session)`, which makes both
calls and answers an unknown account, a locked one and a wrong password alike.
It answers a throttled guess as `FactorOutcome::InvalidCredential` too, because
only an account that exists can be throttled. The throttle is on by default
(see [Throttled](../authentication/factors.md#throttled)), so the right
password within a second of a wrong one is refused as wrong. A test on a
`MockClock` moves it past the delay (`advance_secs(1)`) between the two.

## TOTP enrolment

Enrolment is its own ceremony, for a user who is already authenticated (often
right after signup):

1. Generate a secret through `SecureRng` and serialise it as base32 and as an
   `otpauth://totp/<issuer>:<account>?secret=<base32>&issuer=<issuer>` URI.
2. Show the URI as a QR code, with the base32 text for manual entry.
3. Hold the secret outside the `FactorStore` until the user enters a code, in
   the session's `custom` field for example, where it is as private as the
   session store. Login and step-up take a factor of the user that the
   `FactorStore` returns as set up, so an authenticator nobody has confirmed
   would be accepted.
4. Verify the code with the same algorithm login uses. Store the secret under
   the user's scope only on success, so a mistyped code or a scan into the
   wrong app leaves no factor the user cannot use.
5. Mint recovery codes (next section) and offer them beside TOTP in the
   method's second step, so a lost device does not lock the user out.

The two handlers call:

```rust
use std::time::Duration;

use axess::authn::{
    AuthMethod, AuthnScope, FactorConfig, FactorKind, FactorStep, FactorStore, TotpConfig,
    ZeroizedString,
};
# use axess::{AuthSession, Clock, InMemoryBackend};
# use axess::authn::{FactorCredential, FactorOutcome, FactorSecretCipher, IdentityLookup};
# use axess::testing::AuthSessionTestExt;
# use axess_check_book::setup::factors::{Acme, Answer, PASSWORD, app_code, random_key, request};
# struct Form { code: String }
# fn start_again<T>() -> Answer<T> { Err("start again".into()) }
# fn wrong_code<T>() -> Answer<T> { Err("wrong code".into()) }
# fn already_enrolled<T>() -> Answer<T> { Err("already enrolled".into()) }
# fn not_as_an_administrator<T>() -> Answer<T> { Err("impersonated".into()) }

// Steps 1 to 3: the page.
# async fn show_secret(session: &AuthSession, account: &str) -> Answer<String> {
if session.impersonator().await.is_some() {
    return not_as_an_administrator();
}
let secret = axess::generate_totp_secret(&axess::SystemRng);
if !session.set_custom("pending_totp", secret.clone().into()).await {
    return start_again(); // more than the session can hold: not kept
}
let uri = axess::build_totp_uri(account, "Acme", &secret, 6, Duration::from_secs(30))
    .ok_or("not a configuration an app takes")?;
# Ok(uri)
# }

// Steps 4 and 5: the form.
# async fn enrol(
#     session: &AuthSession, form: Form, clock: &impl Clock, store: &InMemoryBackend,
#     cipher: &FactorSecretCipher,
# ) -> Answer<Vec<ZeroizedString>> {
# let (Some(user_id), Some(tenant_id)) = (session.user_id().await, session.tenant_id().await)
# else { return Err("not signed in".into()) };
if session.impersonator().await.is_some() {
    return not_as_an_administrator();
}
let pending = session.get_custom("pending_totp").await;
let Some(secret) = pending.as_ref().and_then(|value| value.as_str()) else {
    return start_again();
};
let Some(step) = axess::verify_totp(
    secret,
    &form.code,
    clock.now(),
    axess::TotpVerifyParams::default(),
) else {
    return wrong_code();
};
let scope = AuthnScope::User { tenant_id, user_id };
let totp = FactorConfig::Totp(TotpConfig {
    secret: ZeroizedString::new(secret).into(),
    last_step: Some(step), // the enrolment code cannot sign in as well
    ..TotpConfig::default()
});
let totp = cipher.seal_config(totp, &scope)?; // with a `FactorSecretCipher`
if !store.insert_factor_if_absent(&scope, totp).await? {
    return already_enrolled();
}
let codes = axess::generate_recovery_codes(&axess::SystemRng, axess::RECOVERY_CODE_COUNT);
store.save_factor(&scope, FactorConfig::RecoveryCodes(codes.config)).await?;
store
    .save_method(
        &scope,
        AuthMethod {
            name: "password+totp".into(),
            steps: vec![
                FactorStep::Required(FactorKind::Password),
                FactorStep::AnyOf(vec![FactorKind::Totp, FactorKind::RecoveryCode]),
            ],
            scope: scope.clone(),
        },
    )
    .await?;
store.remove_method(&scope, "password").await?; // the user's method until now
session.remove_custom("pending_totp").await;
session.regenerate().await;
// Show `codes.display` once.
# Ok(codes.display)
# }
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = Acme::new().await?;
# let method = AuthMethod::sequential("password", vec![FactorKind::Password], acme.scope());
# acme.store.save_method(&acme.scope(), method).await?;
# let cipher = std::sync::Arc::new(FactorSecretCipher::try_new(random_key())?);
# let authn = request(&acme.service().with_factor_secret_cipher(cipher.clone()).build());
# let session = axess::testing::test_session();
# authn.login_with_password("alice", "acme", PASSWORD, &session).await?;
# assert!(session.is_authenticated().await);
# let uri = show_secret(&session, "alice").await?;
# let secret = uri.split("secret=").nth(1).and_then(|rest| rest.split('&').next());
# let code = app_code(secret.ok_or("no secret in the URI")?, &acme.clock)?;
# let submit = async |code: &str| {
#     enrol(&session, Form { code: code.into() }, &acme.clock, &acme.store, &cipher).await
# };
# assert!(submit("no code").await.is_err());
# assert_eq!(submit(&code).await?.len(), 10);
# // The next login asks for a code, and not for the one of the enrolment.
# let next = axess::testing::test_session();
# let after = authn.login_with_password("alice", "acme", PASSWORD, &next).await?;
# assert!(matches!(after, FactorOutcome::FactorRequired(FactorKind::Totp)));
# let used = authn.verify_factor(&FactorCredential::OtpCode(code.clone().into()), &next).await?;
# assert!(matches!(used, FactorOutcome::InvalidCredential));
# // An administrator who acts as alice is refused by both handlers.
# let alice = acme.store.get_user(&session.user_id().await.ok_or("alice")?).await?.ok_or("alice")?;
# let staff = acme.store.clone().with_user_password("admin", "acme", PASSWORD);
# let admin = staff.find_user("admin", &alice.tenant_id).await?.ok_or("the administrator")?;
# let acting = axess::testing::test_session();
# acting.set_authenticated(admin.id, admin.tenant_id, acme.clock.now()).await;
# authn.begin_impersonation(&admin, &alice, &acting).await?;
# assert_eq!(show_secret(&acting, "alice").await.err().ok_or("shown")?.to_string(), "impersonated");
# let form = Form { code };
# let refused = enrol(&acting, form, &acme.clock, &acme.store, &cipher).await;
# assert_eq!(refused.err().ok_or("enrolled")?.to_string(), "impersonated");
# Ok(())
# }
```

- **The method is what asks for the code.** A stored secret alone changes no
  login, though a step-up accepts it: until the user's method names
  `FactorKind::Totp`, the password is enough. A login takes the user's first method, so remove the password-only
  one they had at their own scope, here `password`: beside the new one it
  would still sign them in without a code. A method of the tenant comes after
  the user's own and can stay.
- **An administrator who acts as the user is refused.** The authenticator
  they enrol is one the user never saw, and it outlives the impersonation. The
  library refuses such a session a passkey enrolment and a refresh token by
  itself (`AuthnError::Impersonated`). It has no call for a TOTP enrolment, so
  both handlers ask `session.impersonator()`. Ask it before every other change
  of a factor that you write yourself: a new set of recovery codes, a new
  password, the removal of an authenticator.
  `with_impersonated_credential_changes_allowed` does not reach your handlers.
- Ask for the current password with the form, or for a step-up before step 1:
  a session left open must not add a factor.
- `build_totp_uri` answers `None` for a configuration it cannot write: digits
  outside 6 to 8, or a period under five seconds or not of whole seconds.
- The writes are separate store calls. In a store of your own make them
  one transaction, as `enrol_totp` in the `sqlite` example does. A failure
  between them leaves an authenticator that no login asks for, and the next
  try is told that one is enrolled.

Between the page and the form the user has no authenticator, and a step-up
that asks for its code is refused. It is accepted once the form has confirmed
and stored it:

```rust
use axess::authn::{AuthnError, FactorKind};
# use axess::authn::FactorOutcome;
# use axess_check_book::setup::factors::{Acme, PASSWORD, request};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = Acme::new().await?;
# let (authn, session) = (request(&acme.service().build()), axess::testing::test_session());
# authn.login_with_password("alice", "acme", PASSWORD, &session).await?;

// Begun: the page has shown the secret, and no code was typed.
let secret = axess::generate_totp_secret(&axess::SystemRng);
assert!(session.set_custom("pending_totp", secret.into()).await);
let unfinished = authn.begin_step_up(&session, vec![FactorKind::Totp]).await;
assert!(matches!(unfinished, Err(AuthnError::NoFlow)));

// Confirmed: the form has checked a code and stored the factor.
# let code = acme.enrol_totp().await?;
let asked = authn.begin_step_up(&session, vec![FactorKind::Totp]).await?;
assert_eq!(asked, FactorKind::Totp);
# assert!(matches!(authn.verify_factor(&code, &session).await?, FactorOutcome::Authenticated));
# Ok(())
# }
```

Do not keep the unfinished setup in the factor table, not even in a row the
reads leave out: `insert_factor_if_absent` would meet that row and answer that
an authenticator is enrolled.

## Recovery codes

A recovery code is a one-time credential that stands in for the second
factor. `axess::generate_recovery_codes` (from `axess-factors`) mints a set
through the injected `SecureRng`: ten codes of ten characters from a 32-symbol
alphabet without `0`, `O`, `1` and `I`, 50 bits per code. It returns the codes
in display form (`ABCDE-FGHJK`), for the user to see once, and a
`RecoveryCodesConfig` holding only their Argon2id hashes. Persist the config
as the user's `FactorConfig::RecoveryCodes`; never store or log the display
form.

### Peppered codes

Checking an Argon2id set costs up to ten Argon2id runs, done as one blocking
job. `generate_recovery_codes_peppered` stores each code as an HMAC-SHA256
under a server-side `RecoveryCodePepper` instead (`hmac-sha256:` and 64 hex
digits); checking a whole set takes microseconds. Give the service the same
pepper with `AuthnServiceBuilder::with_recovery_code_pepper`.

A 50-bit code does not survive an offline search against a fast hash, so the
keyed form is only as strong as the pepper's separation from the database:
keep at least 32 random bytes in your secret store, never beside the rows. A
keyed row never verifies on a service without a pepper. Rows without the
`hmac-sha256:` prefix verify as Argon2id, and one set may mix both forms.

To rotate the pepper, give the new one to `with_recovery_code_pepper` and the
retired one to `with_previous_recovery_code_pepper`. A keyed row cannot be
re-keyed without its plaintext, so a set under the old pepper verifies under
the previous one and still logs the user in. The match sets
`RecoveryCodesConfig::under_previous_pepper`, logs a warning and fires
`FactorMetrics::recovery_codes_under_previous_pepper`: the cue to have the user
generate a new set. Drop the previous pepper once no set uses it; those sets
then fail closed.

### Offering and spending codes

Offer the codes beside the factor they back up, in one step:

```rust
use axess::authn::{AuthMethod, FactorKind, FactorStep};
# use axess::authn::{FactorConfig, FactorCredential, FactorOutcome, FactorStore};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = axess_check_book::setup::factors::Acme::new().await?;
# let scope = acme.scope();
let method = AuthMethod {
    name: "password+totp".into(),
    steps: vec![
        FactorStep::Required(FactorKind::Password),
        FactorStep::AnyOf(vec![FactorKind::Totp, FactorKind::RecoveryCode]),
    ],
    scope,
};
# acme.enrol_totp().await?;
# let codes = axess::generate_recovery_codes(&axess::SystemRng, axess::RECOVERY_CODE_COUNT);
# acme.store.save_factor(&acme.scope(), FactorConfig::RecoveryCodes(codes.config)).await?;
# let code = FactorCredential::RecoveryCode(codes.display[0].to_lowercase().replace('-', "").into());
# let (first, second) = (axess::testing::test_session(), axess::testing::test_session());
# acme.sign_in(method.clone(), &code, &first).await?;
# assert!(first.is_authenticated().await);
# let spent = acme.sign_in(method, &code, &second).await?;
# assert!(matches!(spent, FactorOutcome::InvalidCredential));
# Ok(())
# }
```

After the password, `verify_factor` reports `FactorRequired(Totp)`, the
step's first choice, so the TOTP prompt is unchanged and the UI can add "use
a recovery code instead". The credential the UI submits is the choice:
`FactorCredential::OtpCode` is verified as TOTP, `FactorCredential::RecoveryCode`
as a recovery code (with or without the dash, any case). A step that does not
offer `RecoveryCode` refuses a recovery code like a wrong TOTP code.

A matched code is spent: verification returns the set with the code marked
used, and the pipeline saves it with the factor store's compare-and-swap, so
two logins racing on one code cannot both complete. A wrong code counts toward
the lockout like any failed factor. The audit trail records the completed
factors as `[Password, RecoveryCode]`, so a login that skipped TOTP is
visible.

Regenerating replaces the set. Require a fresh authentication first, so a
hijacked session cannot mint codes only the attacker has seen, and tell the
user. `RecoveryCodesConfig::remaining` gives the count of unspent codes for a
settings page.

The `sqlite` example issues codes at TOTP enrolment, offers them on its TOTP
page, and tests the flow through the router: enrol, sign in with a code, see
the same code refused.

## HOTP

HOTP is the counter-based variant of TOTP: the code comes from a counter that
advances on each successful verification, not from the time. It suits
hardware tokens without a clock. The configuration mirrors `TotpConfig`, with
a counter instead of a period.

Guesses are throttled per counter, as RFC 4226 §7.3 asks: `max_attempts`
wrong codes (default five) lock the factor for a minute, each consecutive lock
doubles that up to an hour, and a successful code clears the lock. The counter
never moves on a failure, so the token stays in sync, and its next code
verifies once the lock has run out.

A stored row can hold anything, so its values are bounded. `max_attempts`
reads as at most ten (RFC 4226 §7.4), and zero reads as five.
`lookahead_window` may be at most `axess_factors::MAX_HOTP_LOOKAHEAD` (100)
steps; above that the factor verifies nothing until the row is corrected,
since every step is one more code a guess can match and one more HMAC per
verify.

## Email OTP

The email OTP factor verifies a code delivered out of band, typically by
email. The application sends the email; axess issues and verifies the code.
The configuration holds:

- `code_length`, 4 to 8 digits (default eight);
- `ttl`, a `Duration`, stored as `ttl_secs`: five minutes by default, a whole
  number of seconds from `MIN_EMAIL_OTP_TTL` (60 s) to `MAX_EMAIL_OTP_TTL`
  (1800 s). Outside that range, or with a fraction of a second,
  `prepare_factor` refuses to issue a code;
- `max_attempts`, the wrong codes allowed before the code is revoked: five
  by default, at most ten.

*Audit events* covers the events of issuance and verification.

## Threat model

Password plus TOTP holds when either credential leaks alone: the password
does not complete a login without the code, nor the secret without the
password. That covers credential stuffing too: credentials leaked from another
service rarely come with the user's TOTP secret.

It falls to real-time phishing: a fake page takes the password and the code,
forwards both to the real server and keeps the session. FIDO2 (see *FIDO2 and
WebAuthn passkeys*) defends against this, because WebAuthn binds the
authentication to the origin. Where real-time phishing is a credible threat
(financial services, healthcare, regulated data), offer FIDO2 as the second
factor and keep TOTP as a fallback for users without a passkey.

## Where the OTP secret sits

Whoever reads a TOTP or HOTP secret can generate valid codes for that user. In
memory axess keeps it in a `ZeroizedString`, which wipes on drop and prints as
`***` in `Debug`. At rest it is what your `FactorStore` writes: plaintext unless
you seal it.

`TotpConfig::secret` and `HotpConfig::secret` are a `FactorSecret`: either
`Plain`, the base32 text, or `Sealed`, a `SealedFactorSecret` holding the same
text encrypted with AES-256-GCM. A `FactorSecretCipher` makes the second from
the first and opens it again. The sealed form is bound to the row it belongs
to (the tenant, the user and the factor are the authenticated additional data),
so a secret copied from one user's row to another's, or from the TOTP row to
the HOTP row, does not open.

### Turning it on

Build a cipher from a 32-byte random key and give it to the service:

```rust
use axess::authn::{AuthnService, FactorSecretCipher};
use axess::session::LegacyBlobs;
use std::sync::Arc;

# use axess::Clock;
# use axess::authn::{AuthMethod, FactorConfig, FactorKind, FactorStore};
# use axess_check_book::setup::factors::{Acme, PASSWORD, random_key, request};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = Acme::new().await?;
# let code = acme.enrol_totp().await?;
# let (key, old_key) = (random_key(), random_key());
# let cutoff = acme.clock.now().checked_add(axess::SignedDuration::days(30)).ok_or("range")?;
# let (identity, factors) = (acme.store.clone(), acme.store.clone());
let cipher = Arc::new(
    FactorSecretCipher::try_new(key)?          // `new` panics on, `try_new` returns an error for, an all-zero or repeated-byte key
        .with_previous_key(old_key)            // only while rotating
        .with_plain_secrets(LegacyBlobs::AcceptUntil(cutoff))
#         .with_clock(Arc::new(acme.clock.clone())),
);
let authn = AuthnService::builder(identity, factors)
    .with_factor_secret_cipher(cipher.clone())
#     .with_clock(acme.clock.clone())
    .build();
# // A login that verifies the plain row's code seals it.
# let method = vec![FactorKind::Password, FactorKind::Totp];
# let method = AuthMethod::sequential("password+totp", method, acme.scope());
# acme.store.save_method(&acme.scope(), method).await?;
# let (authn, session) = (request(&authn), axess::testing::test_session());
# authn.login_with_password("alice", "acme", PASSWORD, &session).await?;
# authn.verify_factor(&code, &session).await?;
# assert!(session.is_authenticated().await);
# let stored = acme.store.load_factor(&acme.scope(), FactorKind::Totp).await?;
# assert!(matches!(stored, Some(FactorConfig::Totp(totp)) if totp.secret.is_sealed()));
# Ok(())
# }
```

The service then opens a sealed secret to check a code and writes the row back
sealed. The `FactorStore` needs no change: a sealed secret is part of the
serialised `FactorConfig`. Seal new enrolments with the same cipher before
saving:

```rust
use axess::authn::{FactorConfig, FactorStore};

# use axess::authn::{FactorKind, FactorSecretCipher, TotpConfig, ZeroizedString};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = axess_check_book::setup::factors::Acme::new().await?;
# let (factors, scope) = (&acme.store, acme.scope());
# let cipher = FactorSecretCipher::try_new(axess_check_book::setup::factors::random_key())?;
# let secret = ZeroizedString::new(axess::generate_totp_secret(&axess::SystemRng)).into();
# let totp = TotpConfig { secret, ..TotpConfig::default() };
let config = cipher.seal_config(FactorConfig::Totp(totp), &scope)?;
factors.save_factor(&scope, config).await?;
# let stored = factors.load_factor(&scope, FactorKind::Totp).await?;
# assert!(matches!(stored, Some(FactorConfig::Totp(totp)) if totp.secret.is_sealed()));
# Ok(())
# }
```

`scope` is the scope the row is saved at. A secret that sits in a tenant-scope
template is sealed for that tenant scope; the first time a user verifies a code
against it, the user's own row is written with the secret sealed for that user.

Without a cipher the service refuses to write a secret: the login that would
store a one-time-code seed fails, naming `allow_plaintext_factor_secrets`, the
opt-out for development and tests. A sealed secret read by a service with no
cipher fails the login with an internal error that says so.

### Moving rows that are already plain

Rows written before the cipher was configured hold plain secrets. Whether they
are read is the plain-secret policy, the `LegacyBlobs` the session crypto uses:

- `Reject`, the default once a cipher is configured, refuses a plain secret.
  The login fails with an internal error naming the cause, and the row is left
  alone. Do not leave the default on while plain rows exist.
- `AcceptUntil(instant)` reads a plain secret until the instant, checked on the
  cipher's clock. A plain secret that verifies a code is sealed and saved in
  that login, so the migration costs each user one login inside the window.
  Pick an instant that outlasts the users you want to keep without a reset.
- `Accept` reads plain secrets with no end date. Prefer `AcceptUntil`.

You can also seal ahead of the window: load each row, pass it through
`seal_config` with the row's scope, and save it.

### Rotating the key

Add the old key as the previous key and deploy. A secret sealed under it is
read, and the login that verifies it seals it again under the current key.
Drop the previous key once no row names it: each sealed secret carries its
key's id, a short fingerprint that is not secret.

Each seal draws a random nonce. A secret is sealed at enrolment and again only
when a rotation or the plain-secret window moves it, not per login, so the
count under one key stays far below the bound for random 96-bit nonces.

Keep the key in a secrets manager, apart from the database, and treat the
factor table as credential material in access control, audit and retention.
Recovery codes are stored as one-way hashes or HMACs, so a dump of them alone
does not let an attacker use them.

## Troubleshooting

| Symptom | Usually | What to do |
|---|---|---|
| TOTP fails for every user | Clock skew between server and app beyond one 30-second step | Fix NTP on the server; the verifier logs no offset, so compare both clocks with a reference |
| TOTP fails for some users | Their app defaults to SHA-256 while the server uses SHA-1 | Put `algorithm=SHA1` in the QR code URI, or move the server to SHA-256 and re-enrol |
| Password verification is slow under load | The Argon2id cost is too high for the server at that concurrency. The default `KdfExecutor` runs one hash per CPU and lets sixteen jobs per CPU wait; beyond that a login is answered `AuthnError::Busy` (`503` with `Retry-After`) | Add CPU, or lower the cost with `with_argon2_cost`: not below the pinned 19 MiB, nor below a profile's floor (64 MiB under `SecurityProfile::Strict`) unless waived with `waive_profile_floor(ProfileSetting::Argon2Cost)` |
| Hashing is fast but some logins take seconds | The factor store, the session store or an outbound call in the handler | Inspect the trace |

## Further reading

*Factors and methods* covers the composition this chapter uses. *FIDO2 and
WebAuthn passkeys* covers the phishing-resistant second factor. *Identity
store implementation* covers how the password hash and TOTP secret are
stored with the user. *Audit events* covers the events of the password and
TOTP flow.
