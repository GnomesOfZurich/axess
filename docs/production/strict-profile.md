# The strict security profile

`SecurityProfile::Strict` is a tighter set of settings for a deployment
that holds money or regulated data, applied with one call per
configuration type.

It is opt-in and changes no default. `SecurityProfile::Standard` holds
the defaults as the same set of values, so the two can be compared, and
applying `Standard` to the defaults changes nothing.

## Using it

```rust
use axess::authn::AuthnService;
use axess::bearer::{BearerConfig, BearerIssuerConfig};
use axess::csrf::CsrfConfig;
use axess::device::StepUpPolicy;
use axess::profile::SecurityProfile;
use axess::session::RefreshTokenConfig;
# use axess::testing::{MockFactorStore, MockIdentityStore};
# use std::sync::Arc;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (identity, factors, key) = (MockIdentityStore::new(), MockFactorStore::new(), [1; 32]);
# let idp = axess::local_idp::LocalIdpFixture::new("https://idp.example");
# let (idp_keys, spire_keys) = (Arc::new(idp.jwks().clone()), Arc::new(idp.jwks().clone()));
let mut p = SecurityProfile::Strict.values();
p.device_cookie_max_age = std::time::Duration::from_secs(30 * 24 * 3600); // override one value

let session = p.session_config_builder().cookie_name("app.sid").build();
let refresh = p.refresh_config(RefreshTokenConfig::default());
let step_up = p.step_up_policy(StepUpPolicy::default());
let csrf = p.csrf_config(CsrfConfig::new(key), &["https://app.example"])?;
let bearer = p.bearer_config(BearerConfig::new(vec![
    BearerIssuerConfig::new("https://idp.example", "api", idp_keys).issues_access_tokens(),
    BearerIssuerConfig::new("https://spire.example", "api", spire_keys), // a workload issuer
]));
let authn = p
    .authn_service_builder(AuthnService::builder(identity, factors))
    .try_build()?; // refuses a setting looser than the profile, by name
# assert_eq!(authn.security_profile(), Some(SecurityProfile::Strict));
# assert!(authn.profile_deviations().is_empty());
# assert!(refresh.ttl < RefreshTokenConfig::default().ttl);
# drop((session, step_up, csrf, bearer));
# Ok(())
# }
```

`ProfileValues` holds every setting as a public field: read it, assign to
override, then apply. Each apply method takes the configuration it
adjusts and returns it, so every setting the profile does not name
(peppers, cookie names, keys) stays as the caller set it.
`authn_service_builder` reads the builder's FIDO2 options
(`AuthnServiceBuilder::fido2_options`) and changes only the passkey-change
recency, so an attested ceremony or a shorter ceremony timeout set before
the profile survives.

## Applying it never loosens

Where a method takes a configuration that already holds a value, the
result is the tighter of the two for every setting that has an order. A
value tightened before the profile survives it, and applying a profile
twice is applying it once. "Tighter" per kind of setting:

| Kind of setting | Tighter | Settings |
|---|---|---|
| a lifetime, a window, a clock-skew tolerance | the shorter | `refresh_ttl`, `refresh_reuse_grace`, `device_cookie_max_age`, `device_key_proof_ttl`, `device_key_challenge_ttl`, `jwt_leeway`, `password_reset_ttl`, `max_password_reset_ttl` |
| a limit that may be absent (`None` is no limit) | any limit over none; of two limits the shorter | `refresh_max_lifetime`, `fido2_max_authn_age`, `ws_max_lifetime`, `impersonation_max_authn_age` |
| a count | the smaller | `refresh_max_per_user`, `lockout_max_attempts` (a zero reads as the default of five it stands for) |
| a delay a guesser waits | the longer; a throttle over none | `lockout_throttle_first_delay`, `lockout_throttle_max_delay` |
| a requirement that is on or off | on | `logout_typ_required`, `csrf_origin_check_required`, `refresh_rotation_required` |
| the step-up a device trust level asks for | a list of factors over an empty one; of two lists, the configuration's | `step_up` |
| the Argon2id cost | the larger memory and the larger number of passes of the two, with the builder's own lanes | `argon2_cost` |

Exceptions and details:

- **No order, the profile's value is assigned.** The `typ` of
  `access_token_verifier` and of the bearer issuers `bearer_config` finds
  marked as issuing access tokens: of two types neither is tighter, so
  only the access-token verifier and the marked issuers are retyped. The
  CSRF origin list, which `csrf_config` takes at the call.
- **Password reset.** A builder with no default reset lifetime takes the
  profile's. The result never exceeds the cap in force.
- **Device keys.** Each lifetime is the shorter of the two. The
  acceptance grace stays the configuration's own. Where the profile's
  pair leaves no room for it (`Strict`'s five and ten minutes against a
  grace of five minutes), `DeviceKeyService::new` refuses the result
  rather than lengthen a lifetime.
- **Lockout.** `lockout_policy` keeps the policy's duration, attempt
  window, counter-outage behaviour and throttle key. A policy with no
  throttle gets the profile's, with the default key.
- **Step-up.** `step_up_policy` reads the levels as
  `StepUpPolicy::for_level` does, so an empty `revoked` list, which stands
  for the `unknown` one, stays empty while the `unknown` list asks for
  step-up.
- **Built from nothing.** `session_config_builder`,
  `auth_rate_limit_builder`, `cached_device_store` and `egress_policy`
  have no earlier value and carry the profile's.

## The service holds its profile

`authn_service_builder` also records the profile on the builder, so the
profile becomes a property of the service. The service holds five
settings when it is built:

| `ProfileSetting` | The service is built only when |
|---|---|
| `Argon2Cost` | the cost has at least the profile's memory and passes |
| `MaxPasswordResetTtl` | the cap on reset lifetimes is at most the profile's |
| `PasswordResetTtl` | the default reset lifetime, when there is one, is at most the profile's |
| `ImpersonationMaxAuthnAge` | there is a limit, at most the profile's (when the profile names one) |
| `Fido2MaxAuthnAge` | there is a limit, at most the profile's |

`AuthnServiceBuilder::try_build` checks each against the profile's own
value (`SecurityProfile::Strict.values()`, whatever was assigned on a
`ProfileValues` field since). A looser one is refused with
`AuthnBuildError::BelowProfileFloor`, naming the profile and the setting.
The setter and its order do not matter: a `with_argon2_cost` after the
profile, a `with_fido2_options` that drops the recency, and a field
loosened before applying all meet the same refusal. `build` stops the
process with that message; `validate` checks without building. Two
profiles applied to one builder leave it under the stricter.

The only way below a profile's value is a waiver, per setting:

```rust
use axess::authn::AuthnService;
use axess::federation::fido2::Fido2Options;
use axess::profile::{ProfileSetting, SecurityProfile};
# use axess::profile::AuthnBuildError;
# use axess::testing::{MockFactorStore, MockIdentityStore};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (identity, factors) = (MockIdentityStore::new(), MockFactorStore::new());
# let unwaived = SecurityProfile::Strict
#     .values()
#     .authn_service_builder(AuthnService::builder(identity.clone(), factors.clone()))
#     .with_fido2_options(Fido2Options { max_authn_age: None, ..Fido2Options::default() })
#     .try_build();
# let Err(AuthnBuildError::BelowProfileFloor { setting, .. }) = unwaived else {
#     return Err("a looser setting was accepted without its waiver".into());
# };
# assert_eq!(setting, ProfileSetting::Fido2MaxAuthnAge);
let authn = SecurityProfile::Strict
    .values()
    .authn_service_builder(AuthnService::builder(identity, factors))
    // No recency requirement for passkey changes, and it says so.
    .with_fido2_options(Fido2Options { max_authn_age: None, ..Fido2Options::default() })
    .waive_profile_floor(ProfileSetting::Fido2MaxAuthnAge)
    .try_build()?;

assert_eq!(authn.security_profile(), Some(SecurityProfile::Strict));
assert_eq!(authn.profile_deviations(), [ProfileSetting::Fido2MaxAuthnAge]);
# Ok(())
# }
```

A waived setting below the profile's value is logged once at `warn` when
the service is built, with both values, and listed by
`AuthnService::profile_deviations`. A waiver for a setting that meets the
profile is not listed. A service that reports a profile
(`AuthnService::security_profile`) therefore holds it or lists each
deviation, and a start-up check or health endpoint can read both.

### Held at run time

Three settings live on the lockout policy each tenant's store returns
(`IdentityStore::lockout_policy_for_tenant`), which the builder never
sees. The service holds them on every policy it reads, after clamping it
with `LockoutPolicy::bounded`:

| `ProfileSetting` | The service serves a policy with |
|---|---|
| `LockoutMaxAttempts` | at most the profile's failed attempts before the lockout |
| `LockoutThrottleFirstDelay` | a throttle whose first delay is at least the profile's; a store's `throttle: None` gets the profile's throttle |
| `LockoutThrottleMaxDelay` | a throttle whose largest delay is at least the profile's |

The doubling stops at the largest delay, so a largest delay below the
first also caps the first. Holding the first delay therefore raises the
largest to it, even with `LockoutThrottleMaxDelay` waived.

Each is held at the profile's value, or at a tighter one assigned on the
`ProfileValues` that `authn_service_builder` was called on; a looser one
assigned there does not lower it.

- **A store's value looser than that** is served at the held value, and
  the fault is logged once per service at `error` with the setting, the
  store's value and the value served. A store that loads its policy from
  configuration can apply `lockout_policy` there to keep the log quiet.
- **A waived setting** is left as each store gives it. Which tenants hold
  it looser is unknown at build, so the service lists it as a deviation
  from the start and logs it once at `warn`. Waiving
  `LockoutThrottleFirstDelay` is how a service under a profile keeps a
  store's `LockoutPolicy::without_throttle`.
- **The failure counter** reads the held policy too.
  `IdentityAuthnLog::failed_attempts` and
  `IdentityAuthnLog::record_failed_attempt` receive the policy in force,
  and a store expires failures by its attempt window and limit, not by its
  own policy's. A lockout the service imposes at fewer attempts therefore
  holds for every gate that reads the counter, for the lockout's duration.

A `fido2_max_authn_age` of `None` assigned on the profile's values is not
the opt-out; the named waiver is. It names no limit, leaves the options'
five minutes, and the service is still held to the profile's five
minutes.

Independently of any profile, `try_build` refuses a default reset lifetime
above the cap (`AuthnBuildError::PasswordResetTtlAboveCap`, naming both
settings), since every reset under that default would be refused, and an
OAuth provider without an issuer (`AuthnBuildError::ProviderWithoutIssuer`),
since no login through it could finish.

The remaining settings apply to values the service never sees: the
session layer's configuration, the refresh configuration, the step-up
policy, the CSRF and rate-limit layers, a JWT verifier, the device cookie
and socket options. For those the guarantee is the one in [Applying it
never loosens](#applying-it-never-loosens): the method returns the
tighter value, and what the caller writes on it afterwards is the
caller's.

## What it sets

| Setting | Standard | Strict | Applied to |
|---|---|---|---|
| `session_idle_ttl` | 24 h, sliding | 15 min | `SessionConfig` through `session_config_builder` |
| `session_max_authenticated_age` | 7 days | 8 h | `SessionConfig` through `session_config_builder` |
| `refresh_ttl` | 30 days | 24 h | `RefreshTokenConfig` through `refresh_config` |
| `refresh_max_lifetime` | 90 days | 7 days | `RefreshTokenConfig` through `refresh_config` |
| `refresh_reuse_grace` | 0 | 0 | `RefreshTokenConfig` through `refresh_config` |
| `refresh_max_per_user` | 10 | 5 | `RefreshTokenConfig` through `refresh_config` |
| `refresh_rotation_required` | true | true | `RefreshTokenConfig` through `refresh_config` |
| `lockout_max_attempts` | 5 | 5 | `LockoutPolicy` through `lockout_policy`, and every tenant's policy at run time in a service under the profile |
| `lockout_throttle_first_delay` | 1 s | 2 s | `LockoutPolicy` through `lockout_policy`, and at run time |
| `lockout_throttle_max_delay` | 64 s | 5 min | `LockoutPolicy` through `lockout_policy`, and at run time |
| `step_up` | a possession factor at every trust level | the same | `StepUpPolicy` through `step_up_policy` (`device` feature) |
| `fido2_max_authn_age` | 5 min | 5 min | `Fido2Options` through `fido2_options`, and the service builder, which is held to it; the opt-out is the named waiver |
| `jwt_leeway` | 60 s | 30 s | `JwtVerifier` through `access_token_verifier` or `jwt_leeway_only` |
| `jwt_expected_typ` | none | `at+jwt` | the access-token verifier, through `access_token_verifier` (`JwtVerifier::with_typ`); a verifier of ID, logout or DPoP tokens goes through `jwt_leeway_only` and keeps its own `typ`. The bearer issuers marked with `BearerIssuerConfig::issues_access_tokens`, through `bearer_config` (`BearerConfig::with_access_token_typ`, `bearer` feature), those added to its configuration later through `with_issuer` or `push_issuer` included; a workload issuer is left unmarked and keeps its own `typ`, or none |
| `logout_typ_required` | false | true | `OAuthProviderBuilder` through `oauth_provider` |
| `egress_screened` | true | true | `egress_policy()`, passed to the discovery entry points that take a policy; `false` is the named opt-out |
| `device_cache_ttl` | 60 s | 5 s | `CachedDeviceStore` through `cached_device_store` |
| `device_cookie_max_age` | 400 days | 90 days | `DeviceCookieConfig` through `device_cookie_config` |
| `csrf_origin_check_required` | false | true | `CsrfConfig` through `csrf_config` |
| `ws_max_lifetime` | 24 h | 8 h | `WatchOptions` through `watch_options` |
| `argon2_cost` | 19 MiB, t=2, p=1 | 64 MiB, t=2, p=1 | `AuthnServiceBuilder` through `authn_service_builder` |
| `password_reset_ttl` | none | 30 min | `AuthnServiceBuilder` through `authn_service_builder` |
| `max_password_reset_ttl` | 7 days | 1 h | `AuthnServiceBuilder` through `authn_service_builder` |
| `impersonation_max_authn_age` | none | 15 min | `AuthnServiceBuilder` through `authn_service_builder` |
| `auth_rate_limit_max_requests` per window | 100 per 60 s | 15 per 60 s | `RateLimitConfigBuilder` through `auth_rate_limit_builder` |
| `device_key_proof_ttl` | 10 min | 5 min | `DeviceKeyConfig` through `device_key_config` (`device-keys` feature) |
| `device_key_challenge_ttl` | 20 min | 10 min | `DeviceKeyConfig` through `device_key_config`; the profile never sets the key-binding policy |

## Why each value

- **Idle lifetime 15 min, authenticated cap 8 h.** A session left open on
  a shared machine, or a stolen cookie, is usable while the session
  lives. Fifteen idle minutes is a common audit figure for regulated
  deployments; eight hours is one working day.
- **Refresh 24 h sliding, 7 days absolute.** Every device proves itself
  weekly. The absolute cap must be at least the sliding lifetime, which
  `RefreshTokenConfig::validate` checks.
- **No refresh reuse grace, 5 tokens per user, rotation on.** A grace
  lets a thief who replays just after the victim pass as a parallel
  refresh; with none, any reuse revokes the family. Reuse detection rests
  on rotation. Five live tokens cover a phone, a laptop and a few
  browsers.
- **Five attempts, then a throttle of 2 s doubling to 5 min.** Five
  failed attempts before lockout is the most PSD2's regulatory technical
  standard for strong customer authentication allows, and the library
  default. The throttle slows a guesser before the lock, without changing
  the account's standing. Neither stops a session on a device the account
  has used, so a guesser elsewhere cannot keep its owner out.
  A person who mistypes twice waits six seconds. The service holds these
  on every tenant's policy, because a store builds it from its own rows.
- **Step-up at every trust level.** A trusted device is known by a cookie
  that leaves with a copied browser profile, so a possession factor is
  asked there too, as in the default. Applying the profile restores a
  level a policy emptied.
- **Passkey changes within 5 minutes of authenticating.** Enrolling or
  removing a passkey turns a short foothold into a permanent one. This
  is the default too, and a service under either profile is held to it.
  The opt-out is `max_authn_age: None` on the builder's options plus
  `waive_profile_floor(ProfileSetting::Fido2MaxAuthnAge)`.
- **JWT leeway 30 s.** A token stays valid for the leeway after `exp`.
  Thirty seconds covers clock drift between NTP-synced servers and halves
  the replay window of a stolen bearer token.
- **Access-token `typ` of `at+jwt`.** RFC 9068 types access tokens so an
  ID token, logout token or DPoP proof signed by the same key is not
  accepted as one. Use `jwt_leeway_only` for verifiers of other tokens.
  `bearer_config` requires `at+jwt` only of issuers marked as issuing
  access tokens: a JWT-SVID or Kubernetes service account token carries
  `JWT` or no `typ`, so its issuer stays unmarked.
- **Logout `typ` required.** The default accepts a missing or generic
  `typ` because some providers send one. A deployment whose provider
  sends `logout+jwt` should refuse anything else.
- **Screened egress.** Discovery documents and key sets are fetched from
  URLs a tenant may supply. A screened policy refuses reserved addresses,
  and the egress client never follows a proxy named in the environment.
  This is the default too. A deployment that must reach an internal
  provider names `EgressPolicy::unscreened` in its own code.
- **Device cache 5 s.** With no invalidation bus, a device revoked on one
  process stays usable on others until their cached row expires.
- **Device cookie 90 days.** A trusted browser is recognised this long,
  counted from the day its device was created; a visit does not extend it.
  The standard 400 days is the browser maximum.
- **CSRF origin check required.** The profile adds the
  `Origin`/`Referer` allow-list to the signed token. `csrf_config`
  refuses an empty list, and refuses an entry that is not an origin: one
  with a username or password, a path other than `/`, a query or a
  fragment. So `https://app.example@evil.example`, whose origin is
  `https://evil.example`, cannot pass as the application's own. Case and
  the default port are folded.
- **WebSocket lifetime 8 h.** A socket does not outlive the session cap
  it was upgraded under: a `RevocationAwareSocket` closes at the cap when
  its session has less than the 8 hours left.
- **Argon2id 64 MiB.** The standard cost is the OWASP minimum. A leaked
  hash database is cracked offline at the cost the hashes carry; 64 MiB
  raises it at the price of memory per concurrent login, which the
  service's hashing pool bounds. Hashes made under another cost are
  rehashed at the next successful login.
- **Password reset 30 min, capped at 1 h.** A reset link is a password
  while it lives. The cap makes a lifetime of days fail at build.
- **Impersonation after a recent administrator login.** Otherwise a
  stolen administrator cookie becomes every user's session.
- **Authentication routes 15 per minute.** The generic 100 suits a page;
  a login or reset route wants single digits to low tens. The adopter
  keys the budget per route.

## What the profile leaves to you

- **`SameSite`.** `Strict` is better for a deployment with no OIDC callback,
  and breaks one that has it, since the callback arrives as a cross-site
  top-level navigation. The profile leaves `Lax`; set `Strict` yourself when
  nothing returns from another site.
- **Tighter lifetimes.** The values above are a starting point, not an
  audit position.
- **The lockout's duration, attempt window, counter-outage behaviour and
  throttle key.** A longer lockout stops a guesser longer and also locks
  out the owner longer.
- **A breached-password check, peppers and encryption keys.** These need
  secrets or a data set the library cannot supply. The check is a trait the
  deployment implements (see *Breached passwords* on the
  [Password and TOTP](../factors/password-totp.md) page); each pepper or key
  is set on the component that uses it, such as
  `RefreshTokenConfig::hash_pepper`.
- **DPoP proof replay cache.** A full cache refuses every client. Size it for
  the deployment; the profile names no value for it.

## Where it is tested

The integration tests `security_profile` and `profile_floors` check that
`Standard` equals every default, that `Strict` yields the table above,
that each apply method writes only what it names and never loosens, that
a second application changes nothing, that the service refuses a looser
setting by name and reads back a waiver, and the run-time lockout
holding described above.
