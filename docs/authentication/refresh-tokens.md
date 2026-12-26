# Refresh tokens and session continuity

A refresh token is a long-lived credential that only mints new sessions.
With it, the session cookie can be short-lived: a stolen cookie is valid
for an hour, not a month. With rotation on (the default) the token is
replaced on every use, and a token used twice reveals the theft.

The code is in
[`axess-core/src/session/refresh.rs`](https://github.com/GnomesOfZurich/axess/blob/main/axess-core/src/session/refresh.rs).

## The stored row

```rust
# use axess::authn::{DeviceId, TenantId, UserId};
# use axess::session::{RefreshTokenId, RevocationReason, TokenFamilyId};
# use axess::{Timestamp, Until};
pub struct RefreshToken {
    pub id: RefreshTokenId,
    pub user_id: UserId,
    pub tenant_id: TenantId,
    pub token_hash: String,
    pub issued_at: Timestamp,
    pub expires_at: Until,
    pub revoked: bool,
    pub device_info: Option<String>,
    pub family_id: Option<TokenFamilyId>,
    pub device_id: Option<DeviceId>,
    pub authn_time: Option<Timestamp>,
    pub revoked_reason: Option<RevocationReason>,
    pub revoked_at: Option<Timestamp>,
    pub tenant_provider: Option<String>,
}
# axess_check_book::same_struct!(axess::session::RefreshToken => RefreshToken {
#     id, user_id, tenant_id, token_hash, issued_at, expires_at, revoked, device_info,
#     family_id, device_id, authn_time, revoked_reason, revoked_at, tenant_provider,
# });
```

- **Times.** `expires_at` is an `Until`: `Until::Forever` when `ttl` runs
  past the range of a reading. A store writes `Until::Forever` as
  `Until::to_timestamp` gives it (`+262142-12-31T23:59:59.999999999Z`) and
  reads it with `Until::from_timestamp`.
- **`authn_time`** is when the login the token descends from completed.
  Rotation moves `issued_at` forward and copies `authn_time` from parent to
  child; a store must persist it. A refreshed session takes `authn_time`
  (or `issued_at` when it is `None`) as its `authn_time` and
  `signed_in_at`, so a 29-day-old chain fails a recent-login check and its
  age cap counts from the login. A token issued from a session
  (`issue_refresh_token_from_login`) carries the session's `signed_in_at`,
  or the issue time if that is earlier, so a clock that ran ahead cannot
  anchor a family in the future. Once that clock is set back, a token whose
  login is dated more than a minute ahead of it is refused with
  `RefreshError::Expired` where `max_lifetime` is set.
- **A session that ends meanwhile gets no token.** With a session registry
  attached, `RequestAuthnService::issue_refresh_token` asks it, once the token
  is written, whether it still holds the session. When it does not (a password
  reset or a suspension ran beside the request), the token is revoked and the
  call answers `AuthnError::NoFlow`; when the registry cannot be asked, the
  token is revoked too and the call answers `AuthnError::ExternalService`.
  The free functions `issue_refresh_token` and
  `issue_refresh_token_from_login` know no registry and ask none.
- **`token_hash`** is SHA-256 of the token, or HMAC-SHA256 under
  `RefreshTokenConfig::hash_pepper`. The plaintext comes from `SecureRng`,
  goes to the client once, and is never stored. Verification hashes the
  presented token and compares in constant time. A pepper kept outside the
  database stops offline guessing by someone who has only the database.
- **`device_info`** is `hb1:` and the base64url of an HMAC-SHA256 under the
  pepper over the caller's device string and the token's `device_id`; the
  string itself is not stored. See
  [Device identity](../identity/device.md#the-device-binding-of-a-token).
- **`family_id`** groups every token of one login's rotation chain.
- **`device_id`** links the token to the device that received it (see
  [Device revocation](#device-revocation)).
- **`revoked_reason` and `revoked_at`** record why and when. A store keeps
  them beside `revoked` and never overwrites the reason of a token already
  revoked. A revoked row with no reason reads as `Rotated`, the strictest
  reading. The reasons:
  - `Rotated`: replaced by its child;
  - `Explicit`: a logout or a user-wide revocation;
  - `Evicted`: removed under `max_per_user`;
  - `Compromise`: swept by a family revocation;
  - `Device`: revoked with its device.

## How families catch theft

1. Alice signs in and receives token A in family F.
2. Her browser refreshes with A. The server marks A `Rotated` and issues B
   in F.
3. An attacker who copied A presents it. A is already rotated out.
4. The server revokes all of F, B included. Alice's next refresh fails and
   she signs in again; the attacker has nothing.

The reuse of a rotated-out token is a theft signal, and so is a token of a
device with a key presented without a valid proof by that key
(`RefreshError::KeyProofInvalid`). A token revoked
for any other reason is refused as `Revoked` and nothing else happens, so
a client that replays a token after logout does not end the user's other
sessions.

On reuse, `Refresh::run` calls `revoke_family(user_id, family_id)` and then
the store's `on_token_compromise`. The hook runs even if the family
revocation failed (the failure is logged and the caller sees `Revoked`).
The refresh path writes no audit event: override `on_token_compromise` to
record one (status `Suspicious`, with the user and family) and to act
(end related sessions, alert the user, escalate).

**Racing refreshes.** A retry or two tabs can present a rotated-out token
legitimately. `reuse_grace` (default zero: every reuse is theft) is a
window after a rotation in which a second presentation answers
`ConcurrentRefresh`, revokes nothing, and the client retries with the new
token. Keep it to a few seconds: a thief replaying just after the victim
gets the same grace.

**Logout.** `revoke_refresh_token` and `revoke_refresh_token_in_tenant` take
the request time and read a revoked token the same way:

- a rotated-out token revokes the family and runs `on_token_compromise`,
  since the chain that replaced it is live in someone's hands. Within
  `reuse_grace` the family is revoked without the hook;
- a token revoked for another reason writes nothing;
- each case answers `Ok` and logs at warn;
- if a refresh rotates the token between the logout's load and its write,
  the logout reads the row again and treats the rotation as a rotated-out
  token presented.

A token stored without a family gives its child a family named after the
token's own id, so reuse still finds its descendants.

## Device revocation

With the `device` feature, a token carries the `device_id` it was issued
to.

- **Device to tokens.** `revoke_device` marks the device `Revoked` and
  revokes every token bound to it; the next refresh from that device
  fails. Setting the trust level alone leaves tokens refreshing. Sessions
  already issued are not ended, but none can be refreshed.
- **Family to devices.** On reuse, the refresh path passes the
  `(TenantId, DeviceId)` pairs of the family (the reused token's device
  and its active siblings') to `on_token_compromise` as
  `compromised_devices`. The default hook only logs the count. Wrap the
  store in `CascadingRefreshStore` to run
  `cascade_revoke_devices_and_tokens` on them, revoking each device and
  its tokens. An override can call the same function, or
  `cascade_revoke_devices` for a store that cannot revoke by device, or
  record an event for an operator to confirm.

A revoked device is no longer recognised by its token, so the next sign-in
from that browser gets a new `Unknown` device.

## Configuration

```rust
# use axess::session::PreviousPepper;
# use std::time::Duration;
# use zeroize::Zeroizing;
pub struct RefreshTokenConfig {
    pub ttl: Duration,
    pub max_per_user: usize,
    pub rotation: bool,
    pub hash_pepper: Option<Zeroizing<Vec<u8>>>,
    pub previous_hash_pepper: Option<PreviousPepper>,
    pub max_lifetime: Option<Duration>,
    pub allow_unkeyed_hashes: bool,
    pub reuse_grace: Duration,
}
# axess_check_book::same_struct!(axess::session::RefreshTokenConfig => RefreshTokenConfig {
#     ttl, max_per_user, rotation, hash_pepper, previous_hash_pepper, max_lifetime,
#     allow_unkeyed_hashes, reuse_grace,
# });
```

Defaults: 30-day `ttl`, 10 tokens per user, rotation on, no pepper, a
90-day `max_lifetime`, no `reuse_grace`.

- **`ttl`**: how long an unused token stays valid. `validate` refuses
  zero.
- **`max_lifetime`**: the absolute life of a family from its login.
  Without it expiry slides, and a family refreshed within every `ttl`
  never expires. With it, a refresh at or after
  `authn_time + max_lifetime` returns `Expired`, and every `expires_at` is
  clamped to that instant. It must be non-zero, at least `ttl`, and at most
  `SignedDuration::MAX` (no cap). A family whose end would pass the last
  reading ends at that reading. `with_max_lifetime(None)` lifts the cap;
  `with_max_lifetime(Some(..))` sets another.
- **`max_per_user`**: active tokens per user. Issuing past it evicts the
  oldest.
- **`rotation`**: whether a refresh issues a new token. Theft detection
  needs it; leave it on.
- **`reuse_grace`**: the racing-refresh window above.
- **`hash_pepper`**: held in `zeroize::Zeroizing`. It must be stable
  across the deployment and at least `RefreshTokenConfig::MIN_PEPPER_LEN`
  (32) bytes; `validate` refuses a shorter one by name.
- **`allow_unkeyed_hashes`**: without a pepper, a `device_info` is refused
  with `InvalidConfig` at issue and refresh, because an unkeyed digest lets
  a store reader confirm a guessed device string. Set this to accept it.

### Rotating the pepper

1. Set `hash_pepper` to the new secret and `previous_hash_pepper` to the
   old one: `PreviousPepper::keyed(old)`, or `PreviousPepper::Unkeyed` when
   moving from no pepper.
2. A token not found under the current pepper is looked up under the
   previous one and moved to the new pepper by that refresh: with `rotation`
   on the client gets a new token, and with it off the same token is stored
   again and the client keeps it. Reuse detection is unchanged.
3. After one `ttl`, set `previous_hash_pepper` to `None`.

`previous_hash_pepper` needs only to be non-empty, so a short old pepper
can be rotated away from. `validate` refuses one equal to `hash_pepper`.

## Refreshing for one tenant

A refresh finds a token by its hash alone, so a token of one tenant could
be presented to another tenant's endpoint. `Refresh::new` takes the
request's tenant: a token of another tenant answers `NotFound`, like an
unknown token, and is not rotated, revoked or status-checked.
`Refresh::any_tenant` is the opt-out for a route that serves every tenant.
`revoke_refresh_token_in_tenant` holds a logout to its tenant the same way.
Both log a refusal at warn with the token's id and both tenants, never the
token or its hash.

## The device a token names

Every refresh states how it treats the token's device; there is no
default, and a `Refresh` that states nothing has no `run`.

- `Refresh::device_store` refuses a revoked or purged device, one another
  user owns, and, unless the key is checked too, a keyed device
  (`RefreshError::KeyCheckMissing`).
- `Refresh::without_device_check` refreshes without looking at the device.
- `Refresh::device_key` requires a keyed device's token to come with a
  proof by the key. With device keys, a refresh given neither the device
  store nor the key service refuses any token that names a device with
  `KeyCheckMissing`.
- `Refresh::without_device_or_key_check` opts out of both.

See [Device identity](../identity/device.md#checking-the-device-on-refresh).

## Registering the refreshed session

`Refresh::run` returns an authenticated session no registry holds yet.
With a session registry, register it before answering, and pass the time
the refresh ran its checks as an age on the same clock:

```rust
use axess::Admission;
use axess::session::Refresh;
# use axess::{Clock, SessionKey, MemorySessionRegistry};
# use axess::backends::memory::{DeviceStore, RefreshTokenStore};
# use axess::session::{IssueRequest, RefreshTokenConfig, issue_refresh_token};
# use axess::testing::{MockClock, MockRng, tenant, user};
# use std::sync::Arc;
#
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (clock, rng) = (MockClock::at_reference(), MockRng::new(7));
# let at = Arc::new(clock.clone());
# let (refresh_store, devices) = (RefreshTokenStore::new().with_clock(at.clone()), DeviceStore::new());
# let registry = MemorySessionRegistry::new().with_clock(at).handle();
# let (user_id, tenant, key) = (user("alice"), tenant("acme"), SessionKey::from_bytes([7; 32]));
# let config = RefreshTokenConfig { hash_pepper: Some(vec![7; 32].into()), ..Default::default() };
# let request = IssueRequest {
#     user_id: &user_id, tenant_id: &tenant, device_info: None, device_id: None,
#     tenant_provider: None,
# };
# let (plaintext, _) =
#     issue_refresh_token(request, &config, &refresh_store, &rng, clock.now()).await?;
# let status = |_: &axess::authn::UserId| async { true };

let checked_at = clock.now();
let (session, rotated) = Refresh::new(&plaintext, &tenant, status)
    .device_store(&devices)
    .run(&refresh_store, &config, &rng, checked_at)
    .await?;
# assert!(session.auth_state.is_authenticated() && rotated.is_some());
# clock.advance_secs(1);
# registry.invalidate_user(&user_id).await;
# clock.advance_secs(1);
# let mut refused = false;
// `key` is the key of the session the response will carry.
if !registry
    .register(&user_id, &key, Admission::since(checked_at, clock.now()))
    .await
{
    // Refused or not tracked: answer as for a refused refresh.
#     refused = true;
}
# assert!(refused, "the user's sessions were ended after the check");
# assert!(registry.register(&user_id, &key, Admission::immediate()).await);
# Ok(())
# }
```

If the user's sessions were ended between the status check and the
registration (a suspension that revoked no token, a sign-out everywhere),
the registry refuses (`RegisterOutcome::EndedSince`, `false` from the
handle). `Admission::immediate()` would take the registration time as the
check time, and an ending in between would not refuse it.

The session holds none of the custom data of the one the token was issued to,
but for the tenant provider that session logged in through:
`RefreshToken::tenant_provider` names it, and `oauth_for_session` reads that
provider. A token issued on 0.21.0, or by a free function whose `IssueRequest`
named none, carries no name, and `oauth_for_session` answers for the global
registration. Where such a token may belong to a user of a tenant's own
provider, call `oauth_in_tenant` with the tenant, or the provider's token is
sent to a global provider of the same name.

## Store atomicity

`RefreshTokenStore` requires three methods to be atomic. Otherwise a racer
can slip between the check and the spend of a token.

- **`rotate_token`** marks the current token revoked and issues its child
  in the same family. Two racing requests give one rotation and one
  detected reuse.
- **`issue_capped`** inserts and evicts the oldest down to `max_per_user`,
  counting inside the same transaction. Counting first lets two issues
  pass the cap and can evict the wrong token.
- **`revoke_family`** revokes every token in a family; a half-revoked
  family still refreshes.

The reasons each method records: `Rotated` (stamped with the child's issue
time) in `rotate_token`, `Evicted` in `issue_capped`, `Compromise` in
`revoke_family`, `Explicit` for single-token and user-wide revocations,
`Device` in `revoke_device_tokens`. The SQLite example
(`examples/sqlite`) uses a transaction for `rotate_token` and `issue_capped`
and one statement for `revoke_family`.

## Further reading

- [Device identity](../identity/device.md): the trust levels and the
  retention sweep.
- [Session lifecycle and crypto envelope](../sessions/lifecycle.md): the
  session cookie.
- [Operations runbook](../production/operations.md): rotating the session
  key and the peppers.
