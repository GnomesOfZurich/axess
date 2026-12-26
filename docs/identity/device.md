# Device identity

A device is a typed record a user owns. It has a stable id, a secret
token the browser holds as proof, a fingerprint kept as a hint, a trust
level, and links to the refresh tokens issued to it. Revoking a lost
device and asking a new device for step-up both build on it.

The feature flag is `device`, on by default in the `axess` facade.

## The model

### Trust levels

A device is at one of four levels:

- `Unknown`: a new device. An authenticated request arrived without a
  valid device token, and a device was created for its user. It can still
  sign in; step-up policies may ask more of it.
- `Seen`: the device has completed a sign-in at least once. It is
  recognised by its token on every later visit.
- `Trusted`: the application trusted it with
  `DeviceLifecycleService::grant_trust`, or an administrative flow set the
  level with `DeviceStore::set_trust_level`. What this buys is up to the
  policy: a Cedar rule can require it, and a `StepUpPolicy` can ask a
  trusted device for less. The default `StepUpPolicy` still asks it for a
  factor (see [A fingerprint is a hint, not proof](#a-fingerprint-is-a-hint-not-proof)).
- `Revoked`: terminal on the request path. A revoked row is never reused
  and never touched by a sighting.

Transitions:

- `Unknown` becomes `Seen` on the first sign-in
  (`DeviceLifecycleService::promote_on_authn`).
- `Seen` becomes `Trusted` only through `grant_trust`. axess has no trust
  period and promotes nothing to `Trusted` by itself.
- Any level becomes `Revoked` on revocation. `revoke_device` marks the
  device and revokes its refresh tokens; `set_trust_level(Revoked)` marks
  the device only (see [Revoking a device](#revoking-a-device)).
- The retention sweep moves down: an unseen `Trusted` device drops to
  `Seen`, and an unseen `Seen` device is revoked (see
  [Retention and personal data](#retention-and-personal-data)).
- Only an explicit `set_trust_level` reinstates a revoked row.
  `set_trust_level` is the store's raw write: it sets any level and checks
  neither proof nor owner.

Revocation does not block sign-in. A revoked device is not recognised by
its token, so the next authenticated request from that browser gets a new
`Unknown` device and token. To lock an account out, rotate its
credentials and factors.

### The device record

```rust
# use axess::Timestamp;
# use axess::authn::{DeviceId, TenantId, UserId};
# use axess::device::{DeviceBinding, DeviceTrustLevel, FingerprintHash};
pub struct Device {
    pub id: DeviceId,
    pub tenant_id: TenantId,
    pub user_id: Option<UserId>,          // None until an owner claims it
    pub trust_level: DeviceTrustLevel,    // Unknown | Seen | Trusted | Revoked
    pub fingerprint_hash: FingerprintHash, // HMAC under the per-tenant pepper
    pub first_seen_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub demoted_at: Option<Timestamp>,    // set by a move from Trusted to Seen
    pub bindings: Vec<DeviceBinding>,     // Cookie | WebAuthn | Refresh | Key
}
# axess_check_book::same_struct!(axess::device::Device => Device {
#     id, tenant_id, user_id, trust_level, fingerprint_hash, first_seen_at, last_seen_at,
#     revoked_at, demoted_at, bindings,
# });
```

- `id` is minted when the device is created. Refresh tokens bind to it,
  the session carries it as `device_id`, and a device list shows it.
- `fingerprint_hash` is the HMAC of the request features the device was
  created on, under a per-tenant pepper. A reader of the store learns no
  raw features. The stock resolver stores the hash and never looks a
  device up by it.
- `bindings` tie the row to authentication artefacts: `Cookie` holds the
  SHA-256 digest of the device token, `WebAuthn` a passkey registered on
  the device, `Refresh` a refresh-token family, and `Key` the public half
  of the device's key (see [Device keys](#device-keys)). The library writes
  no `Refresh` binding: a refresh token names its device itself. Record one
  if you revoke by family with
  `cascade_revoke_by_refresh_family_and_tokens`, which finds nothing
  without it.

The record holds no name, address or user agent. A display name and any
other identifying detail go in a `DevicePiiMapping` (see
[Retention and personal data](#retention-and-personal-data)).

A session's `device_id` holds for the person at the browser when the
request began: the administrator during an impersonation, otherwise the
signed-in user. A device resolved on a guest's request or inside a login
holds for whoever signs in.

### The per-tenant pepper

The application supplies the fingerprint pepper through a
`TenantPepperResolver`, a function from a tenant id to 32 bytes, read
from a secrets manager or the tenant record. A hash from one tenant
cannot be matched against another's, and a leaked pepper exposes one
tenant's hashes only.

To rotate, change what the resolver returns. The effect depends on how
devices are found:

- Under `LifecycleDeviceResolver` a device is found by its token, so
  existing devices are unaffected; only new rows get the new hash.
- Under `ensure_device`, which looks a device up by fingerprint, every
  client registers as a new device.
- In both cases, a refresh token issued with the fingerprint as its
  `device_info` no longer matches.

The [Operations runbook](../production/operations.md) covers the
rotation sequence.

## Refresh tokens

A refresh token records the device it was issued to
(`RefreshToken::device_id`); every token of a rotation family carries the
same id. Both directions of the link take an explicit call.

### Revoking a device

`revoke_device(device_store, refresh_store, tenant, device_id, now)`:

- marks the device `Revoked`, then revokes every refresh token issued to
  it through `RefreshTokenStore::revoke_device_tokens` (one statement per
  backend, scoped by tenant);
- attempts both halves even if one fails, and returns the number of
  tokens revoked;
- returns `RevokeDeviceError::TokensUnsupported` for a refresh store that
  cannot revoke by device.

After it, a refresh with one of those tokens fails with `Revoked`. Tokens
of the user's other devices still refresh. `DeviceStore::set_trust_level`
alone touches no token.

Neither call ends sessions already issued. A session ends at its expiry
or through the session registry, so end the user's sessions with it when a
device is lost. The exception is a session bound to a device key: a revoked
device gets no fresh proof, so the session stops when its last proof expires.
Do not rely on a check of the session's device instead:
`LifecycleDeviceResolver` does not recognise a revoked device, and gives the
session's next request a new `Unknown` one, or none when the request has no
fingerprint. An instance that holds the device in a `CachedDeviceStore`
recognises it until that copy expires.

### Checking the device on refresh

Every refresh states how it treats the token's device. A `Refresh` given
neither the device store nor an opt-out has no `run` and does not compile.

```rust
use axess::session::Refresh;

# use axess::authn::UserId;
# use axess::device::{DeviceStore, DeviceTrustLevel};
# use axess::session::RefreshError;
# use axess_check_book::setup::identity::device::DeviceToken;
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let fingerprint = "5f0c";
# let DeviceToken { plaintext, tenant, device, devices, refresh_store, config, rng, now } =
#     DeviceToken::issue(fingerprint).await?;
# let status_check = |_: &UserId| async { true };
let (session, rotated) = Refresh::new(&plaintext, &tenant, status_check)
    .device_info(Some(fingerprint))
    .device_store(&devices)
    .run(&refresh_store, &config, &rng, now)
    .await?;
# assert_eq!(session.device_id, Some(device));
# let (plaintext, _) = rotated.ok_or("rotation is on")?;
# devices.set_trust_level(&tenant, &device, DeviceTrustLevel::Revoked, now).await?;
# let refused = Refresh::new(&plaintext, &tenant, status_check)
#     .device_info(Some(fingerprint))
#     .device_store(&devices)
#     .run(&refresh_store, &config, &rng, now)
#     .await;
# assert!(matches!(refused, Err(RefreshError::DeviceRevoked)));
# Ok(())
# }
```

With `Refresh::device_store`, before anything rotates:

- a `Revoked` or missing device refuses with `RefreshError::DeviceRevoked`;
- a device another user owns refuses with `RefreshError::DeviceMismatch`
  (an unowned device passes);
- a store that cannot answer refuses with `RefreshError::DeviceStore`;
- a token with no device id refreshes as usual.

The check reads `DeviceStore::load_fresh`, so a cache never hides a
revocation. Use it behind `revoke_device`, and as the only check for a
refresh store without revoke-by-device. The check and the rotation are
two store operations: a device revoked between them rotates once more,
and `revoke_device` or the next checked refresh catches the replacement.

`Refresh::without_device_check` is the opt-out, for tokens that name no
device or a deployment with no device store. A token that does name a
device then refreshes even if the device is revoked, purged or another
user's.

A device that holds a key adds one rule. `Refresh::device_key(&keys, proof)`
holds its token to a proof by that key. A refresh refuses a keyed
device's token with `RefreshError::KeyCheckMissing`, rotating and
revoking nothing, when:

- it was given the device store but not the key service;
- the build lacks the `device-keys` feature;
- with `device-keys`, it was given neither the device store nor the key
  service (`without_device_check`), for every token that names a device.

`Refresh::without_device_or_key_check` is the explicit opt-out from both.

The checks run in this order: tenant, revoked, expired, account status,
device, device binding, device key, rotation. A token of another tenant
answers `RefreshError::NotFound` before the device is loaded.

### A compromised family

When a rotated-out token is reused, the family is revoked and
`RefreshTokenStore::on_token_compromise` is called with the family's
`(tenant, device)` pairs. The default hook only logs. Wrap the store in
`CascadingRefreshStore::new(refresh_store, device_store, clock)` to have
the hook revoke those devices; the wrapped store's own hook still runs.

### The device binding of a token

The `device_info` string passed at issue is not stored. The token stores
`hb1:` and the base64url of an HMAC-SHA256 over the string and the
token's device id, under the refresh pepper. A database dump holds no
client strings, and the value matches only the device id on its row.

- Refresh recomputes the digest from the presented string, under the
  pepper the token was found under, and compares in constant time.
- The replacement token carries the digest under the current pepper, so a
  bound token survives a pepper rotation (`previous_hash_pepper`).
- Pass the hex of the extractor's `FingerprintHash`, not a raw
  `User-Agent`. The device id link is the strong binding; the string is
  whatever the client sends.
- Set `RefreshTokenConfig::hash_pepper`. Without it the config refuses a
  `device_info` (`InvalidConfig`) unless `allow_unkeyed_hashes()` is
  called: an unkeyed hash lets a reader of the store confirm a guessed
  device string.

A stored raw string is still honoured, and its replacement carries the
digest. A raw string that starts with `hb1:` is read as a digest and never
matches (`DeviceMismatch`), so the stored digest cannot be replayed as the
device string. With rotation off a raw string stays until the token
expires; turn rotation on or revoke the tokens to retire it sooner.

## Step-up policies

The trust level takes effect in Cedar. axess builds no device entity:
your `AuthzEntityProvider` loads the session's device and puts what a
policy needs on the principal. With the device as a `device` record:

```cedar,ignore
forbid (
    principal,
    action == Action::"transfer-funds",
    resource
) when {
    principal.device.trust_level != "Trusted"
};
```

This denies transfers from any device that is not `Trusted`. It composes
with other conditions: FIDO2 and a `Trusted` device is a conjunction; any
of three ways to clear the bar is a disjunction.

## A fingerprint is a hint, not proof

`DefaultFingerprintExtractor` hashes:

- the `User-Agent`;
- the first `Accept-Language` entry, as bytes, cut at the first `,` or
  `;`, trimmed and ASCII-lowercased;
- the client address cut to its network: an IPv4 /24, or an IPv6 prefix
  under `Edge::ipv6_grouping` (a /64 by default), the prefix the login
  throttle and rate limiter key on.

Every input is chosen by the client or shared by its network. Anyone who
knows a user's headers produces the same fingerprint, and a lookup by
fingerprint (`ensure_device`) matches them to the same row. A match means
"looks like that device", never "is that device".

Consequences:

- The default `StepUpPolicy` asks for a factor on every level, `Trusted`
  included. An empty `revoked` list applies the `unknown` list. Setting
  `trusted` to an empty list skips step-up on a trusted device; do that
  only when a signal the client cannot copy (a device certificate, a key
  your app holds) backs the match.
- A request with no `User-Agent` cannot be fingerprinted and is given no
  new device (see [A request with no fingerprint](#a-request-with-no-fingerprint)).
- A guest with no valid device cookie has no device; no row is written for
  a visitor who never signs in.
- A request whose device store fails proves no device: a guest has none,
  and a signed-in session keeps its device, unproven. One presented device
  whose row cannot be read is passed over with a warning, and counts so only
  when the request proves no other and its session keeps none.
- Judge a request with no device with `decide_step_up_for_optional(None, ..)`,
  which applies the `unknown` factors.
- The address is the one the stack's edge resolved. A request that did
  not pass the edge has none, and the fingerprint leaves it out.
- An IPv6 address that carries an IPv4 client (IPv4-mapped
  `::ffff:a.b.c.d`, IPv4-translated, IPv4-compatible, NAT64
  `64:ff9b::/96`, 6to4, Teredo) is cut to that client's /24. An address
  under the local NAT64 prefix `64:ff9b:1::/48` keeps its /120.
- Changing the IPv6 grouping gives every IPv6 client a new fingerprint
  once. Under `ensure_device` each registers as a new device once; a
  device found by its token is unaffected.

## The device token

`LifecycleDeviceResolver` finds a device by a token the client holds and
cannot guess, never by fingerprint.

For an authenticated request with no valid token, the resolver creates an
`Unknown` device for the user and mints a random 32-byte token. The row
stores its SHA-256 digest as a `DeviceBinding::Cookie`; the browser gets
the token in a cookie valid for 400 days:

```text
__Host-axess_device=<device id>.<token>; Secure; HttpOnly; SameSite=Strict; Path=/
```

A later request presents the cookie; the resolver loads the row by id and
compares digests in constant time. A request without a valid token never
inherits a device by matching headers.

Unknown devices per user are bounded:

- The bound is `DEFAULT_MAX_UNKNOWN_DEVICES_PER_USER` (32), or what
  `DeviceLifecycleService::with_max_unknown_devices_per_user` sets.
- After a new device is written, the user's least recently seen `Unknown`
  devices beyond the bound are deleted (by last sighting, then id), never
  the new one. `Seen` and `Trusted` devices are not deleted this way, except
  one that is promoted between the read of the list and the delete: its
  browser is then an unknown device again.
- Concurrent creates can exceed the bound by one device per request in
  flight, until they finish.
- A failed delete is logged at `warn` and does not fail the request; the
  next new device retries it.

Cookie behaviour:

- `DeviceCookieConfig` names the cookie.
  `DeviceCookieConfig::insecure_for_local_development` drops the `__Host-`
  prefix and `Secure` for plain HTTP. Never use it behind HTTPS.
- The session layer sends the cookie. The resolver leaves the
  `Set-Cookie` value on the `ResolveContext`
  (`ResolveContext::set_device_cookie`), and the layer appends it. A
  resolver of your own does the same.
- `SameSite=Strict` keeps the cookie off cross-site requests. For an
  authenticated user, the resolver then keeps the device the session was
  last bound to (`ResolveContext::session_device`) as `BoundDevice::Unproven`:
  `ReadOnlySession::proven_device` answers `None`, and the lockout does
  not exempt it. The next request with the cookie is proven again. Neither
  answer is stored, so the session is not rewritten.
- A guest with a valid cookie is recognised, so step-up can judge a
  returning `Trusted` browser before sign-in. Nothing is written, not
  even a sighting.
- A `Revoked` device is not recognised; the request gets a new `Unknown`
  device.
- A device row with no `Cookie` binding has no token to prove it. Its
  browser gets a new device and cookie at its next authenticated request,
  and the old row ages out through the sweep, or, while it is `Unknown`,
  through the bound on unknown devices per user.
- Clearing cookies makes the browser a new device.
- One browser profile used by several accounts holds one device per
  account. The cookie holds one entry per device, newest first, joined by
  `~` (`<id>.<token>~<id>.<token>`), at most `MAX_DEVICE_COOKIE_ENTRIES`
  (8). A request resolves to the first entry that proves a device its user
  may use, so switching accounts finds that account's device again. A
  guest is recognised only when the cookie proves exactly one device.

`DeviceLifecycleService::ensure_device` matches by fingerprint. It is for
an application that proves the device another way (a device certificate,
a key your app holds), and carries the limits above.

## Identifying a device

The `DeviceResolver` trait maps a request to its device:

```rust
# use axess::device::{BoundDevice, ResolveContext};
pub trait DeviceResolver: Send + Sync + 'static {
    type Error: std::error::Error + Send + Sync + 'static;

    fn resolve(
        &self,
        cx: &ResolveContext<'_>,
    ) -> impl Future<Output = Result<Option<BoundDevice>, Self::Error>> + Send;
}
# axess_check_book::same_device_resolver!(DeviceResolver);
```

What it answers says how the device was found:

```rust
# use axess::authn::DeviceId;
# use axess::device::ProvenDevice;
pub enum BoundDevice {
    Proven(ProvenDevice), // the request presented the device's token
    Unproven(DeviceId),   // found by other means: a label, not a proof
}
# axess_check_book::same_enum!(axess::device::BoundDevice => BoundDevice {
#     Proven(device), Unproven(id),
# });
```

**The context.** Only the session layer builds a `ResolveContext`. It
holds:

- the request's method, URI and headers;
- for a signed-in session, the person at the browser
  (`ResolveContext::session_user`), the session's tenant
  (`ResolveContext::session_tenant`) and its last device
  (`ResolveContext::session_device`);
- the client address the edge resolved (`ResolveContext::address`);
- the device keys the request proved (`ResolveContext::keys`);
- the slot for the device cookie.

It holds no extension map and no body. A handler cannot resolve a device;
it reads the one the layer resolved (`ReadOnlySession::device_id`). Tests
build a context with `ResolveContext::for_test` under the `testing`
feature.

**Proven or not.** `ReadOnlySession::proven_device` and the lockout
exemption answer only for a `Proven` device. A `ProvenDevice` cannot be
built by hand: only `resolve_or_keep` or `resolve_proven` yields one. A
bare `DeviceId` converts to `Unproven`. The layer stores only the id; the
proof is judged again on every request.

**No device.** `Ok(None)` is the ordinary "no device" answer: a guest's
request with no `User-Agent`, or one before the tenant is known, and the
session's `device_id` is cleared. For a signed-in session with no tenant,
`LifecycleDeviceResolver` fails with `LifecycleResolveError::TenantMissing`
and the session keeps its `device_id`.

**Errors.** The session layer logs an `Err(_)` and leaves a signed-in
session's `device_id` as it was; a device store fault never fails the
request. A session with nobody signed in keeps no device on a request that
resolved nothing, since the login it completes may be another person's.

**Whose device.** A device holds for the person at the browser when the
request began:

- A guest's or an in-progress login's device holds for whoever signs in.
  That is how a login takes the browser's device.
- A person who starts a new login on their own session keeps their device
  and its lockout exemption.
- If a request signs another person in on a signed-in session, the session
  names no device for the rest of that request:
  `ReadOnlySession::device_id`, `ReadOnlySession::proven_device` and
  `ReadOnlySession::user_device` answer `None`, and the row is written
  without the device. The next request resolves one for the new person.
- A step-up and the start of an impersonation keep the device.
- `ReadOnlySession::data` and `ReadOnlySession::with_data` show the row
  before that judgement.

### The shipped resolvers

`NoopDeviceResolver` always answers `Ok(None)`. It is the default when the
`device` feature is on and nothing is configured.

`LifecycleDeviceResolver` wires a `DeviceFingerprintExtractor` to a
`DeviceLifecycleService`. It finds the device by its cookie token, or
keeps the session's device, and otherwise creates an `Unknown` device for
an authenticated user with the request's fingerprint.

`LifecycleDeviceResolver::new` takes a `TenantSource`:

- `TenantSource::Session`: the tenant the session runs in
  (`ResolveContext::session_tenant`), the impersonated user's during an
  impersonation. A guest and a half-finished login have none, and so no
  device.
- `TenantSource::from_fn(f)`: an async function of the `ResolveContext`,
  for a tenant found by a lookup such as the host name.
  `LifecycleDeviceResolver::with_tenant_fn` takes a synchronous one.

A function decides a guest's tenant. For a signed-in session its answer is
held to the session's tenant, because the function reads client-written
input:

- an answer naming another tenant resolves no device: nothing is created
  or sighted and no cookie is issued. The first such answer for a session
  that is not impersonated is logged at `error`, once per resolver and its
  clones;
- under an impersonation across tenants, a host lookup answers the
  administrator's tenant, so the request has no device. That is expected
  and not logged;
- an answer of `None` is a fault: `LifecycleResolveError::TenantMissing`,
  the session keeps its device, nothing is created, and the first such
  request is logged at `error`. The session layer logs each failed
  resolution at `warn`. A guest with no tenant is not a fault.

Three setters cover the rest:

- `with_client_ip_fn`: defaults to the edge's address
  (`ResolveContext::address`). Reading the address yourself means trusting
  `X-Forwarded-For`.
- `with_user_fn`: defaults to the person at the browser of an
  authenticated session (`ResolveContext::session_user`), `None` for a
  guest, so a request reuses only a device its user owns.
- `with_new_id_fn`: unset by default, so a new device gets a v4 UUID from
  the resolver's RNG (`with_rng`, default `SystemRng`). A seeded RNG makes
  ids reproducible.

```rust
use axess::SystemClock;
use axess::device::{DefaultFingerprintExtractor, LifecycleDeviceResolver, TenantSource};

# use axess::device::{DeviceLifecycleService, TenantPepperResolver};
# use axess_check_book::setup::identity::device::{Tenants, creates_a_device};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let pepper: TenantPepperResolver = std::sync::Arc::new(|_| [1; 32]);
# let lifecycle = DeviceLifecycleService::new(axess::backends::memory::DeviceStore::new());
# let (tenant, tenants) = (axess::testing::tenant("acme"), Tenants);
// The tenant of the signed-in user. The first authenticated request gets a device cookie.
let resolver = LifecycleDeviceResolver::new(
    DefaultFingerprintExtractor::new(pepper.clone()),
    lifecycle.clone(),
    SystemClock,
    TenantSource::Session,
);
# assert!(creates_a_device(&resolver, "acme.example.com").await?);

// One tenant for the whole deployment, guests included.
let resolver = LifecycleDeviceResolver::new(
    DefaultFingerprintExtractor::new(pepper.clone()),
    lifecycle.clone(),
    SystemClock,
    TenantSource::from_fn(move |_| Box::pin(async move { Some(tenant) })),
);
# assert!(creates_a_device(&resolver, "acme.example.com").await?);

// The tenant of the host name. `tenants` is the application's own lookup.
let resolver = LifecycleDeviceResolver::new(
    DefaultFingerprintExtractor::new(pepper),
    lifecycle,
    SystemClock,
    TenantSource::from_fn(move |cx| {
        let tenants = tenants.clone();
        Box::pin(async move { tenants.for_host(cx.headers()).await })
    }),
);
# assert!(creates_a_device(&resolver, "acme.example.com").await?);
# assert!(creates_a_device(&resolver, "other.example.com").await.is_err());
# Ok(())
# }
```

Under `TenantSource::Session` a request has no device until sign-in. To
recognise a returning browser before sign-in, name the tenant with
`TenantSource::from_fn`.

With a stronger device signal (a hardware key, an app installation id, a
device certificate), implement `DeviceResolver` yourself and consult that
signal first.

### A request with no fingerprint

The fingerprint is only stored on a new row; it plays no part in finding a
device. An authenticated request the extractor cannot fingerprint (the
default needs a `User-Agent`) is resolved by its token, its key or its
session's device as usual, and a proven device is answered as proven. No
device is created for it, and nothing is deleted to make room. If it finds
no device it has none, and the first such request is logged at `warn`.

A client that never sends a `User-Agent` therefore never has a device. It
is offered no device key, and under `KeyBindingPolicy::Require` its
session ends when the registration window closes. A guest's request
without a fingerprint has no device and is not logged.

## Caching and sightings

### Caching

The device record is read on most requests, by the resolver and again by
an entity provider. `CachedDeviceStore` wraps any `DeviceStore` in an
LRU+TTL cache keyed by `(tenant_id, device_id)`. The TTL is 60 seconds by
default (`with_ttl`).

- `DeviceStore::load_fresh` bypasses the cache. The refresh device check
  uses it, so a revocation on another instance stops the next refresh.
- Every write through the cache drops the cached row when it finishes, and
  also when its future is dropped after the store committed. The instance
  you wrote through never serves the old row.
- Other instances see the change when their entry expires. Keep the TTL
  short.

Revoke with `revoke_device` (device and tokens), or
`DeviceStore::set_trust_level(tenant_id, id, DeviceTrustLevel::Revoked, now)`
for the row alone; the store has no `revoke` method. `delete` removes the
row outright and leaves no evidence the device was ever trusted, so prefer
`Revoked` where the audit trail matters.

### Sighting writes

`DeviceLifecycleService::resolve_or_keep` and `ensure_device` skip the
write for a known device whose `last_seen_at` is less than the sighting
granularity before `now`: five minutes by default,
`with_sighting_granularity`; zero records every sighting. `last_seen_at`
lags real use by up to the granularity. A sighting through
`CachedDeviceStore` drops the cached row like every other write, so the next
request reads the new time and writes no second sighting in that window.

`DeviceStore::record_sighting` returns the level the row had when the
sighting applied. A device revoked between its load and its sighting is
never served: the request gets a new `Unknown` device, and the revoked
row's `last_seen_at` is unchanged.

Two first sightings of one fingerprint that race end on one device:
`DeviceStore::create_or_find` inserts only while no live device of the
same tenant, fingerprint and owner exists, and otherwise returns that one.
Per backend:

- memory: a per-key lock;
- SQLite: an immediate transaction;
- Postgres: READ COMMITTED under a transaction-scoped advisory lock keyed
  by a digest of the create key (CockroachDB from v26.3). A serialization
  failure is retried, which CockroachDB may raise when READ COMMITTED is
  off;
- MySQL: a named lock (`GET_LOCK`) on the connection that runs the
  create, released after commit or rollback; a create dropped part-way
  closes its connection, which frees the lock;
- Valkey: one script that inserts only while the key's create guard holds
  what the caller read.

### The per-user lookup

For an identified user, `ensure_device` first looks for the user's own
device (`DeviceStore::find_by_fingerprint_for_user`), then for the newest
device with the fingerprint, which may be another user's.

- SQLite and Postgres answer from `idx_devices_user_fingerprint_seen` on
  `(tenant_id, user_id, fingerprint_hash, last_seen_at DESC, id ASC)`,
  beside `idx_devices_user_seen`. `init_schema` creates both.
- MySQL names the index `idx_devices_user_fingerprint`. A MySQL schema
  without it adds it once:

  ```sql
  ALTER TABLE devices ADD INDEX idx_devices_user_fingerprint
      (tenant_id, user_id, fingerprint_hash, last_seen_at DESC, id ASC);
  ```

  MariaDB before 10.8 ignores the direction and sorts.
- A store that does not override the method scans the user's 100 most
  recently seen devices, then twice as many, until it finds the device or
  the user has no more.
- Valkey keeps a set per (tenant, fingerprint, user). A device missing
  from it is found once through the user's index and added.

## Retention and personal data

The fingerprint features include the IP address and user agent, and the
timestamps can reveal working patterns. Two defences:

- The store holds the peppered hash, never the raw features.
- The sweep ages devices out.

### The sweep

`DeviceStore::sweep(tenant_id, now)` returns a `SweepCounts`:

```rust
pub struct SweepCounts {
    pub trusted_to_seen: u64,
    pub seen_to_revoked: u64,
    pub revoked_purged: u64,
    pub skipped: u64,
}
# axess_check_book::same_struct!(axess::device::SweepCounts => SweepCounts {
#     trusted_to_seen, seen_to_revoked, revoked_purged, skipped,
# });
```

The thresholds are a `SweepConfig`: `trusted_idle` (90 days), `seen_idle`
(30 days) and `revoked_grace` (7 days).

- An unseen `Trusted` device drops to `Seen` after `trusted_idle`, and
  `Device::demoted_at` is set.
- A `Seen` device is revoked `seen_idle` after the later of its last
  sighting and `demoted_at`: 30 days for a device never trusted, 120 days
  from the last sighting for one demoted from `Trusted`. A device is never
  revoked in the sweep that demotes it, and a sighting restarts the window.
- A `Revoked` device is purged after `revoked_grace`. One with no
  `revoked_at` is stamped and purged one grace period later.
- `demoted_at` is cleared by a move to any level but `Seen`.
- Windows are compared in whole seconds, as the SQL backends store them;
  `SweepConfigBuilder::build` refuses a fractional second.

Only the purge deletes. For retention per tenant, keep one config per
tenant and pass the right one; `Tenant` has no retention field. The sweep
takes `now` and nothing calls it for you: wire it to your scheduler.

### Identifying values

Identifying values about a device (a display name, the last user agent or
address) go to a `DevicePiiStore`, not the device row. Each is a
`DevicePiiMapping` behind an opaque `PiiToken`, scoped to a tenant and
subject, with a `DevicePiiCategory`.

- `DevicePiiStore::erase_subject` erases every mapping of a subject (GDPR
  Art. 17); `DevicePiiStore::erase_token` erases one.
- `DevicePiiStore::sweep(tenant_id, windows, now)` deletes mappings older
  than their category's window (`windows` maps a `DevicePiiCategory` to a
  `Duration`) and keeps categories with none. Nothing calls it for you.
- `MemoryDevicePiiStore` is the only store shipped. A durable store is
  yours to write, with encryption at rest.

See [Multi-tenancy](tenancy.md) and
[Security posture](../production/security-posture.md).

## Storage backends

| Backend | Feature | Notes |
|---|---|---|
| `MemoryDeviceStore` | `device` | `Mutex<HashMap>` and a clock-driven sweep. Dev and tests. |
| `SqliteDeviceStore` | `sqlite` | SQLx pool, `INSERT … ON CONFLICT`, schema in `init_schema()`. |
| `PostgresDeviceStore` | `postgres` | SQLx pool, the SQLite surface in the Postgres dialect. |
| `MysqlDeviceStore` | `mysql` | SQLx pool, MySQL dialect (`?` binds, `ON DUPLICATE KEY UPDATE`, `VARBINARY(32)`). MySQL 8.x and MariaDB 10.5+. |
| `ValkeyDeviceStore` | `valkey` | A key per device and a per-tenant fingerprint index (a sorted set per fingerprint, scored by last sighting). Server-side `EXPIRE` purges. |

`CachedDeviceStore` wraps any of them. Switching backend takes a different
constructor and, for SQL, `init_schema` on the new pool.

On a Valkey cluster the prefix needs a hash tag (`{axess}`), because every
write is one script over several keys. `with_prefix` refuses a prefix
without one (`try_with_prefix` returns
`ValkeyDeviceStoreError::PrefixWithoutHashTag`), and a store on the
default prefix refuses its writes with the same error, which its health
check reports. A Valkey user restricted by command needs
[the rights of the store](../sessions/backends.md#what-the-valkey-user-needs).

### Writing your own store

Implement the required methods of `axess_core::device::DeviceStore`:
`load`, `load_fresh`, the three finders, `save`, `create_or_find`,
`record_sighting`, `set_trust_level`, `set_trust_level_if`,
`replace_bindings`, `claim_owner`, `delete` and `sweep`. Read the shipped
backends beside the trait docs. The contracts below are not visible in the
signatures.

- **Type and error.** Implement on a `Clone + Send + Sync + 'static`
  struct, typically an `Arc` around a pool. Use one error type. Map a
  driver's "not found" to `Ok(None)`, not `Err`.
- **Tenant scoping.** Every method that takes a `TenantId` filters on it
  in the query, even though the hash is keyed per tenant. See
  `find_by_fingerprint`.
- **`save` is an atomic upsert.** It never changes a stored `Revoked` row
  (not its `revoked_at`, not its bindings); reinstating is
  `set_trust_level`. A `Revoked` row saved for the first time without
  `revoked_at` is stamped with the write time. Setting `Revoked` again
  keeps the first `revoked_at`. Use a transaction or the dialect's upsert
  (`ON CONFLICT`, `ON DUPLICATE KEY UPDATE`, `MERGE`, `SETNX`); a select
  then insert loses updates.
- **`record_sighting` is the hottest write.** Make it one
  `UPDATE … SET last_seen_at = ?`. It is monotonic (the later of the
  stored and new time), leaves a `Revoked` row alone while succeeding, and
  returns the row's current level.
- **`replace_bindings`, `set_trust_level_if`, `claim_owner` and
  `create_or_find` are single steps** with no provided body, since one
  built from other methods would be a read then a write:
  - `replace_bindings` writes only while the bindings are the ones the
    caller read, never on a `Revoked` row;
  - `set_trust_level_if` writes only while the row is at the expected
    level, so a promotion cannot undo a revocation;
  - `claim_owner` sets the owner only while there is none and the device
    is not revoked;
  - `create_or_find` inserts only while no live device of the same tenant,
    fingerprint and owner exists.

  Of two concurrent callers, one wins.
- **`sweep` has no default.** One call moves a row one level at most,
  counts the rows it wrote, reads only the given tenant and leaves
  `Unknown` rows alone. `Err` means a store failure. A row it can neither
  decode nor move (in Valkey, one whose write another writer kept winning)
  counts in `skipped` and is met again next sweep, so `Ok` with every
  count zero means nothing was due.
- **Time is a parameter.** `record_sighting`, `set_trust_level` and
  `sweep` take `now: Timestamp`; a backend never reads a clock.
- **Tests.** Each shipped backend runs one shared test of the sweep
  ladder; `device/storage/sqlite/tests.rs` is the most complete suite to
  copy.
- **Caching.** If `load` is slow, wrap the store in `CachedDeviceStore`
  before optimising it.

## Device keys

The device token is a bearer value in the same cookie store as the session
cookie: whoever copies one copies both. With the `device-keys` feature a
device can hold a key pair whose private half the client can use but not
read, on P-384 or P-256. The row keeps the
public half and its curve as a `Key` binding, beside the `Cookie` binding.

- **A keyed device is proven only by its key**, under a session layer that
  enforces keys. A request proves the key with a short-lived proof cookie,
  minted against a signature over a server challenge, or (for an app) a
  signature over the request. The token alone proves nothing: a guest with
  it has no device, a session that names the device keeps it as
  `BoundDevice::Unproven`, and any other authenticated request gets a new
  `Unknown` device. `ProvenDevice::proof` says which proof a request made,
  `Token` or `Key`, so an application can require the key before a
  `Trusted` device skips step-up.
- **A session can be bound to the key.** It then runs only for a request
  that proves the same key; any other request runs as a guest. Sign-in
  binds a session only to a device its user owns, or to an unowned one,
  which is claimed first. A bound session's request that proved its key
  has its device proven by key, with or without the device token, so
  `ReadOnlySession::proven_device` answers for a cross-site arrival too.
  The bound device's proof cookie is read before any other, so cookies set
  beside it cannot sign the user out. Name the proof cookie with the
  `__Host-` prefix; `DeviceKeyConfig::validate` refuses a name without it.
- **Revoking the device ends those sessions** within one proof cookie's
  life, since a revoked device gets no fresh proof. A session served by
  request proofs ends at its next request.

Wiring:

- `DeviceKeyService` registers and proves keys; `DeviceKeyConfig` sets the
  lifetimes and policy.
- `device_keys(keys, f)` on a session assembly enforces keys, and mounts
  the two key routes behind the rate limiter `f` adds
  (`|routes| routes.gate(limiter)`). It needs sessions with a device
  resolver.
- `device_keys_without_rate_limit(keys)` mounts the routes for a
  deployment that limits them in front of the edge.
- Every assembly whose sessions share a session store must be held to the
  key service. A router serves each path once, so one assembly mounts the
  routes and the others use `device_keys_without_routes(keys)`. An
  assembly without the keys runs a bound session's request as a guest.
- `DeviceKeyService::with_request_proofs` lets an app sign every request
  and skip the proof cookie.
- A Cedar policy reads `context.key_bound`
  (`StandardRequestContext::with_key_bound`).
- A deployment that requires keys builds its authentication service with
  `AuthnServiceBuilder::with_key_proven_device_store`, so the lockout
  exempts a device only when proven by key.

A resolver of your own builds its `DeviceRequest` with
`keys: cx.keys()` (`ResolveContext::keys`). The field is required; it
holds `resolve_or_keep` and `resolve_proven` to a keyed device's key. Its
`fingerprint` is `None` for a request that cannot be fingerprinted, and
then neither creates a device.

The protocol and its limits are in
[Design: device-bound sessions](../sessions/device-bound-sessions.md).

### Trust is written onto a proven device of the session's user

`DeviceLifecycleService::promote_on_authn`, `promote_if_authenticated` and
`grant_trust` take a `UserDevice`: the device a request proved, with the
user and tenant its session is authenticated as.
`ReadOnlySession::user_device` returns one only for an authenticated
session on a request that proved a device, so call it after the handler
authenticates:

```rust
# use axess::device::DeviceTrustLevel::{Seen, Unknown};
# use axess::{App, AuthSession, authn::RequestAudit};
# use axess_check_book::setup::identity::device::{BegunLogin, LoginFault, Logins, sign_in_twice};
# async fn finish_login(
#     App(logins): App<Logins>, audit: RequestAudit, session: AuthSession,
# ) -> Result<(), LoginFault> {
# let BegunLogin { authn, credential, lifecycle, now } = logins.begin(audit, &session).await?;
let outcome = authn.verify_factor(&credential, &session).await?;
if let Some(device) = session.user_device().await {
    lifecycle.promote_if_authenticated(&outcome, &device, now).await?;
}
# Ok(())
# }
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
#     let levels = sign_in_twice(axum::routing::post(finish_login)).await?;
#     assert_eq!(levels, [Some(Unknown), Some(Seen)]);
#     Ok(())
# }
```

- A device found by `ensure_device`, or only kept by a session, yields no
  `UserDevice`, so it cannot be promoted or trusted.
- Nothing is written to another user's device. On a shared browser
  profile, the device a login proved may be the other account's: that row
  is left alone and the answer is `Ok(None)`. An unowned row is first
  claimed with `DeviceStore::claim_owner`.
- `grant_trust` moves an `Unknown` or `Seen` device to `Trusted` in one
  conditional write and emits `DeviceTrustGranted`. A `Revoked` device
  stays revoked.

### An impersonated session's device

During an impersonation the browser is the administrator's. Nothing the
impersonation does creates, claims, promotes or trusts a device for the
impersonated user.

- **The device is the administrator's.** The resolver gets the
  administrator as the request's user (`ResolveContext::session_user`), so
  the device is found or created as the administrator's, in the session's
  tenant. No device of the user is added, displaced or sighted.
- **No trust write.** `ReadOnlySession::user_device` answers `None`, so
  `promote_on_authn`, `promote_if_authenticated` and `grant_trust` have
  nothing to take.
- **No lockout exemption.** The user owns no device on the
  administrator's browser.
- **A key is the administrator's.** A key registered under impersonation
  goes on the administrator's device, and sign-in binds a session only to
  a device the administrator owns.
- **A refresh token names no device.** With
  `with_impersonated_credential_changes_allowed`, an impersonated session
  can be issued a refresh token. It carries no device, whatever the caller
  passes. A session refreshed from it is the user's own, not an
  impersonation, and gets a device on whatever client presents it.
- **Audit rows** name the administrator as actor.
- **Start and end.** The start of an impersonation keeps the
  administrator's device. Its end (`AuthSession::clear`) leaves no device.
  Across tenants, a later request resolves its device in the session's
  tenant, so a tenant function that answers the administrator's tenant
  leaves it with no device.

## Further reading

- [Refresh tokens and session continuity](../authentication/refresh-tokens.md):
  the device binding of tokens.
- [Cedar policy fundamentals](../authorization/cedar-fundamentals.md):
  policies that read the trust level.
- [Multi-tenancy](tenancy.md): per-tenant pepper and retention.
- [Security posture](../production/security-posture.md): device data and
  GDPR.
