# Session lifecycle and crypto envelope

A session in axess is a server-side record of the authentication state, the
bound principal and the application's session data. The cookie identifies the
session and holds none of its data, so the data can change shape between
deployments without invalidating cookies, and can be encrypted at rest under
keys the client never sees.

This chapter covers a session from creation to expiry: the cookie and its
signature, the AES-256-GCM envelope at rest, the fingerprint binding, and the
write-back that keeps the lifecycle out of application code.

## What a session is made of

One piece in the browser, three on the server.

### The cookie

The cookie carries an opaque session id (`SessionId`: sixteen random bytes
from `SecureRng`, base64-encoded) and an HMAC of the id under a key derived
from the deployment's signing key. It is well under two hundred bytes.

```text
__Host-axess.sid=<base64(session_id)>.<base64(hmac_sha256(cookie_key, session_id))>
```

A guessed session id is useless without its HMAC, which needs the signing
key: a 32-byte secret from a secrets manager, stable across restarts and
rotated on a schedule (see *Getting started*).

The default cookie name is `__Host-axess.sid`. Browsers refuse a `__Host-`
cookie unless it is `Secure`, has `Path=/` and no `Domain`, which stops a
sibling subdomain from planting one of the same name. When no name is set and
the layer has `Secure` off or a path other than `/`, the default is
`axess.sid`, since a prefixed cookie would be dropped. A name you set is used
as given; a prefix the other settings cannot honour is refused at startup
(`StackError::SessionSettings` from the assembly's `sessions(..)`, a panic in
`SessionConfigBuilder::build`).

A request that carries the cookie name twice with different values is treated
as carrying none. Wherever a cookie can be planted (a sibling subdomain, a
man in the middle on plain HTTP), a second cookie therefore logs the user out
until it expires. Only the `__Host-` prefix stops a browser from accepting
such a cookie, so a non-root `with_path`, `with_secure(false)` or an
unprefixed `with_cookie_name` leaves this open.

Responses that set the session cookie carry `Cache-Control: no-store` and
`Vary: Cookie`. A handler's own `Cache-Control` stays only when it names
`no-store` or `private` without field names; a cacheable policy such as
`public, max-age=600` is replaced, and so is `private="x-user"`, which keeps
that field alone out of a shared cache.

The attributes default to `HttpOnly`, `SameSite=Lax`, `Path=/` and `Secure`
(`with_secure(false)` for development over plain HTTP); *Cookies,
fingerprinting, hijack detection* covers each. `Sessions::with_ttl` sets the
lifetime; the default is twenty-four hours.

The cookie carries nothing of the user's identity or session state. The
server does not keep the id: the layer hashes it to the session's key
(`SessionKey`, SHA-256 of a fixed tag and the id), which names the row in the
store, the registry entry, and the session in audit records and logs. None of
them yields a value a cookie could carry.

### The session store

Each row in the session store holds:

- The session's key (the primary key): 64 hexadecimal characters, a
  digest of the session id, never the id.
- The serialised `SessionData` (covered below), sealed when the store
  encrypts.
- The expiry timestamp (a column in SQL, the key's TTL in Valkey).

Nothing else is a column, but for a legacy `data` column in SQL that is
written empty. The fingerprint, the write revision and the time
of the last write are inside the serialised data; no row has a created-at or
updated-at.

`SessionData` is the application's view of the session:

```rust
# use axess::authn::DeviceId;
# use axess::session::EndingClaim;
# use axess::{AuthState, Timestamp};
pub struct SessionData {
    pub version: u8,                   // see Schema migration
    pub auth_state: AuthState,         // see Part II
    pub fingerprint: Option<String>,   // HMAC of the binding material
    pub device_id: Option<DeviceId>,   // set by the DeviceResolver, if any
    pub device_proven: bool,           // this request's answer; never stored
    pub custom: serde_json::Value,     // application data
    pub revision: u64,                 // raised by every write
    pub touched_at: Option<Timestamp>, // when the row's lifetime was last re-armed
    pub ending: Option<EndingClaim>,   // the layer's claim to end it
    // ... `key_binding`, and `device_key` and `key_proven` (never stored).
}
# axess_check_book::same_struct!(axess::SessionData => .. SessionData {
#     version, auth_state, fingerprint, device_id, device_proven, custom, revision, touched_at, ending,
# });
```

- `auth_state` is the state-machine variant: `Guest`, `Identifying`,
  `Authenticating`, `Authenticated` or `PendingWorkflow`.
- `fingerprint` is the HMAC of what the configured `SessionBinding`
  extracted, set at the first transition out of `Guest` and compared on every
  later request.
- `device_id` is what the `DeviceResolver` returned, if one is configured.
- `custom` is one `serde_json::Value` that axess keeps as a JSON object and
  edits by key: `set_custom`, `get_custom` and `take_custom` address one key
  each, a concurrent write is merged key by key, a login clears every key but
  those named with `with_preserved_custom_keys`, and the names that begin with
  `axess.` are the library's own. Two of them, `axess.login.claim` and
  `axess.oauth.login_tenant`, are records of the login itself, which no edit by
  key or closure sets, takes or removes. `Sessions::with_max_custom_bytes` caps it, and an edit the
  session's row could not hold is refused at the call (*Session backends*).
- `version` lets the data shape change (see *Schema migration*).
- `ending` is the layer's own; the load hands a handler `None`.

There is no cached principal: the resolver runs per request against
`auth_state`, so a revoked session never serves a stale identity.

#### The ending claim

The layer sets `ending` on the stored row between deciding to end a session
and removing it, so only one of several requests with the same cookie records
the ending. An `EndingClaim` holds when it was made, why the session ends,
the stamp of the first claim once a later request has taken the ending over
(`first_claimed`), and whether the audit row is written (`recorded`).

- A row with a claim younger than thirty seconds (`ENDING_CLAIM_LEASE`) is
  refused and left to the request that claimed it. The age is read on the
  clock of the request that meets the claim, as the distance between the two
  stamps: where the clocks of two nodes differ, a claim holds for the lease
  plus that difference, under a minute, and one stamped a lease or more ahead
  holds not at all.
- A row with an older claim is ended by the request that meets it, for the
  claim's reason. A claim whose sink refuses the audit row is taken back, and
  the session is served until the next request that ends it. When the claim is
  marked recorded, the request removes the row without a second audit row.
- A request already running when the claim was made, which writes the
  session afterwards, writes onto the claimed row and leaves the claim. The
  layer does not rotate the id of a claimed session; it discards the rotating
  request's changes with a warning.

#### Serialisation

The data is MessagePack, written by `rmp-serde` with each field under its
name: more compact than JSON, and a fixed wire format, so the bytes do not
depend on the `serde` version. Every backend stores the bytes as they are: a
binary column in SQL, the value in Valkey. The legacy
text column `data` is not read, and a row with no sealed bytes is refused as
undecodable. The format is the same in every backend, so switching
backends needs no re-serialisation.

### The AES-256-GCM envelope

The serialised bytes are sealed with AES-256-GCM before storage, under a
32-byte key loaded from a secrets manager at start.

The shape of one envelope:

```text
marker (4 bytes) | salt (16 bytes) | ciphertext (variable) | tag (16 bytes)
```

Each write draws a fresh salt through `SecureRng` and seals under a key
derived for that one record from the configured key, the salt and the AAD. A
reused AES-GCM nonce under one key breaks confidentiality and authenticity,
and random nonces under one key allow about 2^32 seals. A derived key seals
exactly one message, so the nonce is fixed and no budget applies.

A session blob is read in this form only. The same form with its record key
derived under the configured key itself, which 0.20.0 sealed, is refused with
an error that names the sweep that carries it over (see
[Sealed rows at rest](security.md#sealed-rows-at-rest)). A blob in another
layout, or with no binding, is refused whatever `LegacyBlobs` policy
the `SessionCrypto` carries; that policy applies to device rows and factor
secrets.

The additional authenticated data (AAD) is the label `axess.session.v2`, a
zero byte and the 32 bytes of the session's key. A blob from one session
therefore does not open in another session's row, even for an attacker who
can write the database.

`SessionCrypto::new(key)` builds an envelope with one current key.
`.with_previous_key(old_key)` keeps the old key for reads while new writes use
the new one. A store that opens a row under the previous key writes it back
under the current one, so a session moves to the new key when next read or
written. Remove the previous key once every session has been rewritten. The
*Operations runbook* covers the rotation sequence for the signing key and the
envelope key.

### The fingerprint binding

A captured cookie can be replayed from another browser, and nothing in the
cookie tells the server apart. The fingerprint binding adds that signal. It
is opt-in: a layer binds nothing until given a `SessionBinding`
(`with_binding`). At the session's first step out of `Guest`, the layer HMACs
the material the binding reads (the stock `UserAgentBinding` reads
`User-Agent`) under a key derived from the signing key and stores the digest.
Every later request recomputes it and compares in constant time.

A match proceeds. A mismatch runs the request as a guest under a new id, with
a `warn` line and a count on the session metrics; the stored session stays
for the client it is bound to. The comparison is exact. A binding that should
tolerate change (an address reduced to its network, a user agent reduced to
its major version) reduces the material before returning it.

A request that reaches a bound layer without the client address the edge
resolved (a layer of yours rebuilt it without its extensions) is answered 500
with an error line. *Cookies, fingerprinting, hijack detection* covers the
binding in full.

## How it runs

### The session layer

`Sessions` is the Tower middleware a session assembly of the stack applies
(`stack.guarded(routes).csrf(config).sessions(sessions, SessionPrincipals::session())`,
or `stack.session_without_csrf(routes).sessions(sessions, SessionPrincipals::session())`).
It threads the session through every request of the assembly, its fallback
included. One request, in pseudocode:

```text
async fn call(&self, req: Request) -> Response {
    // 1. Extract the cookie (or skip if absent → Guest).
    let cookie = extract_session_cookie(&req);

    // 2. Verify the HMAC (current key, then the previous one during a
    //    rotation), decode the session id and hash it to the session's
    //    key. A failure at this step or any of the next three is not an
    //    error: the request goes on as a guest under a freshly minted id.
    let session = verify_cookie(&cookie, &self.signing_keys);

    // 3. Load the session by its key. The store opens the envelope and
    //    decodes the data; the layer holds no encryption key.
    let data: SessionData = self.store.load(session.key()).await;

    // 4. For an authenticated session: the absolute age caps, then the
    //    registry. A session past a cap or gone from the registry is
    //    ended: claimed, recorded through the audit sink, then deleted.
    enforce_age_and_registry(&data, &self.config, &self.registry);

    // 5. Verify the fingerprint binding, when one is configured.
    check_binding(&data, &req);

    // 6. Resolve the device, when a resolver is configured, then wrap
    //    into a SessionHandle and insert it into the request extensions.
    let handle = SessionHandle::new(session, data);
    req.extensions_mut().insert(handle.clone());

    // 7. Run the handler.
    let response = self.inner.call(req).await?;

    // 8. If the session changed, write it back, by the verb that fits:
    //    - a rotated id: `cycle_if_revision` for a session the request
    //      loaded, `cycle` for one that was never stored;
    //    - a changed stored session: `update_if_revision`, merged with a
    //      concurrent write and tried again when the revision moved;
    //    - a fresh guest's first write: `save`.
    //    Then reissue the cookie when the session was created or changed.
    if handle.is_dirty() {
        write_back(&self.store, &handle).await;
        response.headers_mut().append("Set-Cookie", construct_cookie(...));
    }

    response
}
```

Step 5 catches replay. A mismatch does not stop the request: the stored
session is not used (the row stays for its client), the
`session_binding_mismatch` metric fires, and the handler runs as a `Guest`
under a new id. A route that needs a signed-in user then refuses the request
as its guard does (a redirect to login, or a 401).

Step 7 runs the handler, which reads or mutates the `SessionHandle` through
the `AuthSession` extractor; the dirty flag tracks the mutations.

A request without a trusted session cookie runs as a guest that exists only in
memory. It is stored, and a cookie set, only when a handler modified it, read
its id, or used the CSRF token (`CsrfFormToken` or `CsrfTokenIssuer`; in the
place of a session bound to a device key the issuer counts once it was asked
for a token, see [A request without its proof](device-bound-sessions.md#a-request-without-its-proof)), or when
it replaces a session the request presented: one the layer ended, or one whose
binding did not match. Set
`CsrfConfig::mint_on_every_request` for a single-page app that reads the CSRF
cookie without any handler touching the token.

Step 8 saves the session only when it is dirty, so a read-only request (a
dashboard, a metrics endpoint, an idle poll) does not write, except to re-arm
a session past half its TTL ([below](#when-the-session-expires)). The store sees
writes at the rate of state changes, not of requests.

A write-back can fail to store what the request left: the store fails,
concurrent requests keep writing or left no room for this one's custom data,
the session was ended or given a new id by another request meanwhile, or
custom data stored under a higher `max_custom_bytes` is past the present one
and is cleared, all but the record of the tenant provider the session logged
in through. The layer logs it and, by default, sends the handler's response
unchanged. A handler whose response
depends on the stored session, such as a redirect whose target reads what the
handler stored, calls `AuthSession::must_persist`: if the write-back does not
store the session as the request left it, the response is a 500, logged at
`error`. The OAuth begin does this, since the IdP sends the user back to a
callback that reads the ceremony from the session, and so does
`begin_signup`, whose mailed secret only that session takes.

### The dirty flag

`SessionHandle` carries a dirty flag, set by every method that mutates the
session (`set_authenticated`, `clear`, `set_custom`, the orchestrated
`begin_login` and `verify_factor` paths). Reads through the typed accessors
(`is_authenticated`, `user_id`, `get_custom`) do not set it. At step 8 a clean
handle is dropped; a dirty one is serialised, sealed, written and its cookie
reissued.

A `Set-Cookie` header goes out when the session was created, when it was
modified and stored, when a cookie signed with the previous key was presented,
and with the half-TTL re-arm. No other unmodified request sets one, which
keeps responses cacheable.

### Rotating the session id

The library rotates the id at the transitions that change whose session it is
or how it was authenticated: the
start of a login (`Guest` to `Identifying` or `Authenticating`, against
fixation), the completion of a factor chain (a login, and a step-up through
`verify_factor`), a workflow step, the OAuth callback, the start and end of an
impersonation, logout, and a request that failed the fingerprint binding.
Ordinary reads and writes do not rotate.

For a boundary the library cannot see, call `AuthSession::regenerate` before
responding. The list below follows OWASP ASVS V3, the OWASP Session
Management Cheat Sheet and NIST SP 800-63B on transitions between
authenticator assurance levels (AAL1: one factor; AAL2: a second; AAL3: a
hardware authenticator).

| Boundary | Rotate session id? | Also revoke sibling sessions? |
|---|---|---|
| Primary login | automatic | optional |
| Logout | automatic (id invalidated) | depends |
| MFA factor added (TOTP, WebAuthn, recovery codes, …) | yes | optional |
| MFA factor removed or disabled (AAL drops) | yes | recommended |
| Password / primary credential change | yes | **strongly recommended** |
| Step-up to a higher assurance level | automatic through `verify_factor`; yes for a path of your own | no |
| Account recovery flow completion | yes | yes |
| Impersonation start / stop | automatic | no |
| Role grant / revoke, scope change | yes | depends on direction |
| Tenant switch in a multi-tenant deployment | yes | no |
| Profile edit, theme change, factor *config* tuning | no | no |

Rotating defeats fixation (an id planted before the boundary becomes useless)
and keeps a cookie stolen at AAL1 from riding the new AAL2 session.

### Ending the user's other sessions

Revoking sibling sessions matters most on a credential change, where another
device's session from before the change must be cut off.
`RequestAuthnService::invalidate_other_sessions` does it. Change the
credential, then call it with the key the registry holds the session under,
`session.registered_key().await` (`ReadOnlySession::registered_key`):

- It ends every other session the registry holds for the user, in one
  step of the registry, so a session that registers or moves to a new key
  while the call runs is ended with the rest or came after the step. A
  refresh or sign-in whose checks ran before the step and that registers
  after it is refused by the registry, and a sign-in that began against the
  old credential by its own check of the credentials as well.
- Before that, it revokes every refresh token of the user, on every device, the
  caller's own included, when the service was built with
  `with_refresh_store`: a refresh token mints a session, so one issued
  before the change would outlive it. Issue the caller a new one after
  the call. `invalidate_other_sessions_keeping_refresh_tokens` ends the
  sessions only, for a deployment that revokes tokens by a rule of its
  own; without `with_refresh_store` the service cannot reach the tokens
  at all.
- It writes one audit row, and its `OtherSessionsError` says when the
  registry did not confirm the sessions ended, when the tokens could not
  be revoked, when the row could not be written, or, with
  `OtherSessionsError::CallerEnded`, that the caller's own session was
  ended with the rest. It does not convert into `AuthnError`: a handler
  matches the variant and decides what it answers, so what was done and
  what was recorded are not lost on the way.

It does not touch the kept session, the user's device records, or
tokens an identity provider issued.

`ReadOnlySession::registered_key` names the key the registry holds, before or
after `regenerate` or `RequestAuthnService::rotate_session` in the same
handler. The registry holds the key the request arrived with (or the key a
login in the request registered) until the response is written, when the
layer moves the entry. `ReadOnlySession::session_key` after a rotation names
a key the registry does not hold yet, and the call is then refused with
nothing ended.

The caller is kept when its request holds the key the registry holds. If
another request of the same session rotated it first, the session to keep
cannot be told from a copy of its cookie, so every session of the user is
ended, the caller's included; the call answers
`OtherSessionsError::CallerEnded`, and the person signs in again. A rotation
moves only a session the registry still holds, so rotating never revives an
ended session. `SessionRegistry::invalidate_user` ends the caller's session
with the rest.

No library hook decides these boundaries: one on `FactorStore::save_factor`
would miss un-enrolment, password changes and role grants, and misfire on
factor-config tuning. Call `regenerate` in the handler that knows.

## Ending a session

### When the session expires

Two expiries apply. The browser enforces the cookie's `Max-Age` and stops
sending it after the TTL. The server enforces the store's expiry timestamp: a
row past it reads as expired, or the cleanup removes it. The second covers a
captured cookie replayed after the session should have ended.

The expiry slides: every write moves the expiry to a full TTL from now. A
session idle for the TTL expires; one written at least once per TTL does not
(the absolute cap below still ends a signed-in session).

A read-only request keeps the session alive without a write per request. Each
write stamps `SessionData::touched_at`. A stored session whose stamp is older
than half the TTL is re-armed by its next request: the row's expiry moves out
by a full TTL and the response reissues the cookie with a fresh `Max-Age`. A
session within half its TTL costs no write and sets no cookie. The re-arm is a
compare-and-swap on the revision, so it never overwrites a concurrent write;
when it loses, that write has already re-armed the row. A session without the
stamp is re-armed on its next request.

A signed-in session also ends at a fixed age, whatever its activity: 7 days
after login by default. Change it with
`Sessions::with_max_session_age(Some(age))` (or `max_authenticated_age` on the
config builder), or lift it with `with_max_session_age(None)`. On the next
request after the cap, the session is deleted and the request runs as a new
guest. The age runs from the login (`signed_in_at`) on the layer's clock
(`with_clock`). A step-up or an id rotation does not reset it; recency checks
read the step-up's own time (`authn_time`). An impersonated session is capped
at 1 hour from the start of the impersonation (`with_max_impersonation_age`;
`None` lifts it). A session in the middle of a step-up is held to both caps.
A login or an impersonation dated more than a minute ahead of the clock, which
was set back since, is ended as one past its cap: how old it is cannot be told.

### Revocation

Revoking a session (suspending the user, a completed password reset,
`invalidate_user_sessions`, the per-user session cap, an administrator kick,
log out everywhere) removes it from the **session registry**. That alone
leaves the stored row and the cookie. The session layer notices at the next
request, on every route, before any gate runs:

- `Sessions` consult the registry they were built with
  (`AuthnService::sessions(store, key)` takes the service's;
  `Sessions::new(store, key, registry, audit)` the one given) for every
  authenticated session, and every session in a step-up, on every request,
  whatever guards the route. A login in progress is not registered yet and
  is not checked. A session the registry no longer holds is recorded through
  the audit sink and deleted, and the request runs as a new guest with a
  replacement cookie. When the registry cannot answer,
  `with_unknown_liveness` decides: by default the request is a guest and the
  row is left; `Accept` trusts the stored session. A session store that
  does not answer leaves the request a guest as well. Such a guest is
  marked: `ReadOnlySession::is_unverified` answers `true`, and a gate that
  would refuse a guest (401, a redirect to the login, a predicate's own
  answer) answers 503 with a `Retry-After` instead, so nobody is told that
  they are signed out because a store was down. The guest is never stored:
  whatever the handler writes is dropped with a line at `warn`, no session
  cookie is set, and the client goes on with the session it has. Every call
  of the service that begins or completes a sign-in, a step-up, a sign-up, an
  impersonation or a change of a credential refuses it with
  `AuthnError::SessionUnverified` (503; the OAuth calls with
  `OAuthError::SessionUnverified`) before it asks a store anything, so no
  factor is spent and nobody is told that they are signed in as someone else
  than the session says. CSRF answers a state-changing request of such a guest 503
  as well, before any handler runs, and does not count it as a refusal. A
  handler that must not lose its write calls
  `AuthSession::must_persist`, and its response becomes a 503 with a
  `Retry-After`. A sign-out of such a guest takes the cookie from the
  browser and answers `AuthnError::SessionNotEnded` with the session that is
  still stored, never `Ok`; `RequestAuthnService::end_unchecked_session` ends
  it once the stores answer. A sign-out sent as a `POST` to a
  guarded assembly is answered 503 by CSRF first, and changes nothing. The check costs one
  registry call per authenticated request, two for an impersonated session.
- `AuthGate::authenticated()` checks only the session's own state. Under
  such a layer that is enough: a revoked session is a guest by then.
- `AuthGate::live(validator)` consults the registry itself and answers 401. A
  session the registry no longer holds also ends as the layer ends one:
  claimed, recorded and deleted, and the request goes on under a new id. When
  the registry, or the identity store the validator asks for the tenant, does
  not answer, the gate ends nothing and answers 503, whatever
  `with_unknown_liveness` says.

`Sessions::without_registry_insecure` builds sessions with no registry and
logs an error. Under those, a revoked session still passes
`AuthGate::authenticated()`, and revocation reaches only routes behind a
validator: gate them with `AuthGate::live(authn.session_validator())` (add
`.redirect_to("/login", "next")` for a page). Every `require_authz!` gate asks
the validator its `AuthzGates` handle holds in the same way.

#### Audit rows for ended sessions

The layer writes an audit row for every session it ends: revoked, past an
absolute age cap, because a rotation of its id could not be kept, because the
registry could not track it, because a device key it requires was not bound,
or because its tenant was not confirmed. The sink
is the service's `authn.session_end_audit()`, which `AuthnService::sessions`
passes, or the fourth argument of `Sessions::new`. The row is written before
the session is removed: while the sink fails, the session is refused and stays
stored, and the next request that presents it tries again. Once the sink has
answered, the claim is marked recorded, so a request that finishes an ending
whose removal failed writes no second row. A rotation that fails is the
exception: while the row is intact and the sink fails, the session stays as
it was under its old cookie, and a store that lost the row in the failed
rotation leaves a session whose ending is recorded after the fact. A session
revoked while a request rotated it, whose row the store cannot read at that
moment, gets no row of the layer's own: the registry refuses it and no cookie
names it, so no request presents it again, the revocation's own row stands for
its end, and its row lapses with its lifetime. *Audit events* lists the rows.
`UnrecordedSessionEnds::insecure()` records nothing, for a deployment that
chooses that.

The ending at the load, and the final write of a request, run in their own
tasks. A sink or store that panics there does not take the request down: the
panic is logged at `error`, a session being ended is refused and the request
runs as a guest, and a request whose final write panicked gets its handler's
response without a session cookie, or a 500 under `AuthSession::must_persist`.
A claim the panic left lapses by itself.

#### Rotation and the registry

When a handler rotates an authenticated session, or one in a step-up, with
`regenerate`, a layer with a registry moves the registry entry to the new key
in one step, after the row has moved. `RequestAuthnService::rotate_session`
asks for the same rotation: the layer moves the entry, in its own registry or,
under `Sessions::without_registry_insecure`, in the service's. With no layer at
all the method moves it in one call. A session found gone from the registry is
ended through the ending protocol, with its audit row. A WebSocket under a
`RevocationAwareSocket` follows the move: another request's rotation does not
close it, and it closes when the rotated session ends.

A session the layer ends, for any reason, leaves the registry: it is no longer
listed by `AuthnService::active_sessions` or counted by the session limit, and
a socket watching it is told. So does a session a request signs out, or signs
in as another person.

The entry follows the row: the request that moved, replaced or ended a
session's row disposes of its entry, and a request that finds the row moved by
another leaves the entry alone, unless it was asked to sign the session out: a
sign-out follows the session to its new key and removes the row and the entry
there. The registry says where the session went. Under
`Sessions::without_registry_insecure` the rotation leaves a guest's row under
the old key that names the new one, for the lifetime of a session; no load
serves it, and it names no session id.
Of several requests that finish a login on one session, one claims the row for
thirty seconds at most (longer by the difference of the clocks, where two
nodes read the row) and goes on; the others are answered
`AuthnError::NoFlow`, set no cookie and leave the session as it is.

A login is registered before its session is stored, and its entry is pending
until then: it is valid and can be ended, and it is neither listed nor counted.
Once the session is stored the login stands, and the session limit ends the
user's oldest sessions. A login that comes to nothing ends nobody's session.

#### Ending sessions through the service

`RequestAuthnService::invalidate_user_sessions`, `invalidate_session`,
suspension and a password reset remove the registry entries and, when the
service was given the session store with `with_session_store`, delete the rows
too. Every kick names who acted with an `Actor`: `Actor::Admin(&id)` for an
administrator, `Actor::System` for a sweep and for a user who signs themselves
out everywhere. A registry that cannot carry
the revocation out is an error to the caller, and no audit row claims
otherwise. `AuthnServiceBuilder::build` warns when no registry is attached,
since without one none of these end an existing session.

### Custom data at login

Becoming authenticated clears the session's `custom` data, however the login
completes (a password, a factor chain, a passkey, an OAuth callback, an
impersonation), so state an anonymous visitor planted does not reach the
signed-in session. The login service's own flow key survives its own
transition. To keep something set before login (a post-login destination, a
chosen locale), name its keys with
`AuthnServiceBuilder::with_preserved_custom_keys`; names match exactly, and
nothing is kept by default.

A step-up keeps the custom data. Its session was signed in when it began and
stays the same person's. What another request of that session stores while the
step-up completes moves to the new id with the rest.

### Single-use values

`AuthSession::take_custom` hands a value to exactly one request. The removal
is written as a compare-and-swap on the revision before the value is
returned, so of any number of requests (on any node) holding the same stored
session, one gets the value and the rest get `None`. A store that cannot
answer gives `None` too: a one-shot ceremony starts again, never runs twice.
Every other write is a compare-and-swap merged key by key with the write it
lost to, so a request that loaded the session before the take does not put the
value back unless it set the key anew.

### Cancelled requests

The layer finalises the session in its own task. A request dropped
mid-handler (the client went away, a timeout fired) still has the session
state the handler reached written, so a logout that lost its connection does
not leave the row `Authenticated`. A sign-in is the exception: one whose audit
row was not written yet is not stored, and the session ends as a guest's,
whatever it was before.

The task runs on the runtime the request is dropped in; for a request dropped
outside any runtime context, on the runtime the `Sessions` were built in,
while it runs. Where neither exists, what the handler wrote is not saved, a
registry entry it made stays until the registry's entry lifetime passes, and
an `error` is logged.

### Session cleanup

Axess starts no background task: the application removes expired sessions.

- The SQL stores have `cleanup_expired`, which deletes rows past their
  expiry, and `spawn_cleanup_task(interval)`, which runs it in a loop. The
  [`examples/sqlite/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/sqlite)
  application writes the loop out in its `main.rs`, hourly.
- Valkey writes each row with a TTL and removes it itself.

With millions of sessions, delete in batches (a limit clause in a loop), so
no long transaction locks the table.

## Further reading

*Backends: SQLite, Postgres, MySQL, Valkey* covers the four session stores.
*Cookies, fingerprinting, hijack detection* covers the cookie attributes, the
fingerprint and the trusted-proxy configuration. *Schema migration* covers
`SessionData::version`. *Operations runbook* covers signing-key and
envelope-key rotation.
