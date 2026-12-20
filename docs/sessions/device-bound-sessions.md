# Design: device-bound sessions

Status: built in part, behind the `device-keys` feature; this page describes
the whole design, and [What is built and what is not](#what-is-built-and-what-is-not)
separates the two. The browser front-end follows the W3C editor's draft of
Device Bound Session Credentials dated 9 November 2026. No browser has run
against it yet: [The browser front-end and the draft](#the-browser-front-end-and-the-draft)
lists what matches and what is open.

## The gap

A session is a bearer cookie. `__Host-axess.sid` carries the session id and
an HMAC over it, and whoever presents the pair is the session. A session that
is not bound to a device key has four protections against a copy of that
cookie taken off the device (malware that reads the browser's cookie store,
a stolen backup, a proxy log that kept the `Cookie` header):

- **The fingerprint binding**, when the adopter configured one with
  `Sessions::with_binding`; none is configured by default. The one that
  ships, `UserAgentBinding`, compares a header the thief copies together with
  the cookie.
- **The lifetime.** 24 hours sliding and 7 days from authentication by
  default. The thief's own requests keep the sliding half alive.
- **Revocation** through the registry, once somebody knows there is
  something to revoke.
- **Recency gates.** A policy that asks for a recent factor, the
  passkey-change rule and every step-up still stop the thief, who has no
  factor.

So a copied cookie is the user's session, on every route that asks for no
fresh factor, for up to seven days.

The device token is the same kind of secret. `__Host-axess_device` holds a
random token whose digest is on the device row (`DeviceBinding::Cookie`), and
a request that presents it is answered `BoundDevice::Proven`. It sits in the
same cookie store as the session cookie, so whoever copied one copied the
other. On the thief's machine `ReadOnlySession::proven_device` answers the
victim's device, and the per-account lockout exempts it when the row is
`Seen` or `Trusted`. For a device without a key, "proven" means "holds the
token"; it does not mean "is the machine".

A refresh token is single-use and its family is revoked when a rotated-out
token comes back, so theft is detected at the owner's next refresh. Until
then the thief who refreshed first holds a working session, and the
`device_info` string that binds the token is a value the thief copied too.

## What binding answers, and what it does not

The client generates a key pair where the private half can be used and
cannot be read: a TPM, a Secure Enclave, a platform key store. A browser
makes the P-256 key the server offers it (`ES256`); an app may make a P-384
key (`ES384`) or a P-256 one. The server
keeps the public half on the device row. From then on the long-lived cookies
are not enough. A session bound to the key is served, and the device counted
as proven, only for a request that also proves the key. A browser proves it
with a short-lived proof cookie, which is minted only against a signature by
that key over a challenge the server chose. An app that signs every request
proves it with a signature over that request.

It answers:

- **A copied cookie store replayed from another machine.** Without an
  unexpired proof cookie the session cookie is worth nothing. With one, it is
  worth the rest of that cookie's life: at most `proof_ttl` plus
  `acceptance_grace`, 10 minutes 30 seconds by default, in place of seven
  days.
- **A copied device token.** Where keys are enforced, a device that has a key
  is never proven by its token, so the copy earns no lockout exemption and no
  shortcut past a step-up.
- **A copied refresh token.** A refresh given the key service
  (`Refresh::device_key`) refreshes the token of a keyed device only with a
  proof by the key, and presenting the token without one revokes its family.
  A refresh given the device store and no key service refuses such a token
  (`RefreshError::KeyCheckMissing`). See
  [With refresh tokens and the family cascade](#with-refresh-tokens-and-the-family-cascade)
  for the one call that refreshes it unchecked.
- **Slow revocation of a device.** Revoking a device stops its proofs, so its
  bound sessions stop being served within the same window. A session that is
  not bound outlives `revoke_device`.

It does not answer:

- **Malware that stays on the device.** The key cannot be exported, and it
  can be asked to sign by anything that runs as the user. Binding turns
  "copy once, use anywhere, for days" into "stay on the machine", and no
  further.
- **Malware present when the key is registered.** Registration is trust on
  first use. The browser protocol carries no attestation, so the server
  cannot tell a hardware key from a software key an attacker generated.
  [Registering a key](#registering-a-key) narrows the opening and does not
  close it.
- **The window.** A proof cookie is a bearer value for its own lifetime. A
  request proof is one for the single request it names, from the moment it
  is made until it is used or its lifetime ends.
- **Script in the page, cross-site requests, fixation.** Unchanged; each has
  its own layer.
- **A party that can write the stores.** It can replace the public key on a
  device row, as it can rewrite `auth_state` on a session row. The
  sealed stores refuse a row they did not seal; an unsealed one trusts it.
- **Long-lived connections.** A WebSocket or an event stream is checked at
  the upgrade, as the fingerprint binding is, and not again.
- **A client with no support, under the `Prefer` policy.** It keeps a bearer
  session and a device proven by its token.

## The model

A **device key** is the client's key pair; the server holds only its public
half. A **proof** is a compact JWS the key signs over a server **challenge**.
The **proof cookie** is the short-lived cookie a verified proof buys. A
session is **bound** when its row names a device, that device's key and the
person the binding was made for (`SessionKeyBinding::owner`), and that
person is the one at the session's browser: the signed-in user, or the
administrator while the session is an impersonation
(`SessionKeyBinding::in_force_for`). A binding made for another person binds
nothing. Every reader asks for the binding in force
(`SessionData::key_binding_in_force`), and the layer drops a binding that is
not in force from the row at the next write.

The key belongs to the device row, not to the session. A browser registers
once, and a later sign-in on it needs no registration round trip and has no
first-use opening. If the request that completes the sign-in proved the device by its key and
the device is the signed-in user's, that request binds the new session.
Otherwise the first later request that proves the user's own device by key
binds it. The alternative, a key per session, is the first
of the [Decisions](#decisions).

A layer **enforces keys** when it was given a key service whose policy is not
`Off`.

The invariants:

1. The private key never reaches the server, and nothing the server stores
   lets anyone mint a proof.
2. A proof cookie is minted only in the response to a request that carried a
   valid signature by the device's registered key over that device's current
   challenge (at registration: by the key being registered, over the offer).
3. A challenge is accepted once.
4. Under a layer that enforces keys, a device that has a key is never proven
   by its token alone.
5. A layer that enforces keys serves a bound session only to a request that
   proves the session's device and key: by a valid proof cookie or, where
   request proofs are taken, by a proof made for that request. A layer that
   cannot check a key (one given no key service, or a build without the
   feature) runs such a request as a guest. The policy `Off` is the one way
   to serve a bound session as a bearer session. A bound session is never
   unbound; it ends.
6. A key is registered only against an offer, and an offer is made only to a
   signed-in session whose login is no older than `registration_window`, for
   the device that request proved by its token, on one response per login.
7. No decision about an offer, a challenge or a proof cookie reads the
   client's clock. A request proof is the exception: its `iat` is the
   client's clock, held to the injected clock.
8. Every time comparison reads the injected `Clock`, and every random value
   comes from the injected `SecureRng`.

## The protocol

Two front-ends carry the same three steps (register, prove, present). The
browser front-end is the W3C Device Bound Session Credentials draft, in which
the browser does the work unprompted. The app front-end is a proof in the
shape of RFC 9449 (DPoP) that an app sends itself. They differ in the headers
and in the claims of the proof, and in nothing the server stores.

The exchanges below show the browser front-end, as the editor's draft of
9 November 2026 lays it out. The names, the status codes and the header-value functions are in
`axess_factors::key_proof::browser_draft`; the `<tenant>.<device>`
identifier and the composition of the description are written in the
session layer.
The draft defines the two request headers as structured-field strings, the
text in double quotes, and its own algorithm appends the bare value; both
forms are read, and the exchanges show the quoted one.

### Registering a key

```text
POST /login                                   (the request that completes a factor)
  <- 303
     Set-Cookie: __Host-axess.sid=...

GET /                                         (the first request of the signed-in session)
     Cookie: __Host-axess.sid=...
  <- 200
     Set-Cookie: __Host-axess_device=...
     Secure-Session-Registration: (ES256);path="/axess/device-key";challenge="<offer>"
     Cache-Control: no-store

POST /axess/device-key                        (sent by the browser itself)
     Cookie: __Host-axess.sid=...; __Host-axess_device=...
     Secure-Session-Response: "<proof: ES256, public key as a JWK, jti=<offer>>"
  <- 200
     Set-Cookie: __Host-axess_device_proof_1a2b3c4d5e6f7a8b=...; Max-Age=600
     Secure-Session-Challenge: "<first challenge>";id="<tenant>.<device>"
     { "session_identifier": "<tenant>.<device>",
       "refresh_url": "/axess/device-key/refresh",
       "scope": { "origin": "https://app.example", "include_site": false },
       "credentials": [ { "type": "cookie",
                          "name": "__Host-axess_device_proof_1a2b3c4d5e6f7a8b",
                          "attributes": "Path=/; Secure; HttpOnly; SameSite=Lax" } ] }
```

**The offer.** After the handler has run, the layer adds the registration
header when all of these hold:

- the policy is not `Off`;
- the session is signed in (`Authenticated`, or in a step-up of that
  session) and its `signed_in_at` (when its login completed, which a
  step-up, an impersonation and an id rotation keep) is no older than
  `registration_window`;
- the request's device was proven by its token and has no key;
- this is the request on which the session came to hold both its login and
  that device.

The device condition covers a device the resolver created on this request and
an existing keyless device alike.

The offer therefore rides on one response per login. A step-up, begun or
finished, keeps the login's time and is offered nothing: its window is the
login's, which has had its offer. A new browser has no device while it is a
guest, so the offer rides on the response to the first request of the
signed-in session, the request that creates the device, as the exchange
above shows. Where the
request that verifies the factor already proved a keyless device by its
token (a returning browser, under a resolver that has a tenant for a guest),
the offer rides on that request's response. Every later response inside the
window carries none, so presenting the session and device cookies again does
not fetch it. The response that carries it is kept out of shared caches: it
is marked `Cache-Control: no-store`, unless the handler already marked it
`no-store` or `private`, and `Vary: Cookie`.

The offer's challenge is not stored. It is `v1.<expires>.<mac>`. The MAC is
HMAC-SHA256 under a sub-key of the session signing key over four values: the
session's key (the 32 bytes of the digest that names it in the store, never
the id its cookie carries), the tenant, the device id and the expiry. The
expiry is `signed_in_at` plus `registration_window`. It is good for one session and one device until the
window closes, and making an offer writes nothing.

**The registration.** The registration path is one of the two routes a
session assembly's `device_keys(..)` mounts among its routes, inside the
session layer. The layer marks a `POST` to either path, and the guarded
assembly's CSRF step, between the session layer and the routes, lets a
marked request through without a token:
the signature over the offer is what authenticates it. The registration
refuses unless all of these hold: the session cookie verifies and loads a
trusted, signed-in row (`Authenticated`, or in a step-up of that session)
whose `signed_in_at` is inside the window; the session's device is the one
the offer was made for; and the offer's MAC and expiry hold. Then it verifies the proof: size bound, an `alg` its shape
takes (`ES256` for a browser; `ES384` or `ES256` for an app), the expected
`typ`, a public key on the curve of that `alg` (P-256 or P-384) with no
private member, the signature under that key, and the challenge claim equal to the offer in constant time.
An app's proof must also name the method and the URL (`htm`, `htu`). The
browser's is bound to its endpoint by the offer alone, because the draft's
proof carries no audience claim; the constant
`PROOF_AUDIENCE_CLAIM` is where that is decided. Last, it reads the
device row: a device another user owns is refused, and one with no owner is
claimed for the session's user by `DeviceStore::claim_owner` before it takes
the key.

On success it makes two writes, in this order:

1. The device row gains the key through `DeviceStore::replace_bindings`,
   with the bindings it read as the expected value. Two registrations that
   race cannot both land, a `Revoked` row gains nothing, and a device that
   already has a key refuses a second.
2. The session row gains its binding if it has none, as a compare-and-swap
   on its revision merged like any other session write. A session that is
   already bound (to another device's key) keeps its binding. The session
   is read again under its lock once the device row is written, and is bound
   only if its user, its tenant, its impersonating administrator and its
   device are still the ones the registration read before that write;
   otherwise it is left unbound and the device keeps its key.

If the second write fails, the device has a key and the session is not
bound: under `Prefer` the session carries on as it was, and under `Require`
it ends when the window closes. If the response is lost after both writes,
the session is bound and the browser holds no proof, so it is signed out.
Either way the browser never learned of the key its device row now requires,
and that row is not proven from this browser again. Its next sign-in is given
a new `Unknown` device, as a sign-in without a valid token is, and the offer
with it; the orphaned row ages out through the retention sweep and the cap on
`Unknown` devices.

Three things narrow the first-use opening: an offer exists only for the
registration window after a login; it is delivered on one response, in a
header and never in the cookie jar; and it is bound to the session it was
made for. A thief who copies the cookie store after that response holds no offer,
is handed none by presenting the copied cookies, even inside the window, and
so cannot register a key of their own on the victim's device or bind a
stolen session to one.

### The proof cookie

```text
__Host-axess_device_proof_<16 hex of SHA-256("<tenant>.<device>")> =
    v1.<tenant>.<device>.<base64url(thumbprint)>.<expires>.<base64url(mac)>
```

The MAC is HMAC-SHA256 under the sub-key of the session signing key that
also signs offers, over a domain label of its own followed by the tenant id,
the device id, the key's thumbprint and `expires`, each of the four
length-prefixed. An offer's MAC starts with another label, so neither value
passes for the other. Verifying a proof cookie is a MAC and a comparison
with the clock: no store is read. The sub-key is derived for the current and
the previous signing key, as the cookie and fingerprint sub-keys are, so a
signing-key rotation does not cost every browser a failed request.

- `Max-Age` is `proof_ttl`. The server accepts the value until `expires`
  plus `acceptance_grace`, which covers a request in flight when the
  browser's timer fires. `Max-Age` is a duration, so the two clocks need not
  agree on the time of day.
- `Secure`, `HttpOnly`, `Path=/`, and the `SameSite` value of the session
  cookie. It must travel wherever the session cookie travels: a proof cookie
  stricter than the session cookie would make every arrival from another
  site look like a stripped binding.
- The expiry is inside the MAC, so a copy does not outlive its own expiry
  however often the owner's browser refreshes. The session cookie cannot be
  the short-lived credential because its value does not change.
- The name carries the first 16 hexadecimal digits of the SHA-256 digest of
  the tenant and the device id, so that two devices registered in one
  browser profile keep separate proofs whatever shape the ids have (see
  [A browser shared by several accounts](#a-browser-shared-by-several-accounts)).
  Nothing in the name reads back as the id.
- Where request proofs are taken, a registration in the app shape sets no
  proof cookie (see [The app front-end](#the-app-front-end)).
- A secure configuration's name starts with `__Host-`, in that case, and
  `validate` refuses one that does not: no other host of the site can then
  set a cookie under it. A browser that matches cookie prefixes
  case-sensitively gives `__host-` no protection.
  `DeviceKeyConfig::insecure_for_local_development` names it
  `axess_device_proof`, since a browser drops a `__Host-` cookie on plain
  HTTP.

### Refreshing the proof

```text
POST /axess/device-key/refresh                (browser: the proof cookie ran out)
     Sec-Secure-Session-Id: "<tenant>.<device>"
     Secure-Session-Response: "<proof: ES256, jti=<challenge>>"
  <- 200
     Set-Cookie: __Host-axess_device_proof_1a2b3c4d5e6f7a8b=...; Max-Age=600
     Secure-Session-Challenge: "<next challenge>";id="<tenant>.<device>"

  or, when the proof is absent or its challenge is not the current one:
  <- 403
     Secure-Session-Challenge: "<current challenge>";id="<tenant>.<device>"
```

The refresh names a device, not a session, and needs no session cookie: a
signed-out browser keeps its proof fresh, so the request that signs the user
in is already proven.

1. The identifier gives the tenant and the device; a request without one is
   refused with 400 (`REFRESH_REFUSED_STATUS`). A final refusal at this path
   is never 403: the draft has a browser answer a 403 by sending the same
   refresh again with the challenge it holds, and end its session on any
   other status from 400 to 499 except 407 and 429. The row is read with `DeviceStore::load_fresh`, past any
   cache. A missing row, a `Revoked` row and a row with no key get one and
   the same answer: the session has ended, and the proof cookie is expired.
2. With no proof, or a challenge claim that is not the row's current
   challenge, the answer is the current challenge. Nothing is written,
   unless the current challenge is older than `challenge_ttl`: then it is
   replaced first, by the same compare-and-swap.
3. Otherwise the signature is checked under the stored key. The structure,
   `alg` and `typ` were checked before the row was read, and a value that
   fails them is answered 400 with no row read. The key in the proof, if it
   carries one, is ignored.
4. A valid proof rotates the challenge with `DeviceStore::replace_bindings`
   (a new random challenge, the time of the proof) and only then mints the
   cookie. `BindingsUpdate::Conflict` means another writer changed the row:
   the service reads it again and, if the challenge moved, answers with
   the new one.
5. A proof that names the current challenge and whose signature does not
   verify, or that an app made for another method or URL, is refused with
   400, recorded as `Suspicious` and counted. Nothing is revoked: the caller has
   gained nothing, and the device row belongs to the victim.

The session row is not touched by a refresh. The cost is one device-row
write per `proof_ttl` of activity per device, the same order as the sighting
write the lifecycle already makes every five minutes.

### What each request is checked for

Under a layer that enforces keys, the request path is:

1. Load the session (cookie, row, registry, age caps, fingerprint).
2. Verify the request's proof cookies. The cookie named for the device a
   bound session is bound to is read first; then the others. A value that
   does not parse as a proof cookie is skipped and costs nothing, and at most
   eight MACs are checked, so cookies another page set beside the bound
   device's cannot push its proof out. Each valid one
   is a key the request proved: tenant, device and thumbprint. Where request
   proofs are taken, a proof in the `DPoP` header of a request off the two
   key paths is verified too (see [The app front-end](#the-app-front-end)).
   What a request proved is its own answer and is never stored, like
   `SessionData::device_proven`.
3. If the row is bound by a binding in force for the person at its browser
   and none of the proven keys is exactly its tenant, device and thumbprint,
   the request does not run as that session. It runs
   as a fresh guest, the row is left alone and the client's cookie is not
   cleared.
4. Under `Require`, a signed-in row (`Authenticated`, or in a step-up of
   that session) that is not bound (a binding made for another person
   counts as none) and whose `signed_in_at` is older than
   `registration_window` is ended as a row past its age cap is: claimed
   with a compare-and-swap on its revision, recorded through the layer's
   `SessionEndAudit` (reason `key_binding_required`, the administrator as
   actor for an impersonation), then deleted, in a task of its own. Of
   several requests that carry the cookie one ends it; a sink that fails
   leaves the row stored, and the next request tries again. The request
   runs as a fresh guest either way.
5. Resolve the device. The resolver is handed the proven keys. A device with
   a key is answered `Proven` only when one of them is its own. With a valid
   token and no such proof, the answer depends on the request: for a
   signed-in session whose row already names the device, the kept device
   (`ResolvedOrKept::Kept`, recognised and not proven); for a guest, no
   device at all; for any other signed-in request, a new `Unknown` device. A session in a step-up is
   handed to the resolver as the signed-in session it is (its person, its
   tenant and its device), so its device and a bound key's proof of it
   carry through the step.
6. Run the handler. When a signed-in session has no binding in force, is
   inside its registration window, and the request proved the session
   user's device by its key, the write that follows binds the session to
   that device and key; the binding names that person (the
   administrator under impersonation) as its owner. The layer reads the device row past any cache
   first: the row must be live, still hold that key, and be owned by the
   user the session is signed in as, or have no owner, in which case it
   is claimed for that user (`DeviceStore::claim_owner`). The binding's
   tenant is the proven key's, and a proven key of another tenant than the
   session's binds nothing.
7. Finalize: a binding that is not in force for the person at the
   browser now is dropped before the row is written. Then add the offer
   when its conditions hold and, once the write that stores a binding this
   request made has landed, write its `SessionKeyBound` row.

In the layer a session therefore becomes bound in exactly two ways, both
inside the registration window after its login: a request proves
by key a device its user owns, or a registration succeeds. Outside the layer
there is a third: the session a refresh token builds after a proof by the
key (see
[With refresh tokens and the family cascade](#with-refresh-tokens-and-the-family-cascade)).

The request that completes a sign-in resolved its device before anyone was
signed in, so the device it proved may be another account's. Such a sign-in
binds nothing: the session stays unbound, and its next request resolves the
user's own device and binds to it or is offered a registration.

### Replay

- **An offer** is single-use by state: a device takes one key, and the write
  that adds it is a compare-and-swap.
- **A challenge** is single-use by state: accepting it replaces it in the
  same compare-and-swap. Two refreshes with one proof cannot both win; the
  loser is answered with the new challenge and signs again.
- **A proof** kept from an earlier refresh names a challenge that is gone. A
  proof made for one device names another's challenge. A registration proof
  answers an offer, which is no device's challenge, so it is no refresh.
- **A challenge outlives no more than `challenge_ttl`.** Without that bound,
  something that could ask the key for one signature while the laptop was
  idle would hold a proof good until the owner's next refresh, which may be
  days away.
- **The proof cookie** is replayable for its lifetime. That is the residual
  window of a client that holds one.
- **A request proof** is single-use by its `jti`, which the replay store
  records for as long as the proof is accepted.

The two key paths need no replay cache. Their replay state is two fields on
a row every node already shares, which keeps the default build free of
infrastructure and makes a fleet correct without a second store. Request
proofs are the one part that needs a replay store, and
`DeviceKeyService::with_request_proofs` refuses a store that records
nothing.

### Clocks

In a proof that answers an offer or a challenge, `iat` is not read.
Its freshness comes from the challenge, which the server minted and whose
age the server measures. The four time comparisons of the two key paths and
the layer (the offer's expiry, the challenge's age, the proof cookie's expiry
plus grace, the registration window against `signed_in_at`) all read the
injected `Clock`, so a `MockClock` drives every one of them to the tick on
either side of its boundary. A client whose clock is wrong registers and
refreshes like any other. One whose timer runs slow by more than
`acceptance_grace` in `proof_ttl` has its requests run as a guest from the
server's expiry until its own timer fires and it refreshes.

A request proof adds a fifth comparison, and it is the one that reads the
client's clock: the proof's `iat` against the injected `Clock`. An app whose
clock is more than `max_age` behind the server's, or more than five seconds
ahead of it, has every request proof refused, and the requests of its bound
session run as a guest.

### A client with no support

The browser ignores a header it does not know, so nothing arrives at the
registration path and the offer lapses. The server cannot tell "no support"
from "the user's hardware has no key store" from "a proxy removed the
header"; it sees only that no key was registered.

- `Prefer`: the session stays a bearer session and the device stays proven
  by its token.
- `Require`: the session ends when `registration_window` has passed since
  its login, whether or not it is in a step-up: a step-up neither pauses
  nor restarts the window. The application reads the session's binding
  state to tell the user why. `Require` is for a fleet of managed browsers,
  not for the open web: the browser protocol ships in Chromium
  only.

### The app front-end

A native app holds the same kind of key in the platform key store and drives
the steps itself. Its proof is a DPoP proof (`typ` of `dpop+jwt`, the public
key in the `jwk` header, `htm`, `htu`) with the challenge in the `nonce`
claim. It sends the proof in a `DPoP` header to the same two paths, and reads
the challenge from `DPoP-Nonce`, as RFC 9449 section 8 describes for a
server-chosen nonce; every answer that carries a challenge carries it in
that header and in the browser's. The offer reaches it in the same
registration header. On the two key paths `iat` and `jti` are not read, for
the reason above: the nonce is single-use.

The app front-end exists because the browser draft is still moving and an
app's proof format should not move with it, and because mobile platforms
already have DPoP libraries.

An app that holds refresh tokens is bound at the token: see
[With refresh tokens and the family cascade](#with-refresh-tokens-and-the-family-cascade).

An app can also sign every request and need no proof cookie. With
`DeviceKeyService::with_request_proofs(replay, max_age)`, a request off the
two key paths that carries a `DPoP` proof by the device key over that
request is proven by it:

- `htm` and `htu` name the request. The URL is the origin the server serves
  the request's host at, followed by the path.
- `iat` is no more than `max_age` before the server's clock and no more than
  five seconds after it (`REQUEST_PROOF_CLOCK_ALLOWANCE`). `max_age` is
  between one second and five minutes (`MAX_REQUEST_PROOF_AGE`). A proof
  cannot be made after it is used, so one dated further ahead is refused.
- `jti` is new to the replay store. It is recorded for `max_age` plus six
  seconds, the whole span over which the proof is accepted, as
  `axess.device-key.request:<tenant>:<thumbprint>:<jti>`, so a proof is
  accepted once and one device's `jti` never refuses another's.

A request of a bound session names its device by the binding. Any other
request (a guest's, the one that signs a user in) names it in the identifier
header the refresh path reads, `Sec-Secure-Session-Id: <tenant>.<device>`.
A proof that stands recognises the device, so a sign-in on it binds the new
session with no registration and no proof cookie.

No store is read for a request that has shown no secret and no valid
signature. The proof carries its public key in the `jwk` header, as RFC 9449
lays it out, and its signature is checked first, under that key, with the
request it names, its `iat` and its `jti`: a value that is no proof, or a
proof that does not verify, costs no read. Only then is the device row read,
and the key the proof carries must be the key on the row.

How the row is read depends on what the request has already shown
(`RequestProofSender`). A request that presented a session cookie whose row
is bound to the device has it read past any cache, so revoking the device or
forgetting its key ends the session on every node at its next request; one
device-store read per signed request of a bound session is the price. A
request that holds no session bound to the device and names it in the
identifier header has shown no secret: its row is read through the store's
own `load`, which `CachedDeviceStore` answers from its cache. Such a request
costs one signature check and at most one cached read, and gains
recognition alone: the step that binds a session at a
sign-in reads the row again, past the cache, so a device recognised from a
cached row is never bound after it was revoked or its key replaced.

A proof that does not stand leaves the request to be judged without it, so a
bound session's request then runs as a guest. A refused proof is counted
separately for the two kinds of sender, so what anybody can send beside a device
identifier never hides a refusal under a bound session
(`request_proof_refused` for a request that held a session bound to the
device, `unbound_request_proof_refused` for any other). Two refusals also
write a `Suspicious`
`DeviceKeyProofRefused` row: a proof by the device's key that comes a second
time, and a proof that is not the key's on a request that held a session
bound to the device, which is the session cookie held without the key. A
proof by another key beside nothing but a device identifier writes no row,
since anybody can post one. A proof that could not be judged because the
device store or the replay store did not answer is not a refusal: it is
logged at `warn` and counted separately (`request_proof_unanswered`).

The replay store must record what it is handed: `with_request_proofs`
refuses `NoReplay`. A fleet shares one (`ValkeyJtiReplayStore`), since a
store in one process (`MemoryJtiReplayStore`) lets a proof be accepted once
per node. A store that cannot answer, or one that is full, leaves the proof
unaccepted. Each proof is recorded with its tenant and its key as the
sender, and the in-process store holds at most a share of its capacity for
one sender (half unless `with_sender_capacity` sets it), so one device
that floods it with proofs is refused alone while every other device still
proves; `capacity_refusals` counts the refusals for want of room.

What a copy of everything such an app holds is worth: where request proofs
are taken, a registration in the app shape sets no proof cookie, and an app
that never calls the refresh path never holds one, so it holds no bearer
value that outlives a request. A proof it has made names one request and is
accepted once, until `max_age` after its `iat`. An app that does call the
refresh path is handed a proof cookie as every client is, a bearer value for
`proof_ttl` plus `acceptance_grace`, and the layer serves a bound session to
a valid proof cookie whether or not it takes request proofs.

### A browser shared by several accounts

A device row has one owner, so a second account that signs in on the same
browser profile gets a device of its own. The device cookie holds one entry
per device, newest first, and a request is resolved to the first entry that
proves a device its user may use, so each account switch finds the
account's own device again. With keys, each of those devices registers
separately, and the registrations live side by side in the browser:

- The proof cookie's name carries a digest of the tenant and the device id,
  so one registration's refresh does not overwrite another's proof, under
  the default random ids and under an id scheme of the deployment's own
  (`LifecycleDeviceResolver::with_new_id_fn`) alike.
- At most eight of a request's proof cookies are verified, as the device
  cookie holds at most eight entries. A profile shared by more accounts proves
  only the first eight. The cookie of the device a session is bound to is
  read first and is one of the eight, so beside it at most seven others are
  verified.
- Before sign-in nothing says which account is signing in, so a request
  whose cookie proves several devices is recognised as none. The session is
  then bound at the first request inside its registration window that
  proves the session's own device by key, which is the request after the
  sign-in.
- A request whose cookie proves exactly one device proves it whoever owns
  it. A sign-in on it by another account binds nothing: a session is bound
  only to a device its own user owns, or to one with no owner, which is
  claimed for the user first.
- Each account's device takes a key at that account's first sign-in, from
  the offer every keyless device gets, and its later sign-ins bind to it.
- Revoking either device ends the sessions bound to its key.

The cost is one refresh per registered device per `proof_ttl` while the
profile is in use.

## How it composes

### With the device token

The token stays. It names the device, it is all a device without a key has,
and it is what a new browser is first recognised by. A `Cookie` entry and a
`Key` entry sit side by side in the row's `bindings`. What changes is what
the token is worth on a device that has a key: nothing by itself (invariant
4). The request-local answer `SessionData::device_proven` is joined by two
more: `SessionData::device_key`, the key the request proved its device by,
and `SessionData::key_proven`, the layer's verdict that the request proved
the key the session is bound to. `ProvenDevice::proof` says whether the
device was proven by token or by key.

### With the lockout exemption and step-up

The per-account lockout exempts the session's device only as a
`ProvenDevice` (`ReadOnlySession::proven_device`). That call does not change; what
it answers does. On a keyed device it answers only for a request that proved
the key, and because the refresh works signed out, the owner's sign-in
request carries a valid proof cookie and the thief's copy does not. A bound
session's request that proved its key has its device proven by key whether
or not it also presented the device token. That holds while a step-up is
open too: the session in a step-up is handed to the device resolver as the
signed-in session it is, so the step-up's own `verify_factor`, on a request
after the one that began it, still finds the key-proven device and its
exemption. A deployment that requires keys
builds its service with `AuthnServiceBuilder::with_key_proven_device_store`
in place of `with_device_store`: a device without a key is then never
exempt.

The device chapter says that letting a `Trusted` device skip step-up
(`StepUpPolicy` with an empty `trusted` list) is safe only when a signal the
client cannot copy backs the match. A key proof is that signal, and an
application can ask `ProvenDevice` for it before it skips.

The trust ladder does not move. A key proves that this is the machine that
registered, not that the machine is to be trusted, so registering one
promotes nothing.

A trust write is made for the session's own user.
`DeviceLifecycleService::promote_on_authn`, `promote_if_authenticated` and
`grant_trust` take the `UserDevice` that `ReadOnlySession::user_device` answers:
the device the request proved, with the user and tenant the session is
authenticated as. They write nothing to a row another user owns, and claim a
row with no owner for the user first, so one account's login never promotes
another account's device.

### With session rotation, login and logout

- **Rotation.** The binding is a field of the row, and `SessionStore::cycle`
  and `SessionStore::cycle_if_revision` carry the row to its new id. The
  proof cookie names the device, not the session, so a rotation reissues
  nothing, and a refresh never rotates the session id, so the CSRF tokens
  bound to that id are left alone.
- **Concurrent writes.** The three-way merge of a session keeps the stored
  value of every field a request did not change, so a request that loaded
  the row before the registration cannot write the binding away. The
  binding the merge picks stays only while it is in force for the merged state: a
  sign-out that raced a bind leaves a guest's row, and another person's
  sign-in leaves that person's, and neither keeps the binding; a step-up
  that raced a registration is still the owner's session and keeps it.
- **Login.** A transition into `Authenticated` on a request that proved by
  its key a device the signed-in user owns binds the session in the same
  write, which is the write that rotates its id. On any other request it
  leaves the session unbound: the next request binds it when it proves the
  user's own device by key, and a device without a key is offered one.
- **A second sign-in.** A login begun on a bound session, by another person
  or by the binding's owner again, ends the binding's force at the
  transition: nobody is signed in while the login is open, and another
  person is not the owner once it completes. `ReadOnlySession::key_bound`
  answers false from then on in that request, the row is written without
  the binding, and a later request that proves the first person's key is
  not key-bound. The new login is bound as any login is, inside its own
  window; under `Require` an unbound session of the second person is held
  to the window counted from that person's login.
- **Step-up.** A step-up completes on a request of a bound session, which
  had to prove the key to be served at all; the binding stands.
- **Logout.** `AuthSession::clear` resets the row, binding included. The
  device keeps its key and the browser its proof, so the next sign-in needs
  no registration. It is bound by the request that completes it when the
  resolver has a tenant for a guest (a `TenantSource::from_fn` of the
  deployment's own), and by the first request after it otherwise:
  `TenantSource::Session` gives a guest no device.
- **Impersonation.** The binding is to the browser, not to the user, and
  stays: it names the administrator as its owner, and only the owner is
  compared, not the tenant, so it holds within the administrator's tenant
  and across tenants (`begin_impersonation_across_tenants`), where the
  session's tenant is the user's and the device's is the
  administrator's. `AuthSession::clear` at its end leaves no binding. The
  browser is the administrator's, so everything about its device
  is the administrator's own: the device an impersonated session's request
  resolves or creates, the key registered on it, and the owner a sign-in
  binding asks the device to have. The user the session runs as gains no
  device, no key and no binding from it. See
  [An impersonated session's device](../identity/device.md#an-impersonated-sessions-device).

### With refresh tokens and the family cascade

A refresh token already names its device (`RefreshToken::device_id`). A
refresh says what it does about that device before it can run:
`Refresh::device_store` loads the device before anything is rotated, and
`Refresh::without_device_check` is the named opt-out. A `Refresh` that says
neither has no `run` and does not compile. The key rides on that link; the
token row gains nothing.

```rust,ignore
let (session, rotated) = Refresh::new(&plaintext, &tenant, status_check)
    .device_store(&devices)
    .device_key(&keys, proof)
    .run(&refresh_store, &config, &rng, now)
    .await?;
```

A refresh given the key service (`Refresh::device_key`) requires, for a token
whose device has a key, a proof by that key. `proof` is what the client sent
with the token, with the method and URL of the refresh request as the server
knows them:

- a valid signature over the current challenge: the challenge rotates, then
  the token rotates, and the session the refresh builds is bound to the
  token's device and key;
- a valid signature over a stale challenge: nothing is rotated, and
  `RefreshError::KeyProofRequired` carries the current challenge to sign;
- no proof, a proof that is not the device key's, or a proof in the browser
  shape: the token is in hands that do not hold the key. The family is
  revoked and `RefreshTokenStore::on_token_compromise` runs, exactly as for
  a rotated-out token that comes back, so `CascadingRefreshStore` revokes
  the family's devices. The answer is `RefreshError::KeyProofInvalid`, and a `Suspicious`
  `DeviceKeyProofRefused` row is written.

Only the app shape is taken here. A browser-shaped proof names no endpoint,
so the challenge alone binds it to one, and a browser's key signs only at
the session layer's two key paths: a browser-shaped proof that comes with a
token was made for one of them and is refused as the wrong shape.

A client therefore holds the device's current challenge before it refreshes
a token: the registration and every refresh of the proof hand out the next
one, and the refresh path answers a request without a proof with the current
one.

The device row decides, not the token, and it is read before anything the
client sent. A token issued before its device had a key is held to the key
from the moment the key is registered. A token whose device has no key
refreshes whatever header comes with it (a proof in another algorithm, bytes
that are no proof, a sound proof, none): nothing is revoked and no row is
written for it.

A refresh that cannot check a key does not refresh a keyed device's token.
One given the device store and not the key service refuses it with
`RefreshError::KeyCheckMissing`, with nothing rotated or revoked, and so does
a build with `device` and without `device-keys`. One given neither the device
store nor the key service (`Refresh::without_device_check` alone) cannot tell
whether the device holds a key, and refuses every token that names a device
the same way. `Refresh::without_device_or_key_check` is the one call that
refreshes such a token unchecked, into a session that is not bound. It loads
no device, so a revoked device's token and a token of a device another user
owns refresh too.

### With revocation, the sweep and the cache

- `revoke_device` marks the row `Revoked`. The next refresh reads the row
  fresh and is answered as ended, and `DeviceStore::replace_bindings` refuses
  a `Revoked` row, so a refresh that races the revocation cannot win. The
  device's bound sessions stop within `proof_ttl` plus `acceptance_grace`.
  A request proof reads the row past any cache, so a session served by
  request proofs alone stops at its next request, on every node.
- A device the retention sweep purged, or one evicted by the cap on `Unknown`
  devices, ends its bound sessions the same way.
- `CachedDeviceStore` serves the resolver's reads, so a node may see a device
  as keyless for one cache lifetime after another node registered its key,
  and answer its token as proof for that long. The session check (invariant
  5) reads no cache and has no such delay: a proof cookie is verified with no
  store read, and a bound session's request proof and the binding at a
  sign-in read the device row past the cache. A request proof on a request
  that holds no bound session is read through the cache; it recognises a
  device and binds nothing by itself.

### With Cedar

`StandardRequestContext::with_key_bound` emits a `key_bound` Boolean, from
`ReadOnlySession::key_bound`: the session is bound by a binding in force for
the person at its browser, and the layer verified a proof by exactly the
bound key on this request, a proof cookie or a request proof. An action that reads it declares `key_bound: Bool`; a single Boolean
needs no schema fragment. A deployment on `Prefer` can then require a bound
session for the actions that warrant it, in one rule, without locking every
other browser out of the rest.

The answer is the layer's own and does not depend on the device token: a
request that arrives from another site carries the session and proof cookies
and not the `SameSite=Strict` device cookie, is served as the bound session,
and reads `key_bound` true; its device is proven by key too. `key_bound` is
false for a session that is not bound, for one whose binding was made for
a person other than the one now at its browser, for a bound session that
`Off` serves without a proof, and on the request that registers the key:
that request makes the binding, and the next one proves it.

## What the server stores

| Where | What | Bytes | Secret |
|---|---|---|---|
| Device row, one `Key` entry in `bindings` | thumbprint, public key, proof shape, when bound, when last proven, the current challenge and when it was issued | about 500 | no; the challenge is unpredictable before it is issued and worthless without the key |
| Session row, `key_binding` | the owner's user id, tenant id, device id, thumbprint, when bound | under 250 | no |
| Replay store, only where request proofs are taken | one record per accepted request proof, kept for `max_age` plus six seconds | under 100 a record | no |
| Nowhere | the private key, proofs, proof cookies, offers, a list of used challenges | | |

One more sub-key is derived from the session signing key. It signs the proof
cookie and the offer, each under a domain label of its own. There is no new
secret to provision or rotate.

## The public API

What follows is the surface as built. The verifier is in `axess-factors`,
everything else in `axess-core`. The facade re-exports the module as
`axess::device_key` and the verifier as `axess::device_key::key_proof`.

### Feature gating

```toml
# axess-core, passed through by the facade. Not in `default`.
device-keys = ["device", "axess-factors/key-proof"]

# axess-factors. Verifies through `jsonwebtoken`, like the DPoP verifier.
key-proof = ["jwt", "dep:p256", "dep:p384", "dep:sha2", "dep:subtle"]
```

A build that turns it on also picks a verification backend, `jwt-aws-lc` or
`jwt-rust-crypto`, as every user of `jwt` does. `p256` and `p384` check that
the coordinates of a key a proof carries are a point of its curve, and the
software key of the test fixtures signs with them. With the feature on and
the in-memory stores, the whole protocol runs in one process with no
database, cache or network call.

A deployment that holds no bound session and no keyed device sees no change
from the feature being off, or from it being on with no key service given to
the layer. A row that is bound to a key is another matter: a build without
the feature, and a layer given no key service, cannot check the key and run
that row's requests as a guest (see
[Failure and downgrade](#failure-and-downgrade)).

The stored values are compiled whatever the features: the `Key` variant of
`DeviceBinding`, the `key_binding` field of `SessionData`, `KeyThumbprint`,
`DevicePublicKey`, `KeyChallenge`, `SessionKeyBinding`. A `DevicePublicKey`
names its curve on the row; a row written by 0.20 holds a P-256 key without
one and reads as that key through 0.21.x. A device row and a
session row therefore have one shape in every build.

### The verifier

`axess_factors::key_proof` reads no clock and no store.

- `parse_key_proof` checks size, structure, `alg` and `typ`, refuses a
  header that carries `crit`, and yields a `ParsedKeyProof` whose challenge
  is still the sender's claim.
- `ParsedKeyProof::answers` compares that claim with a challenge in constant
  time, and `ParsedKeyProof::verify` checks the target (`ProofTarget`) and
  the signature under a `ProofKey`: the key the proof carries for a
  registration, the stored key for every later proof.
- `verify_key_proof` does all of it, challenge first. A browser-shaped proof
  names no target, so its challenge is all that binds it to an endpoint: the
  caller makes each challenge single-use and takes a browser proof over it
  at one endpoint only, as the session layer's refresh path does.
- `ParsedKeyProof::verify_request` checks a proof that rides on an ordinary
  request against a `RequestProofCheck`: the target, an `iat` no more than
  `max_age` before and `max_ahead` after the time the caller hands
  it, a `jti`, and the signature under the stored key. The caller records
  the `jti`.
- `ParsedKeyProof::verify_request_carried` makes the same checks with the
  signature under the key the proof carries, which costs no store read. It
  answers a `CarriedKeyProof`, which shows only that the sender holds that
  key: it becomes a `VerifiedRequestProof`, with the `jti` to record, only
  through `CarriedKeyProof::for_key` or `CarriedKeyProof::for_thumbprint`,
  which compare the key with the one held for the device.
- `KeyProofError` has one variant per check and carries none of the
  sender's text.
- `key_proof::browser_draft` holds the browser draft's wire names, and
  `SoftwareKey` in `key_proof::testing` signs both shapes for tests.

### The service

```rust,ignore
let keys = DeviceKeyService::new(devices.clone(), DeviceKeyConfig::new("https://app.example"))?
    .with_event_sink(audit_sink);
let per_client = RateLimiter::by_client_address(
    RateLimitConfig::builder()
        .max_requests(60)
        .window(Duration::from_secs(60))
        .build(),
);

let app = stack
    .guarded(application_routes)
    .device_keys(keys, |routes| routes.gate(per_client))
    .csrf(csrf)
    .sessions(
        authn.sessions(store, signing_key)?
            .with_device_resolver(LifecycleDeviceResolver::new(
                extractor,
                lifecycle,
                SystemClock,
                TenantSource::Session,
            )),
        SessionPrincipals::session(),
    )?;
```

`DeviceKeyService::new` refuses a configuration `DeviceKeyConfig::validate`
refuses. `device_keys(keys, f)` on a session assembly
(`GuardedAssembly::device_keys`, `SessionOnlyAssembly::device_keys`) mounts
the two routes among the assembly's routes, inside the session layer, its
slot and, on the guarded assembly, CSRF, and holds the assembly's sessions
to `keys`. The routes read what they need from the request, where the layer
put it, and answer 404 when the layer enforces no keys (policy `Off`). The
layer then marks no request either, so on the guarded assembly CSRF answers
first: a `POST` without a token, as a browser sends to these paths, gets
403.

`f` receives the routes as `KeyRoutes` and hands them back with a rate
limiter in front, `routes.gate(limiter)`: a `LimitedKeyRoutes`, which
nothing else makes. A refresh needs no session and costs one device-row
read past any cache, so the limiter keys on the client address. A deployment that limits the key routes
elsewhere, in front of the edge, mounts them by name with
`device_keys_without_rate_limit(keys)`; without any limit, a caller with no
credentials costs one device-row read per refresh attempt.

Keys are registered on, and sessions bound to, the device the resolver
proves, so an assembly held to device keys takes only `Sessions` given
a device resolver (`Sessions::with_device_resolver`): its `sessions(..)`
does not compile with sessions that have none.

A router serves each path once. Of its session assemblies over one session
store, one mounts the key routes, and every other holds its sessions to the
same key service by name with `device_keys_without_routes(keys)`
(`GuardedAssembly::device_keys_without_routes`,
`SessionOnlyAssembly::device_keys_without_routes`). Such an assembly checks
keys, binds sessions and offers keys as the one with the routes does. It
answers neither path and lets no request to them through its CSRF step. It
takes only sessions given a device resolver too. An assembly that holds no
key service runs a bound session's request as a guest.

Registration is not a public operation. The layer's registration path is its
one caller, because only the layer can check that the offer was made to this
session for this device. The public operations:

- `DeviceKeyService::prove_device_key` verifies a proof over the current
  challenge under the stored key and replaces the challenge, as one
  compare-and-swap on the device's bindings. The challenge is judged before
  the signature.
- `DeviceKeyService::prove_key_of_secret_holder` is the same for a caller
  that presented a secret of the device, such as a refresh token. It reads
  the device row first, so a device with no key is `Keyless` whatever came
  with the secret. For a device that has a key the signature is judged
  before the challenge, and a refusal of the proof is the theft signal the
  caller acts on. It takes only a proof in the app shape: a browser-shaped
  one is refused as the wrong shape (`KeyProofError::Shape`).
- `DeviceKeyService::prove_request` verifies a proof that rides on an
  ordinary request for a device of a tenant, records its `jti`, and answers
  the key the signature held under; a caller that serves a bound session
  compares it with the binding (`SessionKeyBinding::is_met_by`).
- `DeviceKeyService::current_key_challenge`,
  `DeviceKeyService::key_thumbprint` and
  `DeviceKeyService::forget_device_key`.

`DeviceKeyError` says why an operation refused: the proof itself (`Proof`),
a device that already has a key (`Registered`), a device of another user
(`NotOwner`), a device with no key (`Keyless`), a device that is revoked or
gone (`Ended`), a stale challenge with the challenge to sign (`Stale`), a
row that kept changing (`Contended`), a request proof presented before
(`Replayed`), a replay store that could not answer (`ReplayStore`), a
request proof where none are taken (`RequestProofsOff`), or the device store
(`Store`).

A resolver of the deployment's own builds its `DeviceRequest` with
`keys: cx.keys()`, which answers what the layer verified of the request
(`ResolveContext::keys`). The field is required and `ResolveContext::keys`
is its one source with keys enforced outside tests, so
`DeviceLifecycleService::resolve_or_keep` and `resolve_proven` hold a keyed
device to its key under a layer that enforces keys, whichever resolver asks.
What the layer verified stays inside axess; `LifecycleDeviceResolver` reads
it the same way.

### Configuration and defaults

`DeviceKeyConfig::new` takes the origin; everything else has a default.

| Setting | Default | Accepted | Meaning |
|---|---|---|---|
| origin | none, required | `https` and a host with no path; `http` only from `DeviceKeyConfig::insecure_for_local_development` | the scheme and host an app's proof must name in `htu`, and the origin of the session description; a browser's proof names no origin and is bound by its challenge. `DeviceKeyConfig::with_origins` lists one per host and holds each request to its host's, and `DeviceKeyConfig::with_origin_fn` answers it from the request's head (`RequestHead`) as a `KeyOrigin`; a request to a host with no origin is answered 404 at both paths. Every origin is held in its ASCII serialization, as `RequestHost` normalises it (lower case, the default port dropped, an internationalised name in its punycode form), when the configuration is built, so the proof URL and an app proof's `htu` compare like with like; an origin that does not parse is refused by `validate`. An app proof's `htu` is compared as RFC 9449 section 4.3 says: the scheme's and the host's case, a written default port and the case of a percent-escape do not matter, and the query and fragment are ignored |
| `DeviceKeyConfig::with_policy` | `Prefer` | | see [Failure and downgrade](#failure-and-downgrade) |
| `DeviceKeyConfig::with_proof_ttl` | 10 minutes | 1 minute to 1 hour | the proof cookie's `Max-Age` |
| `DeviceKeyConfig::with_acceptance_grace` | 30 seconds | 0 to 5 minutes | how long past its expiry the server still accepts a proof cookie |
| `DeviceKeyConfig::with_challenge_ttl` | 20 minutes | more than the proof lifetime plus the grace, at most 24 hours | the oldest challenge a proof may answer; below the lower bound every routine refresh would take two round trips |
| `DeviceKeyConfig::with_registration_window` | 2 minutes | 10 seconds to 15 minutes | how long after a login (`signed_in_at`) an offer stands and a registration or a binding is accepted, and how long `Require` serves an unbound session, in a step-up too |
| `DeviceKeyConfig::with_registration_path` | `/axess/device-key` | an absolute path of visible ASCII with no `?`, `#`, double quote or backslash | a route of the router; sent to the browser inside a quoted string |
| `DeviceKeyConfig::with_refresh_path` | `/axess/device-key/refresh` | another such path | a route of the router |
| `DeviceKeyConfig::with_proof_cookie_name` | `__Host-axess_device_proof` | a cookie name; with `Secure` it starts with `__Host-`, in that case, and without it it does not start with `__Host-` in any case | the device suffix is appended |

The algorithms are not an option: `KeyProofShape::algorithms` names them,
`ES256` for the browser shape and `ES384` or `ES256` for the app shape, and a
proof that names another, or one other than its key's curve signs with, is
refused. Both proof shapes are accepted on both paths; refresh-token
rotation takes the app shape alone.

Request proofs are a setting of the service, not of the configuration:
`DeviceKeyService::with_request_proofs(replay, max_age)`, with `max_age` from
one second to five minutes. There is no default; without the call no request
proof is read.

### What the two paths answer

| Case | Registration path | Refresh path |
|---|---|---|
| key registered, or proof accepted | 200, the session description, the first challenge, and the proof cookie unless the key is an app's and request proofs are taken | 200, the proof cookie, the next challenge |
| no proof | 403 | the challenge status with the current challenge |
| a proof for an offer that does not hold, or for a challenge that is not the current one | 403 | the challenge status with the current challenge |
| a value that is no proof in structure, or a signature that does not verify | 403 | 400, with no challenge |
| a session that may not register (not signed in, outside its window, without a device), a device another user owns, a device that already has a key | 403 | does not apply |
| no identifier header, or one that names no device | does not apply | 400, with no challenge |
| device revoked or gone | 403 | the session-ended answer, and the proof cookie expired |
| device without a key | registers it | the session-ended answer, and the proof cookie expired |
| the device store cannot answer | 503; nothing is ended | 503; nothing is ended |
| the row kept changing under the write | 503; nothing is ended | 503; nothing is ended |
| the layer enforces no keys (no service, or `Off`), or the request's host has no origin | 404 | 404 |

Every answer is marked `Cache-Control: no-store`,
`Cross-Origin-Resource-Policy: same-origin` and `X-Frame-Options: DENY` (the
draft recommends that the refresh endpoint refuse to be embedded, since its
timing says whether a session exists), and none says which check failed. At
the registration path a refusal stays 403: the draft has a browser that
holds no session yet end the registration attempt on a 403, with no retry.
The challenge is handed out in the browser draft's header and in
`DPoP-Nonce`, so either front-end reads it.

### Audit rows

| Variant | Wire string | Status | Written when |
|---|---|---|---|
| `DeviceKeyRegistered` | `device_key_registered` | `Success`, or `Failure` with the reason (`proof_refused`, `not_owner`, `already_registered`) | a device takes a key, or a registration whose offer held is refused for its proof, for the device's owner or for a key the device already has |
| `SessionKeyBound` | `session_key_bound` | `Success`, with the administrator as actor for an impersonated session | the layer binds a session, at a registration or on a request that proved by key a device the session's user owns (the administrator, under impersonation); written once the write that stores the binding has landed, and not at all when it did not |
| `DeviceKeyProofRefused` | `device_key_proof_refused` | `Suspicious` | at the refresh path, the current challenge came back with a signature that is not the key's or in a proof made for another request; at a refresh of a refresh token, a keyed device's token came with no proof or with one that is not the key's; on an ordinary request, a request proof by the key came a second time, or a request that held a session bound to the device carried a request proof that is not the key's |

These three are written through the key service's `DeviceEventSink`,
also when the session layer causes them. `DeviceKeyProofRefused` is the one
`Suspicious` row the library writes itself. At the two key paths a
structurally broken proof writes no row: anyone can post bytes, and a row
per attempt would be an audit log anyone can fill. For the same reason a
request proof by another key beside nothing but a device identifier writes
none. When a refresh token builds a bound session, no `SessionKeyBound` row is
written.

Ending a session under `Require` writes no device-key row. The session
layer makes that ending by itself and records it as it records its other
endings, through the `SessionEndAudit` every `Sessions` constructor
takes, before the row is removed. With `AuthnService::session_end_audit`,
the record is a `SessionInvalidated` row with the status `Success` and
`key_binding_required` as its reason; it names the user, the tenant and the
session, and the administrator as actor for an impersonation (see
[Audit events](../production/audit-events.md)). A sink
that fails leaves the session stored and refused, and of several requests
that carry its cookie one records it.

## Stores

### Device stores

| Store | Schema or key change | Where the key contract runs |
|---|---|---|
| `MemoryDeviceStore` | none; it keeps the value | its unit tests |
| `SqliteDeviceStore` | none: no column, no index, no statement to run | its unit tests |
| `PostgresDeviceStore` | none | its suite on a live server |
| `MysqlDeviceStore` | none | its suite on a live server |
| `ValkeyDeviceStore` | none: no new key, the same row blob, the same compare-and-swap script | its suite on a live server |
| `ValkeyDeviceStore` on a cluster | none: the scripts address the keys they addressed before, under the one hash slot the store already asks for | its suite on a live cluster |
| `CachedDeviceStore` | none | forwards `load_fresh` and `replace_bindings` to the store it wraps |

The key lives in the `bindings` list every device store already persists as
one encoded value, so the new variant is a new value in an existing column.
Nothing looks a device up by its key (the refresh names the device), so no
index or side table is needed; `device_bindings_refresh` is untouched.

No trait method is added, and one existing method must be implemented:
`DeviceStore::replace_bindings` has no provided body, because a
load followed by a save lets two writers both win. It is what makes a
challenge single-use, lets a device take exactly one key and keeps a revoked
row from gaining anything, so a store of the deployment's own implements it as one
conditional write: compare the whole list, write only on a match, never
write a `Revoked` row.

### Session stores

| Store | Schema or key change |
|---|---|
| `MemorySessionStore` | none |
| `SqliteSessionStore` | none |
| `PostgresSessionStore` | none |
| `MysqlSessionStore` | none |
| `ValkeySessionStore` | none |
| `ValkeySessionStore` on a cluster | none: one key per session |

`key_binding` is a field of `SessionData`, which the encrypted stores write
as MessagePack with field names inside the sealed blob and the in-memory
store keeps as a value. It is skipped when empty. `SESSION_DATA_VERSION` is
3, and a row below it is not served (see [Schema migration](migration.md)). No
store method is needed: `cycle` and `cycle_if_revision` carry the binding
because they carry the row, and `update_if_revision` is the compare-and-swap
the registration uses.

### Refresh-token stores

None. The token's device decides whether a proof is required, so an adopter's
`RefreshTokenStore` and its table do not change, and neither does the token
store of the SQLite example. The token has no thumbprint column, because a store that did not persist
the column would turn every bound token into an unbound one without a sign.

### Turning keys on

- **Devices** read as keyless and are proven by their token. Each is offered
  a key at its user's next login and keeps its row and trust level when it
  takes one. There is no backfill, statement or job.
- **Sessions** are not bound until their user signs in again; that login
  makes the offer or, on a device that has a key by then, binds the new
  session. Switching to `Require` ends every session that is not bound at its
  first request past `registration_window` from its login, so run `Prefer`
  first.

Every session assembly that shares the session store holds its sessions to
the key service, or to one whose policy is `Off`: with `device_keys(..)`
where it mounts the key routes, and `device_keys_without_routes(keys)`
beside the assembly of the router that does. A layer given none, and a build
without the `device-keys` feature, cannot check a key: it runs a request
whose row is bound as a guest, leaves the row for a layer that can check it,
and logs the first such request at `error` naming what is missing. Every
refresh of a refresh token is likewise given the device store and the key
service; one given the store alone refuses a keyed device's token.

All nodes run 0.20.0 or later before any layer is given a key service: a
0.19.0 node cannot decode a `bindings` list that holds the `Key` variant.
Before rolling back below 0.20.0 once keys exist, set the policy to `Off` and
remove the keys with the maintenance call (`forget_device_key` over each
tenant's devices); the [migration guide](../production/migrating.md) covers
the session rows.

## Failure and downgrade

What an attacker gains by removing the binding from the exchange:

| The attacker | Holding | Gains |
|---|---|---|
| sends a bound session's cookie without a proof cookie | the session cookie | nothing: the request runs as a guest and the row is untouched |
| sends it with an expired or altered proof cookie | both cookies, late | nothing |
| sends both in time | both cookies, inside the window | the session until the proof cookie expires, plus the grace |
| asks the refresh path for a challenge and answers it | cookies, no key | nothing; a `Suspicious` row is written |
| replays a captured proof | an old proof | nothing: its challenge is gone |
| replays a captured request proof | a proof the app already sent | nothing: its `jti` is recorded |
| sends a request proof the app made and never sent | cookies and one unused proof | that one request, with its method and URL, until `max_age` after the proof's `iat` |
| presents the device token of a keyed device | the device cookie | a recognised device at most, never a proven one |
| registers a key of their own on the victim's device | cookies copied after the response that carried the offer | nothing: no later response carries an offer |
| removes the registration header in transit | a position inside the TLS connection: the device itself, or a proxy the operator runs | an unbound session under `Prefer`, a session that ends at the window under `Require` |
| presents a keyed device's refresh token to a refresh given the key service | the token | nothing, and the family is revoked |
| presents it to a refresh given the device store and no key service | the token | nothing: the refresh is refused and nothing is rotated |
| sends a bound session's cookie to another service on the same session store that was given no key service | the session cookie | nothing: the request runs as a guest |
| withholds or blocks refreshes | the network | a signed-out user; no access |

The policies:

| | `Off` | `Prefer` (default) | `Require` |
|---|---|---|---|
| Offers a key | no | yes | yes |
| Answers the two paths | no (404; on the guarded assembly CSRF refuses a `POST` without a token first, with 403) | yes | yes |
| A bound session without proof | served, as a bearer session | not served | not served |
| A keyed device with only its token | proven by its token | not proven | not proven |
| A signed-in session that is not bound, in a step-up too | served | served | served for `registration_window` from its login, then ended and recorded through the layer's audit sink |
| A device without a key | proven by token | proven by token | proven by token; never exempt from the lockout when the service is built with `with_key_proven_device_store` |

`Off` is the operator's switch and it is total: every session is a bearer
session and every device is proven by its token, bound or keyed or not, and
what is stored stays in place so that switching back resumes where it
stopped. It exists because the browser protocol ships in one engine and is
still changing; a regression there must be answerable in configuration. It
is not reachable by a client.

A layer that was given no key service is not `Off`. It offers nothing,
answers neither path and proves a device by its token, as `Off` does, but it
runs a request whose row is bound as a guest: nothing told it to serve bound
rows without proof, so a service that shares the session store and was not
given the key service is no way around the key. It logs the first such
request at `error`, naming what is missing, and leaves the row for a layer
that can check it. A build without the `device-keys` feature does the same.

`Prefer` never lets a client choose for a session that is already bound.
What it leaves open is the session that never bound, which is what every
session is without the feature.

Operational failures:

- **The device store is down.** Refreshes are answered 503 and nothing is
  ended, but once the proof cookies in circulation run out, bound sessions
  run as guests until the store is back. A request proof reads the store on
  every request, so a session served by request proofs runs as a guest from
  the first request of the outage. Without device keys a device-store outage
  degrades device tracking and does not touch authentication. There is no
  setting that serves a bound session without proof during an outage,
  because that setting would be the downgrade.
- **The replay store is down, or full.** Request proofs are not accepted,
  and the requests that relied on them run as a guest, until it answers
  again. A proof cookie is not affected.
- **The signing key is rotated.** Proof cookies verify under the previous
  key for the rotation window, like session cookies.
- **The signing key is replaced without a window.** Every proof cookie fails
  once. Each browser refreshes, which needs only its device key, and is
  proven again.
- **The device loses its key** (a cleared TPM, a profile moved to another
  machine). The cookies arrive without a proof, the bound sessions are not
  served, and the user signs in to a new `Unknown` device. Trust earned on
  the old row is not carried over; that is the point of the key.

## Tests

The tests run on a `MockClock` and a seeded `MockRng`, against a software key
behind the `testing` feature of `axess-factors`
(`key_proof::testing::SoftwareKey`): a P-256 or P-384 key from a seed that
signs both proof shapes. They cover:

- **the verifier** (`axess-factors/src/key_proof/tests.rs`,
  `curve_tests.rs`): one test per refusal, the stored key over a carried one,
  request proofs and their `iat` window, both curves, and refusals that carry
  none of the sender's text. The RFC 7638 thumbprint is checked against
  canonical JSON written by hand (`axess-factors/src/jwk_ec/tests.rs`), and
  each constant of `key_proof::browser_draft` is pinned in that module;
- **the proof cookie and the offer** (`axess-core/src/device_key/cookie/`);
- **the key service** (`axess-core/src/device_key/service/`);
- **the layer end to end** on the in-memory stores, and what the feature
  touches elsewhere: the three-way merge of the binding, the session row
  below the version, the `key_bound` Cedar attribute, the replay stores, and
  two compile-fail cases in `axess/tests/ui/` (a `DeviceStore` without
  `replace_bindings`, a `Refresh` that says nothing about the token's device);
- **store contracts**: the device-store key contract
  (`axess-core/src/device/store/key_contract.rs`), run for memory and SQLite
  and in the live suites of Postgres, MySQL, Valkey and a Valkey cluster; and
  `assert_key_binding_contract` for session stores, which
  `assert_update_if_revision_contract` runs;
- **the invariants** (`axess-core/tests/device_keys.rs`): one test per
  invariant of [The model](#the-model), `invariant_1` to `invariant_8`, with
  a step-up and an impersonation on a bound session, a key registered under
  impersonation landing on the administrator's device, the lockout
  exemption, the family revocation reaching the device cascade and a
  signing-key rotation;
- **the example** (`examples/sqlite/tests/device_keys.rs`): a copied session
  cookie without the key opens nothing, and a browser without a key store
  still signs in;
- **fuzzing**: `key_proof_parse`, `device_proof_cookie`, `device_key_offer`
  and `device_identifier_header`, the last three through
  `axess_core::testing::device_key_parsers`.

No deterministic test covers a real browser.

## The browser front-end and the draft

The browser front-end follows the W3C editor's draft of Device Bound Session
Credentials dated 9 November 2026, which calls itself an early draft. No
browser has run against it. The app front-end follows RFC 9449 and RFC 7638,
as `dpop_verify.rs` implements them, and does not depend on the draft.

What the front-end implements as the draft states it:

- the header names: `Secure-Session-Registration`,
  `Secure-Session-Challenge`, `Secure-Session-Response` and
  `Sec-Secure-Session-Id`;
- the registration header: a structured-field list of algorithms with `path`
  and `challenge` parameters; the challenge header: the challenge as a string
  with an `id` parameter;
- the proof: a JWS with `typ` `dbsc+jwt`, the challenge in `jti`, the public
  key as a JWK in the `jwk` header, and no audience claim, so the browser's
  proof is bound to its endpoint by the challenge alone;
- the registration answer: `session_identifier`, `refresh_url`, `scope` with
  `origin` and `include_site`, and `credentials` naming the cookie with its
  attributes;
- the refresh exchange: the identifier header, 403 with a challenge for a
  proof still to be made, a fresh cookie and the next challenge for one that
  stands, and a registration answer carrying the first challenge;
- ending a session: a JSON body with `continue` set to false.

Where the draft leaves room, the front-end reads it this way:

- **The two request headers are read quoted or bare.** The draft defines
  `Secure-Session-Response` and `Sec-Secure-Session-Id` as structured-field
  strings and shows them quoted, while its own algorithm appends the bare
  value. `browser_draft::request_header_string` reads both and ignores
  parameters.
- **A final refusal at the refresh path is 400.** The draft gives 403 one
  meaning there (sign again with the cached challenge) with no limit on
  repeats; any other status from 400 to 499 except 407 and 429 ends the
  browser's session (`REFRESH_REFUSED_STATUS`).
- **The two paths hold only characters a quoted string carries unescaped.**
  The registration path travels inside a structured-field string, so a path
  with a double quote, a backslash or a byte outside visible ASCII is refused
  when the configuration is validated.
- **The two paths' answers refuse embedding**, as the draft recommends for
  the refresh endpoint (`Cross-Origin-Resource-Policy: same-origin`,
  `X-Frame-Options: DENY`).

Parts of the draft not used, each optional there:

- the registration header's `authorization` parameter and the claim a
  browser copies it into: a registration is tied to its sign-in by the
  session cookie and the offer's MAC;
- sessions shared with another site (`provider_key`, `provider_session_id`,
  `provider_url`) and the `/.well-known/device-bound-sessions` document,
  fetched only for a scope that includes the site; the description always
  says `include_site` false;
- `allowed_refresh_initiators`. Without it the draft lets only a same-origin
  request start a refresh, so a cross-origin request after the proof cookie
  ran out runs as a guest until a same-origin request has refreshed;
- `Secure-Session-Skipped`, which a browser adds to a request it sends
  without the bound cookie on purpose (refresh endpoint unreachable or
  failing, quota spent). It is not read, so such a request runs as a guest
  and counts as `bound_session_unproven`, like a copied session cookie;
- `Clear-Site-Data`. The draft has a browser delete its sessions and keys
  when a site clears storage or cookies. An application that sends it leaves
  a device row whose key the browser no longer holds; the device token then
  proves nothing, and the browser's next sign-in gets a new device and a key
  offer.

Left to the browser by the draft:

- whether a registration outlives a sign-in, which keying the device rather
  than the session assumes;
- what a browser does with a registration whose key it can no longer use;
- how often it registers or refreshes before its own quota stops it: the
  draft asks for backoff and names no number, so a request without the bound
  cookie can arrive at any time;
- whether a shipping browser quotes the two request headers (both forms are
  read);
- which browsers ship it, on which platforms.

Not checked against their own texts: the structured-fields specification (the
escaping of a double quote and a backslash inside a string is taken from its
known rules), the cookie specification's rules for setting and attaching
cookies, and the Fetch rules for the credentials mode and origin of the
browser's registration and refresh requests.

The wire format lives in `axess_factors::key_proof::browser_draft`: header
and parameter names, status codes, the session-ending body, the `typ`, the
challenge claim, the absent audience, the key's place and the member names of
the session description are constants; `registration_header_value`,
`challenge_header_value` and `request_header_string` are functions; each is
pinned by a test there. The `<tenant>.<device>` identifier and the session
description's composition (its members, `include_site` false, the
credential's attributes) are in `axess-core/src/session/layer/device_keys.rs`,
and which claims the verifier compares is in `axess-factors/src/key_proof.rs`.

## Decisions

The design rests on twelve decisions:

1. **The key lives on the device row**, not on each session. If a browser
   turns out to end a registration at sign-out, the same design registers
   again at each sign-in and loses only the binding from the first request.
2. **Built against the draft**, not after it settles: only the browser
   front-end depends on the draft.
3. **The feature stays out of `default`**; a layer given a key service runs
   `Prefer`; `Require` is chosen by name and never by a profile.
4. **`ES256`, and `ES384` for an app**: a browser signs what the server
   offers, and an app may hold its key on P-384.
5. **A refresh token of a keyed device presented without the key revokes
   its family** and runs the cascade, at a refresh that was given the key
   service.
6. **A wrong signature at the refresh path revokes nothing** and writes a
   `Suspicious` row: the identifier a caller presents there is no secret.
7. **Challenges expire**, after 20 minutes by default.
8. **The window is 10 minutes and 30 seconds of grace**, and 5 minutes
   and the same grace under the strict profile.
9. **`Require` ends sessions from before the upgrade**; the migration page
   says to run `Prefer` first.
10. **A proof on every request, for apps, belongs to the same release**,
    with a replay store every node shares.
11. **A device row keeps one owner.** A device's owner is what scopes its
    trust level, the lockout exemption and its revocation, and a row shared
    by two accounts would let one account's trust ceremony or revocation
    act on the other. A browser profile used by several accounts therefore
    holds one device per account, each with its own key, side by side. The
    device cookie holds one entry per device, and the resolver chooses the
    first presented device its user may use. A sign-in binds a session, and
    a trust write lands, only on a device the signed-in user owns.
12. **A device-store outage signs bound sessions out** once their proofs
    run out, and that is documented, not softened.

## What is built and what is not

Built, with tests on the in-memory stores and SQLite:

- the proof verifier, both shapes, and the software key for tests;
- the `Key` variant, its value types and the device-store key contract (run
  for memory and SQLite and in the live suites of Postgres, MySQL, Valkey and
  a Valkey cluster), with `DeviceStore::replace_bindings` a required method;
- the key service: registration through the layer's path, prove and forget,
  with audit rows;
- how a device was proven, and the rule for a keyed device, which every
  resolver is held to through `DeviceRequest::keys`;
- the session field, version 3 and the merge;
- the proof cookie and the offer, with the previous-key fallback, and the
  offer on one response per login;
- enforcement in the session layer under the three policies, and the refusal
  of a bound row by a layer that cannot check its key;
- binding at a sign-in only to a device the signed-in user owns, and trust
  writes that take a `UserDevice`;
- the two paths, in the browser shape and the app shape;
- refresh tokens held to the key, with the family revocation, and the
  required choice about a token's device (`Refresh::device_store` or
  `Refresh::without_device_check`);
- the lockout exempting only a key-proven device where the service asks for
  it, and the `key_bound` Cedar attribute;
- the metrics concern `DeviceKeyMetrics`, fed through
  `DeviceKeyService::with_metrics`;
- the strict profile's device-key lifetimes,
  `ProfileValues::device_key_config`;
- origins per host: `DeviceKeyConfig::with_origins` and
  `DeviceKeyConfig::with_origin_fn`, so a deployment with a host per tenant
  holds each request's app-shaped proofs to its own host's origin, and a host
  it does not serve has no key paths;
- a proof on every request for apps (decision 10):
  `DeviceKeyService::with_request_proofs` takes a replay store and a
  lifetime. A request carrying an RFC 9449 proof by the device key (`htm`,
  `htu`, `iat`, `jti`) is proven by it, a bound session's request is served
  without a proof cookie, and a sign-in is bound by it. The signature is
  checked under the key the proof carries before any store read; the bound
  session's device row is then read past any cache, so a revocation ends the
  session at its next request on every node; the `jti` is recorded once
  under the tenant and the key;
- the replay stores (decision 10): `MemoryJtiReplayStore` for one process,
  `ValkeyJtiReplayStore` for a fleet, with its check that the server never
  evicts, `verify_dpop_proof_with_store`, and `MemoryJtiCache` as a
  `JtiReplayStore`;
- the example: the SQLite example built with `device-keys` offers a key on
  the first signed-in page under `Prefer`; its test serves a copied session
  cookie (with the device cookie, without the proof cookie) as a guest and
  redirects it to the login, while the owner keeps the session;
- the tests and fuzz targets listed under [Tests](#tests).

Not verified: no real browser has run against the browser front-end (see
[The browser front-end and the draft](#the-browser-front-end-and-the-draft)).
