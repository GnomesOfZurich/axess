# Cookies, fingerprinting, hijack detection

The session cookie is the credential a browser presents on every request.
Whoever captures it acts as the user until the session expires or is revoked.
The defences are layered: cookie attributes constrain how the browser handles
the cookie, an HMAC signature detects tampering, a fingerprint binding catches
replay from another browser, and the trusted-proxy configuration decides which
client address the application reads.

## Cookie attributes

The session cookie carries five attributes, all with production defaults.
Only `Secure` has to be turned off, for development over plain HTTP.

- `Path=/` applies the cookie to the whole application (`Sessions::with_path`
  narrows it for an application under a sub-path).
- `HttpOnly` keeps the cookie from client-side JavaScript: an injected script
  cannot read it through `document.cookie`. On by default.
- `SameSite` controls when the browser sends the cookie cross-site:
  - `Strict`: same-site requests only. A user who follows a link from another
    site arrives as a guest.
  - `Lax` (the default): sent on top-level cross-site navigations (a link
    click), not on cross-site sub-requests (an image, an XHR). This defeats
    most CSRF and keeps a user who follows an external link signed in.
  - `None`: sent on every cross-site request. Only for an application
    embedded in third-party iframes.

  Use `Lax` unless every action is high-sensitivity; then set `Strict` with
  `Sessions::with_same_site`. It applies to every route, and a user who
  arrives by a cross-site link is not signed in.
- `Secure` sends the cookie only over TLS. On by default and required in
  production; `Sessions::with_secure(false)` allows `localhost` development
  over `http://`.
- `Max-Age` matches the session TTL from `Sessions::with_ttl`. The server
  enforces its own expiry as well.

## HMAC signing

The cookie carries an HMAC of the session id under an HKDF sub-key of the
deployment's signing key (so the fingerprint below is keyed apart from it):

```text
<base64(session_id)>.<base64(hmac_sha256(cookie_key, session_id))>
```

An attacker who guesses a session id, or alters a cookie, cannot produce a
valid signature without the signing key. A cookie whose signature does not
verify loads no session; the request proceeds as `Guest`.

The id is the bearer value, and only the cookie holds it. Once the signature
verifies, the layer hashes the id to the session's key (`SessionKey`: SHA-256
over a fixed tag and the sixteen id bytes). Every store, registry, audit record
and log line names the session by that key. A session table, a backup or a log
therefore yields no value a cookie could carry: a cookie needs the signing key
and the id, and the digest does not give the id back.

The HMAC check is constant-time and runs before any store lookup, so response
latency does not reveal how many bytes of a tag were right.

Signing-key rotation keeps active sessions valid (see the *Operations
runbook*). `Sessions::with_previous_signing_key` accepts the old key, and
refuses one equal to the current key; sessions signed with it still verify,
and the current `SigningKey` signs everything new. Remove the previous key
once every cookie signed with it has expired.

## The fingerprint binding

The fingerprint catches session replay from another browser. The layer takes
the material a `SessionBinding` reads from the request, HMACs it under a
sub-key of the session signing key, and stores the digest on the session. No
binding is configured unless you add one:

```rust
# use axess::BindingRequest;
pub trait SessionBinding: Send + Sync + 'static {
    /// The raw binding material. `None` means the signal is absent for
    /// this request: the session is bound to a fixed "no material" value,
    /// so a replay that does present material fails the binding.
    fn extract(&self, request: &BindingRequest<'_>) -> Option<Vec<u8>>;
}
# struct OfLibrary<B>(B);
# struct OfListing<B>(B);
# impl<B: axess::SessionBinding> SessionBinding for OfLibrary<B> {
#     fn extract(&self, request: &BindingRequest<'_>) -> Option<Vec<u8>> { self.0.extract(request) }
# }
# impl<B: SessionBinding> axess::SessionBinding for OfListing<B> {
#     fn extract(&self, request: &BindingRequest<'_>) -> Option<Vec<u8>> { self.0.extract(request) }
# }
```

The one that ships is `UserAgentBinding`:

```rust
use axess::UserAgentBinding;

# use axess::{MemorySessionStore, testing::test_signing_key};
# use axess_check_book::setup::sessions::{Browser, application, backend, routes, serve};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (state, signing_key) = (application(backend()), test_signing_key(1));
# let (authn, store) = (state.authn.clone(), MemorySessionStore::new());
let sessions = authn
    .sessions(store, signing_key)?
    .with_binding(UserAgentBinding);
# let mut browser = Browser::new(serve(routes(), state, sessions)?);
# assert_eq!(browser.get("/sign-in").await?, "signed in");
# assert_eq!(browser.copied_to("another/1").get("/whoami").await?, "guest");
# assert_eq!(browser.get("/whoami").await?, "alice");
# Ok(())
# }
```

It returns the `User-Agent` header. There is no separate
pepper: the signing key is the secret, so an attacker who reads session rows
cannot recompute a fingerprint. Rotating the signing key changes every
fingerprint, so during a rotation window the layer accepts the value under
either key.

A `BindingRequest` holds the request's headers (`request.headers()`) and the
client address the stack's edge resolved (`request.address()`). Every request
the layer serves carries that address, so a request cannot switch off an
address binding by leaving it out. A request that reaches a bound layer
without it, because a layer of yours rebuilt the request without its
extensions, is answered 500 with an error line. The binding gets no client
certificate: a session is not bound to the certificate.

For anything richer, implement the trait: the user agent with a prefix of the
client address, a channel-binding value, or a client hint your front end sets
in a header. Return the raw material; the layer does the keying and the
constant-time comparison.

## What a mismatch does

A mismatch makes the request a guest's; there is nothing to configure. The
handler runs under a new, empty session and the response replaces the cookie,
so that client is logged out. The stored session is not deleted: the client it
is bound to keeps it until it expires or is revoked. The user's other sessions
are untouched. The mismatch is logged at `warn` and counted on the session
metrics; it writes no audit row.

The binding material must therefore not change under a legitimate user.
`User-Agent` survives a network change and a reload, and changes on a browser
update, which logs the user out once. An address-derived binding fails on
mobile networks, which is why none ships.

A request for which `extract` returns `None` (for example, no `User-Agent`
header) is not skipped. The session is bound to a fixed "no material" value:
a session that signed in without the header fails on a replay that sends one,
and a bound session fails on a request that omits it. For a softer rule,
implement your own `SessionBinding`.

## When the check runs

The fingerprint is compared once per HTTP request, as the request enters the
session layer. It is set at the first transition out of `Guest`:
`set_identifying` when the username is submitted, `begin_authenticating` when
a multi-factor flow starts, `set_pending_workflow` when a signup workflow
starts, `set_authenticated` when authentication completes.
So a session cannot be replayed from another device even before MFA. Once set,
it is rewritten only during a key rotation: a fingerprint that matched under
the previous signing key is rewritten under the current one.

A session past `Guest` with no stored fingerprint (stored before binding was
turned on, or on a path that bound nothing) is bound to the client of its next
request. That request is trusted, since there is nothing to compare; turn
binding on before the sessions you care about exist. There is no fail-open
setting: with binding configured, every request yields a fingerprint.

A WebSocket (over HTTP/1.1, or a `CONNECT` over HTTP/2) or an SSE stream is
checked at the upgrade and never again. Where a long-lived connection matters,
re-check on its messages; for a WebSocket, `RevocationAwareSocket` closes it
when its session is revoked or reaches an age cap.

## Reading the client IP

The session layer reads no forwarded header; the default binding does not use
the address. Your own code does: a Cedar policy on `ip_address`, a rate-limit
key, an audit row. The stack's edge resolves the address once, and every
consumer reads `ClientAddress`.

`X-Real-IP`, or the first entry of `X-Forwarded-For`, is a value any client
can set. axess has no function that reads either header without checking the
peer: the edge believes a forwarded value only from a peer your
`TrustedProxies` trusts.

The audit trail matters most. `RequestAudit` takes no address argument. It
reads the address the edge resolved: from the forwarded chain your
`TrustedProxies` vouch for, the peer, or an address source of your own
(`Edge::supplied`) for a front end whose header axess cannot check (its
`ip_source` then reads `supplied`). A null `ip_address` is honest; a forged one
is not. A failed audit write fails the login, so those rows always exist, and
a forged address in them is evidence written by its subject.

Require that the request's actual peer is a proxy you trust before believing
anything it forwarded:

```rust,no_run
use axess::client_address::TrustedProxies;
use axess::{AuthStack, Edge};

# use axess::{Sessionless, Stacked};
# use axess_check_book::setup::sessions::AppState;
# async fn run(
#     app_state: AppState,
#     routes: axum::Router<Stacked<Sessionless, AppState>>,
#     listener: tokio::net::TcpListener,
# ) -> Result<(), Box<dyn std::error::Error>> {
// Addresses, CIDR ranges, or both. `TrustedProxies::loopback_only()`
// covers a same-pod sidecar like Envoy or NGINX.
let trusted = TrustedProxies::from_cidrs(["10.0.0.0/8"])?
    .with_cidrs(["2001:db8::/32"])?;

// Resolve once, outside every route, where the peer is still known.
let served = AuthStack::new(app_state, Edge::new(trusted)).edge(routes).serve();
axum::serve(listener, served.into_make_service()).await?;
# Ok(())
# }
```

Handlers then take a `ClientAddress` and a `RequestAudit`, which reads the resolved address itself:

```rust
use axess::client_address::ClientAddress;
use axess::{App, authn::RequestAudit};

# use axess::{MemorySessionStore, testing::test_signing_key};
# use axess_check_book::setup::sessions::{AppState, Browser, application, backend, serve};
# use axum::{Router, body::Body, http::Request, routing::get};
async fn login_route(
    App(state): App<AppState>,
    audit: RequestAudit,
    address: ClientAddress,
) -> String {
    let service = state.authn.with_audit_context(audit);
    // ... the login, through `service`; and `address.ip()` where a policy
    // or a key needs the address.
    address.ip().to_string()
}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let state = application(backend());
# let sessions = state.authn.sessions(MemorySessionStore::new(), test_signing_key(1))?;
# let app = serve(Router::new().route("/login", get(login_route)), state, sessions)?;
# let forged = "192.0.2.5, 203.0.113.9"; // the second is what the proxy appended
# let request = Request::get("/login").header("X-Forwarded-For", forged).body(Body::empty())?;
# let answer = Browser::new(app).send(request).await?;
# assert_eq!(axum::body::to_bytes(answer.into_body(), 64).await?, "203.0.113.9");
# Ok(())
# }
```

An empty `TrustedProxies` trusts nothing and returns the peer: the right
default for a service with no proxy in front.

### How `X-Forwarded-For` is read

Each hop appends the address it saw, so a client can send its own value and a
correct proxy appends the real one after it:

```text
client sends:  X-Forwarded-For: 192.0.2.5
proxy appends:                  192.0.2.5, 203.0.113.9
                                ^^^^^^^^^  ^^^^^^^^^^^
                                attacker   real client
```

The leftmost entry is whatever the attacker chose. So the walk starts at the
right, skips hops that are trusted proxies, and returns the first address that
is not. Everything to its left is discarded.

- A malformed entry stops the walk and yields the peer: past it, which hop
  wrote what cannot be known.
- If every entry is a trusted proxy, the request came from inside your
  perimeter, and the peer is the answer.
- Every `X-Forwarded-For` line is joined in order before the walk (RFC 9110
  §5.3 makes repeated lines one comma-joined list). Reading only the first
  line would let the client's own header decide, when a proxy adds a separate
  line rather than appending.
- A CIDR with bits set below its prefix is refused, not widened: `10.0.0.5/8`
  reads like one host and means sixteen million. Write `10.0.0.0/8` or
  `10.0.0.5/32`.

### `X-Real-IP`

`X-Real-IP` is read only when you assert, with
`TrustedProxies::proxy_overwrites_real_ip`, that the proxy in front overwrites
it, and then only when `X-Forwarded-For` is absent and exactly one
`X-Real-IP` line is present (more than one means something appended, and the
first is the client's). It is a single value with no chain, so a proxy that
passes a client's value through looks the same as one that set it.

A proxy does not set it by default. nginx sets it only with
`proxy_set_header X-Real-IP $remote_addr`; without that line a client's value
passes through. Caddy never sets it, but always sets `X-Forwarded-For`, which
the walk prefers. The risk is a proxy that sets no `X-Forwarded-For` and passes
a client's `X-Real-IP` through: with the assertion, the client's value is
believed. If you cannot say which your proxy does, leave the assertion off and
make the proxy set `X-Forwarded-For`.

### Getting the address onto the event

An extractor carries the address onto the event, not the route:

```rust
# use axess::authn::{FactorOutcome, RequestAudit};
# use axess::{App, AuthSession, MemorySessionStore, testing::test_signing_key};
# use axess_check_book::setup::sessions::{AppState, Browser, LoginError, application, backend, serve};
# use axum::{Form, Router, body::Body, http::{Request, StatusCode}, routing::post};
# #[derive(serde::Deserialize)]
# struct LoginForm { username: String, password: String }
async fn login_route(
    session: AuthSession,
    App(state): App<AppState>,
    audit: RequestAudit,
    Form(form): Form<LoginForm>,
) -> Result<StatusCode, LoginError> {
    // The request-scoped handle. Cheap: the collaborators are shared,
    // only the context differs.
    let service = state.authn.with_audit_context(audit);
    let login = service
        .login_with_password(&form.username, "acme", &form.password, &session)
        .await?;
    Ok(match login {
        FactorOutcome::Authenticated => StatusCode::NO_CONTENT,
        // The page asks for the next factor.
        FactorOutcome::FactorRequired(_) => StatusCode::ACCEPTED,
        // The same for an unknown name and a wrong password.
        _ => StatusCode::UNAUTHORIZED,
    })
}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let backend = backend();
# let state = application(backend.clone());
# let sessions = state.authn.sessions(MemorySessionStore::new(), test_signing_key(1))?;
# let app = serve(Router::new().route("/login", post(login_route)), state, sessions)?;
# for (form, answer) in [
#     ("username=alice&password=Sample2%2B", StatusCode::NO_CONTENT),
#     ("username=alice&password=wrong", StatusCode::UNAUTHORIZED),
#     ("username=nobody&password=wrong", StatusCode::UNAUTHORIZED),
# ] {
#     let request = Request::post("/login")
#         .header("Content-Type", "application/x-www-form-urlencoded")
#         .header("X-Forwarded-For", "203.0.113.9")
#         .body(Body::from(form))?;
#     let status = Browser::new(app.clone()).send(request).await?.status();
#     assert_eq!(status, answer, "{form}");
# }
# let rows = backend.identity_store().events();
# assert!(!rows.is_empty());
# assert!(rows.iter().all(|row| row.ip_address == "203.0.113.9".parse().ok()), "{rows:?}");
# Ok(())
# }
```

`RequestAudit` reads the resolved address, the user agent, the request id and
the session key from the request, and `record()` gives the stored
`AuditContext`. No argument lets a header-derived address reach it, and
`with_audit_context` takes only a `RequestAudit`; no handler takes an
`AuditContext`.

`login_with_password`, `begin_login` and `verify_factor` exist only on
`RequestAuthnService`, the type `with_audit_context` returns, not on the
`AuthnService` in application state.
So a handler cannot call `state.authn.verify_factor` and leave the address
blank on the failed-password rows a brute-force query counts.
`RequestAuthnService` derefs to the service, so the application-scoped calls
(`check_session`, the revocation methods, the capability predicates) are
reachable through the same handle.

Derive the handle per request. One held in application state pins a single
client's address onto every later event, which is worse than a blank one: the
rows look complete.

A flow that attributes no client says so with `AuthnService::without_client()`.
axess uses it in three places: a session the session layer ends, an IdP
back-channel logout, and a provider change the follower makes. Its rows record
`ip_source = 'unknown'`, and *Audit events* has the query that finds them. A
login through it is throttled on the account alone, and a tenant with an IP
policy refuses it: a policy that cannot be evaluated is not satisfied.

## Sealed rows at rest

With a `SessionCrypto` configured, a store keeps each session sealed with
AES-256-GCM under a key derived for that record. HKDF-Expand turns the
configured key, under two labels, into the HMAC key the record keys derive
from and the AES-256-GCM key of `SessionCrypto::encrypt_with_aad`, so no key
serves as both an AES key and an HMAC key. A row 0.20.0 sealed, with its
record key derived under the configured key itself, carries its own marker and
is refused as `CryptoError::EarlierForm`; only the store's
[`reseal_earlier_rows`](../production/operations.md#re-sealing-every-row)
opens it, to write it in the current form.

The additional authenticated data binds a sealed row to its session's key, so
a blob copied into another session's row does not open. It binds no revision:
whoever can write the store can put back an older blob of the same row, or
the whole row with its revision and expiry, and it opens as that session's
state.

Login, every completed step-up, an impersonation's start and end, and a logout
move the session to a new key and delete the row under the old one. Under a
layer without a registry, a rotation of a session that goes on (a step-up, the
start or end of an impersonation, `rotate_session`) leaves a guest's row there
instead, which names the new key until its lifetime has passed. Neither stops a
restore: a writer who puts the old row back makes it open for whoever holds a
cookie naming that key, such as one stolen before a logout.

The session registry refuses that row. `Sessions` built with a registry check
every signed-in session against it on every request
([Revocation](lifecycle.md#revocation)), and the rotation moved the
registry's entry to the new key. A signed-in row put back under a rotated-away
key, or of a session that signed out, is ended as revoked. A restore then
returns at most a state the session held under its current key. The check is
off under `Sessions::without_registry_insecure`, does not run while the
registry cannot answer under `UnknownLiveness::Accept`, does not cover a session that
has not signed in, and does not hold against a writer who can also write the
registry. Beyond that, the store's own controls apply ([Security
posture](../production/security-posture.md)); [absolute times in the sealed
blob](sealed-blob-times.md) covers a row's expiry.

## Defending against XSS

`HttpOnly` stops a script from reading the cookie. A script running in the page
can still:

- send requests as the user, with the cookie attached. CSRF protection stops
  requests forged from another site, but a script in your own page can read
  the token and send it;
- change the page to phish credentials or trick the user into actions.

The defence against both is a Content Security Policy, which belongs to the
application. The session layer constrains the cookie; it does not by itself
defend against XSS.

## CSRF defences

`SameSite=Lax` sends the cookie on top-level cross-site navigations that use
GET (a link, a `method="get"` form), not on a cross-site POST, XHR or `fetch`.
The defences for what remains:

- Use POST, PUT, DELETE or PATCH for state changes; keep GET safe.
- Serve the routes as guarded routes, `stack.guarded(routes).csrf(config)`:
  the CSRF step every guarded assembly takes, inside the sessions. Routes that
  take writes without it are served by name with
  `stack.session_without_csrf(routes)`; put your own CSRF check in its slot
  for a cross-origin or deferred use.

  The step is the signed double-submit cookie pattern. The token is an HMAC
  over the label `axess.csrf.v2`, a zero byte, the nonce and the session's key,
  so no HMAC the same key computes for another use is a CSRF tag, and a token
  fails once the session moves to a new key (at login and step-up, and
  wherever the application rotates it: a factor added, a password changed, a
  tenant switched). A token minted by 0.20.0 or earlier carries no label and
  is refused: a form rendered before the upgrade fails once, and its page
  reloads.

  The middleware reads the token from the `X-CSRF-Token` header (AJAX) or the
  `_csrf` form field (`application/x-www-form-urlencoded` only; multipart
  uploads use the header). A handler embeds the token it takes as
  `CsrfFormToken` or, after rotating the session, the one
  `CsrfTokenIssuer::token` mints for the new key.
- Add Origin/Referer validation with `CsrfConfig::require_origin`. It is off
  by default, because it would break server-to-server bearer-token clients of
  browser routes. When on, a state-changing request must present an `Origin`
  (or one derived from `Referer`) that matches an allowed origin, and pass the
  token check. An allowed origin is `http` or `https`; any other scheme, such
  as `wss` or `blob`, is refused, configured or presented. A configured entry
  with a username or password, a path other than `/`, a query or a fragment is
  dropped with a warning, not reduced to its origin:
  `https://app.example@evil.example` is the origin `https://evil.example`.
  `require_origin` panics when no entry is left.
- An application embedded cross-origin needs `SameSite=None` and the token
  check. `SameSite=None` requires `Secure`: `sessions(..)` refuses a cookie
  with `SameSite=None` and no `Secure`, naming the setting.

## Troubleshooting

**The browser does not send the cookie.** Sessions disappear between requests.
The cause is almost always `Secure` on an `http://` connection, `Strict` on a
cross-site navigation, or a `Path` that does not match the URL. Inspect the
cookie in the browser's dev tools.

**The fingerprint changes for the legitimate user.** Users are logged out with
a `session fingerprint mismatch` line at `warn`, and the binding-mismatch count
rises. The comparison is exact. `UserAgentBinding` changes only on a browser
update; a binding of your own that reads an address, or a header a proxy
rewrites, changes on every network change. Return material that is stable for
one client, or bucket it before returning it.

**The trusted-proxy configuration yields the wrong address.** Audit rows,
rate-limit keys and IP policies see the proxy's address, or one the client
chose. The session is affected only if your own `SessionBinding` reads the
address. The cause is a source trusted by mistake (a debug endpoint, a VPN
that can set the header) or a proxy missing from the trusted list.

## Further reading

*Session lifecycle and crypto envelope* covers the cookie and the
orchestration that issues it. *Backends* covers the stores that persist the
fingerprint. *Security posture* covers the production crypto requirements,
including the signing-key length and the FIPS notes. *Operations runbook*
covers signing-key and envelope-key rotation; its per-tenant pepper belongs to
the device fingerprint, not to the session fingerprint.
