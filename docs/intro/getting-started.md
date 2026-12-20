# Getting started

By the end you have a running Axum application that logs a user in with
a password, holds the session in a signed cookie, and refuses a
protected route until the login completes. No database: the backend and
the session store live in memory, and replacing them with SQLite ones is
covered at the end and in
[`examples/sqlite/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/sqlite).

**Already have an Axum application?** Add the dependencies in
*Dependencies*, drop in the `Sessions`, the stack and `AuthnService` from
*The minimum viable wiring* (with the two replacements it names for the
examples' helper crate), and wire the handler from *Adding password
login*.

## Prerequisites

You need Rust 1.95.0 or later on the stable channel (the workspace MSRV),
Axum 0.8.x, and a Tokio runtime in your binary (`#[tokio::main]` is
fine). The defaults need no system library, broker or IdP: the password,
TOTP, HOTP and email-OTP factors are on by default, and the in-memory
session store and backend need only the `memory` and `testing` features.

## Dependencies

The dependencies of this chapter's example:

```toml
[dependencies]
# The facade: depend on this, never on the internal crates.
axess = { version = "0.21.0", features = ["memory", "testing"] }
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "net"] }
serde = { version = "1", features = ["derive"] }
```

The facade's defaults enable `authz` and `device`; everything else is a
feature. `memory` turns on the in-memory session store and `testing`
turns on `InMemoryBackend`. A deployment with a real database needs
neither, and a release build with `testing` on refuses to compile (see
*Test doubles in a release build* in the security posture chapter).

The example this chapter follows, `examples/minimal`, also depends on the
examples' helper crate, `axess-example-dev-env`, which is not published
and which your application does not need: *The minimum viable wiring*
names what replaces its two calls.

The feature reference is in the
[crate-level docs on docs.rs](https://docs.rs/axess) and the project's
[`README`](https://github.com/GnomesOfZurich/axess/blob/main/README.md).
Each feature's chapter in this book names the feature at the top.

## The minimum viable wiring

Four moving pieces, in the order you wire them:

1. **The backend** looks up users and verifies their factors.
2. **The session store** persists session data across requests.
3. **A signing key** HMAC-signs the cookie so it cannot be tampered with.
4. **`AuthnService`** is what handlers reach for to drive the state machine.

Two things sit on top, both parts of the stack (`AuthStack`). Its
session assembly applies the `Sessions`, which read the cookie at the
start of every request, hydrate the session, and write it back on
response; a handler can take `AuthSession` only under such an assembly,
so a router that forgot the sessions does not compile. The stack's edge
(`AuthStack::edge`, then `serve()`) works out the
client's address once, from the TCP peer and the proxies you configure as
trusted, so that nothing downstream has to read a header and guess. Serve
what it returns with `served.into_make_service()`, which always hands the
edge the peer address. *The stack* has the whole order of what wraps a
route, and where a gate or a limiter goes.

The whole wiring fits in one file:

```rust,ignore
{{#include ../../examples/minimal/src/main.rs:wiring}}
```

Two of its calls come from the examples' own helper crate,
`axess-example-dev-env` (`examples/dev-env`), which is not published:
`secure_cookies` and `serve_beside`. In your own application, write
`.with_secure(true)` in place of the first (see *Cookie security*), and
serve with `axum::serve` under your application's own supervision of its
background tasks in place of the second (see *What each line is doing*).
Within the repository the example, which also holds the login handler of
the next section, compiles and runs as it stands:
`cargo run -p axess-example-minimal`. Visiting `http://127.0.0.1:3000/`
returns "everyone can see this". Visiting `/dashboard` returns 401,
because no session is authenticated yet. The login flow is the next
section.

### What each line is doing

`PROFILE` names the profile the application runs under, the strict one
(`SecurityProfile::Strict`, in `axess::profile`), and `PROFILE.values()`
gives its values: the Argon2id cost, the reset lifetimes, the lockout
and the session lifetimes a deployment that holds money or regulated
data runs with. *The strict security profile* names each one. The
example takes the service, the backend's lockout policy and the sessions
from it.

`InMemoryBackend::new()` constructs a backend that holds users, factor
configurations, and authentication-attempt logs in memory.
`with_lockout_policy` gives it the profile's lockout policy
(`ProfileValues::lockout_policy`), which the service built under the
profile serves as it stands. The
convenience method `with_default_tenant` registers the tenant `default`, which a
login names and looks up, and `with_user_password` seeds one user (`alice`, in
that tenant, with the Argon2id-hashed password `Sample2+`).
Production replaces it with a backend that implements `IdentityStore`
and `FactorStore` against your database.

`MemorySessionStore::new()` is the simplest session backend. Session
data lives in a `HashMap` behind an `RwLock` and disappears on
process exit. The first replacement is
`axess::backends::sqlite::SessionStore` (with the `sqlite` feature),
covered in *Backends*.

`AuthnService::builder_from_backend(backend)` starts a service whose
identity store and factor store are the same object: it is shorthand for
`AuthnService::builder(backend.clone(), backend)`. The two can be
different types. `authn_service` passes the
builder through `ProfileValues::authn_service_builder`, which applies the
profile's values first, so a setting made after them stays as written,
and holds the service to them: `build` refuses a setting looser than the
profile's. `.with_registry` hands the service the session registry it
records logins in. Both read the clock `authn_service` is given: `main`
passes the system clock, and a test passes a mock one, so the test sets
the time the service and the registry read.

`service.sessions(store, signing_key)` builds the `Sessions` from the
service, so they consult the registry the service records logins in (a
password reset or a forced logout ends the session on every route) and
write an audit row for each session they end by themselves. The key is a
`SigningKey`, which refuses a wrong length or a constant placeholder. The
chained `.with_config` takes the profile's session lifetimes from
`ProfileValues::session_config_builder`: a 15-minute idle lifetime, and
an authenticated session ended eight hours after its login (the library
defaults are 24 hours idle and 7 days from login). `.with_secure` keeps
the `Secure` cookie attribute on unless `AXESS_DEV_INSECURE_COOKIES=1` is
set in a debug build. See *Cookie security* below.

The routes are a `Router<Stacked<SessionOnly, Service>>`: their state
names the level they stand at and the application's state, which a
handler reads with `App<T>` where plain Axum reads `State<T>`.
`stack.session_without_csrf(routes)` puts them inside the sessions
without a CSRF step, which this example names because it takes its login
from `curl`; a browser application serves its routes with
`stack.guarded(routes).csrf(config)`, which every request that writes
must pass. `.sessions(sessions, SessionPrincipals::session())` applies the sessions, and refuses a cookie
setting no browser honours, naming the setting.

`MemorySessionStore` keeps expired sessions until they are purged, so a
loop beside the server purges them every five minutes.
`serve_beside`, from the examples' shared helper crate
(`examples/dev-env`), serves until the server stops or until that loop
ends: a loop that panics stops the process with the reason. In your own
application, supervise background tasks so that none dies unseen.

`AuthSession` is an Axum extractor. Receiving it as a handler argument
hydrates the session for the current request, and `is_authenticated()`
returns true only when the state is `AuthState::Authenticated`. There
are also `is_guest()`, `is_authenticating()`, and a typed `.state()`
accessor to match on the enum.

## Adding password login

The convenience seeded by `with_user_password` configures a
single-factor method called `password`. A login is two HTTP requests.
The first is `POST /login` with a JSON body carrying the username and
password. Axess transitions the session from `Guest` to
`Authenticating`, verifies the password, and on success transitions to
`Authenticated`. The second, and every request after it, carries the cookie that
identifies the session, and `AuthSession` reads `Authenticated`.

```rust,ignore
use axess::authn::{
    AuthnService, FactorCredential, FactorOutcome, LoginOutcome, RequestAudit,
    RequestAuthnService,
};
use axess::{App, AuthSession, InMemoryBackend};
use axum::{http::StatusCode, response::IntoResponse, Json};
use serde::Deserialize;
use std::sync::Arc;

{{#include ../../examples/minimal/src/main.rs:login}}
```

The handler meets two outcome types.

`begin_login` returns a `LoginOutcome`: the answer to "can this
identifier start a login at all, and what does it need first?"
`FactorRequired(FactorKind)` says the flow is open and names the first
factor. `InvalidCredentials` and `Locked` say it is not. Handle those
two here rather than falling through, or the code goes on to offer a
password prompt for an account that is locked or does not exist.
(`Locked` is answered only when the service is built with
`with_lockout_revealed_on_begin`; by default a locked account gets
`InvalidCredentials`, as an unknown identifier does, so nothing is
learned about the account before any proof.)

Before each of those early refusals the handler calls
`burn_password_check`, which spends one Argon2id verification against a
fixed dummy hash. Without it an unknown username is answered in about a
millisecond and a real one in tens of milliseconds, which tells a guesser
which usernames exist. `login_with_password` makes both calls and does
this for you.

A refused attempt also ends the login it began: `login` clears the session
on every answer that is not a success. Otherwise the cookie would say
which usernames exist: `begin_login` opens a login in the session for a
username that exists and leaves the session untouched for one that does
not, and the `Sessions` set a cookie only for a changed session.
`login_with_password` clears on every refusal too.

`verify_factor` returns a `FactorOutcome`: the answer to "did this one
credential check out, and are we done?" `Authenticated` is the terminal
success: every required factor has passed and the session is now
`Authenticated`. `FactorRequired(FactorKind)` means this factor
verified but another is needed; the state stays `Authenticating` and
the variant names what comes next. `InvalidCredential` is a wrong
password, and `Locked` is the lockout policy firing on this attempt.

Both calls take the session, but in different positions:
`begin_login(identifier, tenant, session)` and
`verify_factor(credential, session)`. Neither takes a client address:
the stack's edge resolves it once and the handle carries it.

No variant means "logged in after one factor of several":
`is_authenticated()` returns true only when every required factor has
passed.

## Wiring the login route

The wiring above already routes `/login`, through `login_route()`:

```rust,ignore
fn login_route() -> MethodRouter<Stacked<SessionOnly, Service>> {
    let per_account = RateLimiter::by_login_identifier(config, 16 * 1024);
    post(login.limit_logins(per_account))
}
```

`limit_logins` puts the per-account login limit on the handler: ten
attempts a minute for each account, from every address together, so a
guesser who rotates addresses still spends one budget. The identifier it
counts is the one the handler's own `Json<LoginForm>` value names
(`LoginForm` implements `LoginIdentified`). The body, held to 16 KiB, is
read once, and a request past the limit is answered 429 before the
handler runs.
`LimitedLogin` extracts only in a handler that `limit_logins` wraps, so a
login route without its limit does not compile. *Rate limiting* covers
the login limit in full.

The application's state reaches `login` as `App<Service>`, from the
stack, not from `with_state`; and the sessions are a step of the
assembly, not a tower layer of the router.

A login flow now works end-to-end. Start the server, `curl` once to
log in, hold the cookie, `curl` again to reach `/dashboard`.

```bash
$ curl -c jar -X POST http://127.0.0.1:3000/login \
       -H 'content-type: application/json' \
       -d '{"username":"alice","password":"Sample2+"}'
logged in

$ curl -b jar http://127.0.0.1:3000/dashboard
welcome
```

## What just happened

A full request walks the following path. The numbers are those of the
numbered comments in the example's wiring.

The browser sends the request with a `Cookie:` header carrying the
session id. The stack's edge (6) resolves the client address first. The
`Sessions` (5) then extract the cookie, verify its HMAC signature
against the signing key, look up the session in the
`MemorySessionStore` (2), and rebuild the `AuthState`. Axum
invokes the handler with the hydrated `AuthSession` extractor. The
handler reads or mutates the session through `AuthnService` (4), and
mutations flag the session dirty. On response, the `Sessions`
re-serialise the session if it is dirty, re-sign the cookie, and set it
on the response.

The state machine, the backend, the session store and the stack are
independent: replacing the backend or the session store changes no other
part.

## The second walkthrough: signing in with an identity provider

Here the user signs in at an identity provider (Entra, Google,
Keycloak) and the application accepts its word. The login ends in the
same place, an `Authenticated` session behind the same cookie, but the
application decides which local user the provider's answer names.
[`examples/oauth/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/oauth)
is that path from the redirect to a profile page. It needs the `oauth` and
`jwt-rust-crypto` features on the facade.

The login is three calls, and the middle one is yours:

1. `begin_oauth_login_in_tenant` sends the browser to the provider. Naming
   the tenant here makes `complete_oauth_login` refuse a user from any other.
2. `finish_oauth_login` runs when the browser comes back. It checks
   that the callback arrived on the route of the provider the login began
   with (`OAuthCallbackRoute::global(name)` here), and it checks the
   state, the PKCE verifier, the ID token's signature, issuer, audience,
   nonce and expiry, and the `iss` parameter of the response (RFC 9207). It
   returns the claims. It also leaves a claim lock in the session, a value
   derived from this provider, this subject and this session.
3. `complete_oauth_login` takes a local `User` and those claims, checks the
   lock, and makes the session `Authenticated`. Claims that did not come out
   of step 2 for this session do not pass.

Between 2 and 3 the application turns claims into a user. The example keeps a
**federated-identity table** of `(issuer, subject)` to local user id, and
nothing else is ever the link. The email address is not: it changes hands,
and one provider lets users type it while another verifies it. The same
address from a second issuer is a second identity, and a second user.

```rust,ignore
{{#include ../../examples/oauth/src/app.rs:callback}}
```

An identity with no link goes to the tenant's **provisioning policy**. A
tenant that provisions just in time creates the local user on the spot and
links it; a tenant that does not (`Provisioning::LinkedOnly`) refuses the
login with a 403, and an administrator links people beforehand. Either way
the next login of a known identity finds the same user.

The page after login reads the axess session, not the claims:

```rust,ignore
{{#include ../../examples/oauth/src/app.rs:profile}}
```

Logout works from both ends. `POST /auth/logout` ends the local session and
sends the browser to the provider's logout endpoint with the ID token as the
hint (RP-initiated logout); `POST /auth/backchannel-logout` takes the signed
logout token the provider posts when the user signs out there, and ends the
session it names. The example's test drives all of this as a browser does,
against an in-process provider: `cargo test -p axess-example-oauth`. The
*OAuth 2.0 and OIDC* chapter has the rest: refresh, FAPI, and what each
provider needs registered.

## Signing keys

The example draws a fresh random 32-byte signing key each time it
starts, so a restart signs everyone out. That is for a demonstration
only.

In production the signing key is a 32-byte random value loaded from a
secrets manager (AWS Secrets Manager, GCP Secret Manager, HashiCorp
Vault, sealed Kubernetes secrets, or your platform's equivalent). The
key must stay the same across process restarts: every session cookie's
HMAC is computed with it, so a changed key invalidates every existing
session on its next request.

To rotate the signing key, use `Sessions::with_previous_signing_key`:
cookies signed with the previous key still validate while new ones are
signed with the new key. (`SessionCrypto::with_previous_key` rotates a
different key, the one of the at-rest envelope.) The *Operations
runbook* has the rotation sequence.

## Cookie security

The example turns `Secure` off only when `AXESS_DEV_INSECURE_COOKIES=1`
is set, which permits the cookie over plain HTTP for `localhost`
development, and only in a debug build: `secure_cookies`, from the
examples' helper crate (`examples/dev-env`), ignores the variable in a
release build and says so on standard error. In production you
terminate TLS at the edge and leave `Secure` on, as it is by default
(`.with_secure(true)`), so the cookie is sent only over HTTPS. The other
defaults are production values: `HttpOnly` on, `SameSite=Lax`, and the
application root as the cookie path.

The *Cookies, fingerprinting, hijack detection* chapter covers the
rest of the surface: the HMAC fingerprint binding that detects when a
session cookie is replayed from a different user agent, the
trusted-proxy configuration that controls how `X-Forwarded-For` is
interpreted, and the `SameSite=Strict` trade-off.

## Going further

[`examples/sqlite/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/sqlite)
extends the same shape with what a production deployment needs:

- A real SQLite backend: `OurBackend` implements `IdentityStore` and
  `FactorStore` over a `sqlx::SqlitePool`.
- A SQLite-backed session store with AES-256-GCM encryption at rest.
- Password plus TOTP two-factor login for a second user, self-service
  signup and TOTP enrollment, and a password reset by a one-time link.
- A rate limit per client address on every auth form, each form with a
  bucket of its own, a health check on the session store, and atomic
  auth-attempt counters exposed at `/metrics`.
- A background interval task that purges expired sessions.

Its wiring is in `src/web/app.rs`. Then choose the next chapter by goal:

| Goal | Next chapter |
|---|---|
| Add a second factor (TOTP, FIDO2, OAuth) | *Factors and methods* |
| Replace `InMemoryBackend` with your database | *Identity store implementation* |
| Switch the session store to Postgres, MySQL, or Valkey | *Backends: SQLite, Postgres, MySQL, Valkey* |
| Add authorisation policies | *Cedar policy fundamentals* |
| Run multiple tenants | *Multi-tenancy* |
| Federated login (Google, Okta, Entra ID) | *OAuth 2.0 and OIDC* |
| Workload identity for non-human callers | *Workload identity overview* |
| See what wraps a route, and where a gate or a limiter attaches | *The stack* |
| Production deployment | *Operations runbook* |

## Common stumbling points

If a handler that takes `AuthSession` is "not a handler" of its router,
the router stands at a level with no session: its state must be
`Stacked<Guarded, ..>` or `Stacked<SessionOnly, ..>`, and the router must
reach the edge through `stack.guarded(..)` or `stack.session_without_csrf(..)`
and `.sessions(..)`. A gate before CSRF reads the session through
`ReadOnlySession`.

If `begin_login` returns `InvalidCredentials` for a user you are sure
exists, check the tenant. The example seeds `alice` in tenant `default`,
and naming a different tenant gives the same `InvalidCredentials` as a
wrong password: axess does not tell a caller that a user exists
elsewhere, or at all.

If sessions disappear on process restart, that is correct for
`MemorySessionStore`. Use `axess::backends::sqlite::SessionStore`,
`axess::backends::postgres::SessionStore`,
`axess::backends::mysql::SessionStore`, or
`axess::backends::valkey::SessionStore` (each behind the feature of the
same name) for persistence. See *Backends*.

If you need to attach application data to a session, `SessionData` has
a `custom` field for that. Its serialised size is capped at 64 KiB by
default (`Sessions::with_max_custom_bytes` changes it), so a session
cannot grow without bound. See *The session state machine* §"Custom
session data".

To log a user out, call `AuthSession::clear()` or
`service.logout(&session).await`; either resets the state to `Guest`, rotates
the session id (defeating fixation), and clears the cookie on
response.
