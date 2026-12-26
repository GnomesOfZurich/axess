# Getting started

By the end you have a running Axum application that logs a user in with
a password, holds the session in a signed cookie, and refuses a
protected route until the login completes. No database: the backend and
the session store live in memory, and replacing them with SQLite ones is
covered at the end and in
[`examples/sqlite/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/sqlite).

**Already have an Axum application?** Add the dependencies in
*Dependencies*, and take the sessions, the stack, the `AuthnService` and the
login handler from *The whole program*.

## Prerequisites

You need Rust 1.95.0 or later on the stable channel (the workspace MSRV),
Axum 0.8.x, and a Tokio runtime in your binary (`#[tokio::main]` is
fine). The defaults need no system library, broker or IdP: the password,
TOTP, HOTP and email-OTP factors are on by default, and the in-memory
session store and backend need only the `memory` and `testing` features.

## Dependencies

The dependencies of this chapter's program:

```toml
[dependencies]
# The facade: depend on this, never on the internal crates.
axess = { version = "0.22.0", features = ["memory", "testing"] }
axum = "0.8"
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread"] }
serde = { version = "1", features = ["derive"] }
```

The facade's defaults enable `authz` and `device`; everything else is a
feature. `memory` turns on the in-memory session store and `testing`
turns on `InMemoryBackend`. A deployment with a real database needs
neither, and a release build with `testing` on refuses to compile (see
*Test doubles in a release build* in the security posture chapter).

The feature reference is in the
[crate-level docs on docs.rs](https://docs.rs/axess) and the project's
[`README`](https://github.com/GnomesOfZurich/axess/blob/main/README.md).
Each feature's chapter in this book names the feature at the top.

## The whole program

This is all of `src/main.rs`. It signs in one user, `alice`, whose password
is `Sample2+`:

```rust
# mod program {
use axess::authn::{AuthnService, FactorOutcome, RequestAudit};
use axess::client_address::TrustedProxies;
use axess::prelude::*;
use axess::{
    App, AuthSession, AuthStack, Edge, InMemoryBackend, LimitedLogin, LoginIdentified,
    MemorySessionRegistry, MemorySessionStore, RateLimitConfig, RateLimiter, SecureRng,
    SessionOnly, SessionPrincipals, SigningKey, Stacked, SystemRng,
};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use std::{borrow::Cow, sync::Arc, time::Duration};
use tokio::net::TcpListener;

/// The application's state: the authentication service.
type Service = Arc<AuthnService<InMemoryBackend, InMemoryBackend>>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    run(TcpListener::bind("127.0.0.1:3000").await?).await
}

async fn run(listener: TcpListener) -> Result<(), Box<dyn std::error::Error>> {
    // 1. The backend: the users, and what verifies their passwords.
    let backend = InMemoryBackend::new()
        .with_default_tenant("default", "Default tenant")
        .with_user_password("alice", "default", "Sample2+");

    // 2. The session store.
    let store = MemorySessionStore::new();

    // 3. The key that signs the cookies: a new one at each start, so a
    //    restart signs everyone out. See "Signing keys".
    let mut key = [0u8; 32];
    SystemRng.fill_bytes(&mut key);

    // 4. The service, with the registry it records each login in.
    let service: Service = Arc::new(
        AuthnService::builder_from_backend(backend)
            .with_registry(MemorySessionRegistry::new())
            .build(),
    );

    // 5. The sessions, over the store and the service's registry.
    let sessions = service.sessions(store, SigningKey::try_from(key)?)?;

    // Ten attempts a minute for each account, from every address together.
    let per_account = RateLimiter::by_login_identifier(
        RateLimitConfig::builder()
            .max_requests(10)
            .window(Duration::from_secs(60))
            .build(),
        16 * 1024, // the longest body read, in bytes
    );
    let routes: Router<Stacked<SessionOnly, Service>> = Router::new()
        .route("/", get(public_page))
        .route("/dashboard", get(dashboard))
        .route("/login", post(login.limit_logins(per_account)));

    // 6. The stack: the sessions around the routes, and the edge around
    //    everything. The login comes from `curl`, which has no CSRF token;
    //    a browser application serves `stack.guarded(routes).csrf(..)`.
    let stack = AuthStack::new(service, Edge::new(TrustedProxies::loopback_only()));
    let app = stack
        .session_without_csrf(routes)
        .sessions(sessions, SessionPrincipals::session())?;
    axum::serve(listener, stack.edge(app).serve().into_make_service()).await?;
    Ok(())
}

async fn public_page() -> &'static str {
    "everyone can see this"
}

async fn dashboard(session: AuthSession) -> (StatusCode, &'static str) {
    if session.is_authenticated().await {
        (StatusCode::OK, "welcome")
    } else {
        (StatusCode::UNAUTHORIZED, "log in first")
    }
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

/// The name the login limit counts: the one the handler signs in.
impl LoginIdentified for LoginForm {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
    // The backend folds nothing beyond axess's own normalisation.
    fn fold(normalised: String) -> String {
        normalised
    }
}

async fn login(
    session: AuthSession,
    App(service): App<Service>,
    audit: RequestAudit,
    LimitedLogin(Json(form)): LimitedLogin<Json<LoginForm>>,
) -> (StatusCode, &'static str) {
    let login = service
        .with_audit_context(audit)
        .login_with_password(&form.username, "default", &form.password, &session)
        .await;
    match login {
        Ok(FactorOutcome::Authenticated) => (StatusCode::OK, "logged in"),
        // Not reached here: alice's one method asks for a password alone.
        Ok(FactorOutcome::FactorRequired(_)) => (StatusCode::ACCEPTED, "another factor is needed"),
        // One answer for a wrong password, an unknown name and a locked
        // account, so none of them says which names exist.
        Ok(_) => (StatusCode::UNAUTHORIZED, "invalid credentials"),
        Err(error) => {
            // The cause goes to the log, not to the caller.
            eprintln!("login failed: {error}");
            (StatusCode::INTERNAL_SERVER_ERROR, "try again later")
        }
    }
}
#
#     #[tokio::main]
#     pub async fn ask_it() -> Result<(), Box<dyn std::error::Error>> {
#         let listener = TcpListener::bind("127.0.0.1:0").await?;
#         let address = listener.local_addr()?;
#         tokio::select! { ended = run(listener) => ended, called = questions(address) => called }
#     }
#
#     async fn questions(server: std::net::SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
#         use axess_check_book::setup::production::Curl;
#         let form = |name, password| {
#             serde_json::json!({ "username": name, "password": password }).to_string()
#         };
#         let (mut alice, mut guest) = (Curl::new(server), Curl::new(server));
#         assert_eq!(alice.get("/").await?.body, "everyone can see this");
#         assert_eq!(alice.get("/dashboard").await?.status, 401);
#         let login = alice.post("/login", &form("alice", "Sample2+")).await?;
#         assert_eq!((login.status, login.body.as_str()), (200, "logged in"));
#         let page = alice.get("/dashboard").await?;
#         assert_eq!((page.status, page.body.as_str()), (200, "welcome"));
#
#         let wrong = guest.post("/login", &form("alice", "wrong")).await?;
#         assert_eq!((wrong.status, wrong.body.as_str()), (401, "invalid credentials"));
#         assert_eq!(guest.get("/dashboard").await?.status, 401);
#         let unknown = Curl::new(server).post("/login", &form("nobody", "wrong")).await?;
#         assert_eq!(wrong, unknown, "the same status, headers and body");
#         Ok(())
#     }
# }
# fn main() -> Result<(), Box<dyn std::error::Error>> { program::ask_it() }
```

Start it with `cargo run`. `curl` once to log in, hold the cookie, `curl`
again to reach `/dashboard`:

```bash
$ curl http://127.0.0.1:3000/dashboard
log in first

$ curl -c jar http://127.0.0.1:3000/login \
       -H 'content-type: application/json' \
       -d '{"username":"alice","password":"Sample2+"}'
logged in

$ curl -b jar http://127.0.0.1:3000/dashboard
welcome
```

A wrong password and a name nobody has get the same answer:

```bash
$ curl http://127.0.0.1:3000/login -H 'content-type: application/json' \
       -d '{"username":"alice","password":"wrong"}'
invalid credentials

$ curl http://127.0.0.1:3000/login -H 'content-type: application/json' \
       -d '{"username":"nobody","password":"wrong"}'
invalid credentials
```

### What each part is doing

The numbers are those of the comments in the program.

**The backend (1).** `InMemoryBackend` holds users, factor configurations
and the log of login attempts in memory. `with_default_tenant` registers the
tenant `default`, which the login names, and `with_user_password` seeds
`alice` in it, with her password hashed by Argon2id. Production replaces it
with a type of yours that implements `IdentityStore` and `FactorStore`
against your database.

**The session store (2).** `MemorySessionStore` keeps the sessions of this
process, has no bound and is lost when the process exits: it is for a
demonstration. The first replacement is
`axess::backends::sqlite::SessionStore` (feature `sqlite`), covered in
*Backends*.

**The signing key (3).** A `SigningKey` signs each cookie with HMAC, so that
nobody can alter one. It refuses a wrong length or a constant placeholder.

**The service (4).** `AuthnService` is what handlers reach for to sign
somebody in. `builder_from_backend(backend)` is shorthand for
`builder(backend.clone(), backend)`: the identity store and the factor store
can be two types. `with_registry` hands it the session registry, in which it
records each login.

**The sessions (5).** `service.sessions(store, key)` builds the `Sessions`
from the service, so they consult the same registry: a password reset or a
forced logout ends the session on every route. They also write an audit row
for each session they end by themselves. An idle session lasts 24 hours, and
any session at most 7 days from its login. The cookie is marked `Secure`, so
it is sent over HTTPS alone; `curl` and most browsers make an exception for
the loopback address, which is why the program works without TLS (see
*Cookie security*).

**The stack (6).** The routes are a `Router<Stacked<SessionOnly, Service>>`:
their state names the level they stand at and the application's state, which
a handler reads with `App<T>` where plain Axum reads `State<T>`.
`session_without_csrf(routes)` puts them inside the sessions with no CSRF
step, and says so by name; `sessions(..)` refuses a cookie setting no
browser honours. The edge (`stack.edge(app).serve()`) works out the client's
address once, from the TCP peer and the proxies you name as trusted, so that
nothing downstream has to read a header and guess. `loopback_only` is right
for a server bound to 127.0.0.1; a deployment behind a proxy names that
proxy's ranges. `into_make_service` hands the edge each connection's peer.
*The stack* has the whole order of what wraps a route, and where a gate or a
limiter goes.

**The login limit.** `limit_logins` counts the attempts on each account,
from every address together, so a guesser who rotates addresses still spends
one budget. The name it counts is the one the handler's own
`Json<LoginForm>` value gives, which is why `LoginForm` implements
`LoginIdentified`. A request past the limit is answered 429 before the
handler runs. `LimitedLogin` extracts only in a handler that `limit_logins`
wraps, so a login route without its limit does not compile. *Rate limiting*
covers it in full.

**The handlers.** `AuthSession` is an Axum extractor: taking it as an
argument reads the session of the request, and it compiles only on a router
inside the sessions. `is_authenticated()` is true only when every factor of
the login has passed. There are also `is_guest()`, `is_authenticating()` and
a typed `.state()` to match on. `RequestAudit` is what the edge resolved
about the caller, and `with_audit_context` gives the service of this one
request, which writes it on each audit row.

`login_with_password` runs the whole login of a username and password. It
answers a wrong password and an unknown name alike, takes as long over
either, and leaves the same guest session behind.

## What just happened

A full request walks the following path. The numbers are those of the
comments in the program.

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

## The same application under the strict profile

`examples/minimal` in the repository is this application one step closer to
production: it runs under the strict security profile, purges the expired
sessions, and makes the two calls of a login itself, as an application with
a second factor does. `cargo run -p axess-example-minimal` starts it.

```rust,ignore
{{#include ../../examples/minimal/src/main.rs:wiring}}
```

Two of its calls come from the examples' own helper crate,
`axess-example-dev-env` (`examples/dev-env`), which is not published:
`secure_cookies` and `serve_beside`. In your own application, write
`.with_secure(true)` in place of the first (see *Cookie security*), and
serve with `axum::serve` under your application's own supervision of its
background tasks in place of the second.

`PROFILE` names the profile the application runs under, the strict one
(`SecurityProfile::Strict`, in `axess::profile`), and `PROFILE.values()`
gives its values: the Argon2id cost, the reset lifetimes, the lockout
and the session lifetimes a deployment that holds money or regulated
data runs with. *The strict security profile* names each one. The
example takes the service, the backend's lockout policy and the sessions
from it.

`with_lockout_policy` gives the backend the profile's lockout policy
(`ProfileValues::lockout_policy`), which the service built under the profile
serves as it stands. `authn_service` passes the builder through
`ProfileValues::authn_service_builder`, which applies the profile's values
first, so a setting made after them stays as written, and holds the service
to them: `build` refuses a setting looser than the profile's. The service
and its registry read the clock `authn_service` is given: `main` passes the
system clock, and a test passes a mock one. The chained `.with_config` takes
the profile's session lifetimes from
`ProfileValues::session_config_builder`: a 15-minute idle lifetime, and an
authenticated session ended eight hours after its login.

`MemorySessionStore` keeps expired sessions until they are purged, so a
loop beside the server purges them every five minutes.
`serve_beside`, from the examples' shared helper crate
(`examples/dev-env`), serves until the server stops or until that loop
ends: a loop that panics stops the process with the reason. In your own
application, supervise background tasks so that none dies unseen.

### The two calls of a login

`login_with_password` makes two calls, which the example's handler makes
itself:

```rust,ignore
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
   derived from this provider, this subject and this session, together with
   the tenant named in step 1.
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

The program draws a fresh random 32-byte signing key each time it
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

The program leaves the cookie's `Secure` attribute on, as it is by default.
`examples/minimal` turns it off only when `AXESS_DEV_INSECURE_COOKIES=1` is
set, which permits the cookie over plain HTTP for `localhost` development,
and only in a debug build: `secure_cookies`, from the examples' helper crate
(`examples/dev-env`), ignores the variable in a release build and says so on
standard error. In production you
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
exists, check the tenant. The program seeds `alice` in tenant `default`,
and naming a different tenant gives the same `InvalidCredentials` as a
wrong password: axess does not tell a caller that a user exists
elsewhere, or at all.

If sessions disappear on process restart, that is correct for
`MemorySessionStore`. Use `axess::backends::sqlite::SessionStore`,
`axess::backends::postgres::SessionStore`,
`axess::backends::mysql::SessionStore`, or
`axess::backends::valkey::SessionStore` (each behind the feature of the
same name) for persistence. The store alone is not enough: with
`MemorySessionRegistry` a restart still signs everyone out, because the new
registry holds none of the stored sessions. See the `SessionRegistry`
contract in *Backends*.

If you need to attach application data to a session, `SessionData` has
a `custom` field for that. Its serialised size is capped at 64 KiB by
default (`Sessions::with_max_custom_bytes` changes it), so a session
cannot grow without bound. See *The session state machine* §"Custom
session data".

To log a user out, call `AuthSession::clear()` or
`service.logout(&session).await`; either resets the state to `Guest`, rotates
the session id (defeating fixation), and clears the cookie on
response. Prefer `logout`: while no store can say whose session the cookie
names, both take the cookie from the browser and end nothing at the server,
and `logout` says so with `AuthnError::SessionNotEnded`. Tell the person that
they are signed out here and not that the session has ended, keep the
`UncheckedSession` the error carries, and hand it to
`end_unchecked_session` once the stores answer: it follows the session to the
key it has by then. With device keys there is one case more: on a request that
came without the proof of its session's key, `logout` ends nothing, leaves the
cookies alone and answers `AuthnError::BoundSessionNotEnded`, while `clear()`
takes the cookie from the browser and says nothing of the session it leaves at
the server. See
[A request without its proof](../sessions/device-bound-sessions.md#a-request-without-its-proof).
