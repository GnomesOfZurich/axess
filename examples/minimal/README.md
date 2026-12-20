# axess-example-minimal

The code the *Getting started* chapter walks through: a password login over
an in-memory backend, in one file, with nothing optional switched on.

The chapter includes this file's body through mdBook's `{{#include}}` and
`ANCHOR` comments, so an API change breaks this crate's build before it
breaks the chapter. Edit this file, never the chapter's block.

What it wires, in the chapter's order:

- `InMemoryBackend` as both `IdentityStore` and `FactorStore`, seeded with
  one user under tenant `default`.
- `MemorySessionStore` and a `SigningKey`, in `Sessions` built from the
  service, around routes that opt out of CSRF by name
  (`session_without_csrf`): the login comes from `curl`.
- `AuthnService`, kept in application state.
- The stack's edge, `Edge::new(TrustedProxies::loopback_only())`, outermost,
  so the client address is resolved once before anything reads it.
- `AuthnService::with_audit_context` in the handler, which gives the
  `RequestAuthnService` that `begin_login` and `verify_factor` live on.
- A login limit on `/login`: `RateLimiter::by_login_identifier` through
  `limit_logins`, ten attempts a minute per account from all addresses
  together, counted on the username in the handler's `Json<LoginForm>`, with
  the body held to 16 KiB. The handler takes `LimitedLogin<Json<LoginForm>>`,
  which extracts only under `limit_logins`.

## Running

```bash
cargo run -p axess-example-minimal
```

```bash
# Public route: no session needed.
curl -s http://localhost:3000/

# Protected route before logging in: 401.
curl -s -i http://localhost:3000/dashboard

# Log in, keeping the cookie.
curl -s -c jar.txt -X POST http://localhost:3000/login \
  -H 'content-type: application/json' \
  -d '{"username":"alice","password":"Sample2+"}'

# Protected route with the cookie: 200.
curl -s -b jar.txt http://localhost:3000/dashboard
```

## Serving through the edge

The router is served as `stack.edge(app).serve()`, and `axum::serve` is
called with `served.into_make_service()`, which hands the edge each
connection's peer address. Every request then has a client address for the
audit rows, the rate limiter and a tenant IP policy.

`TrustedProxies::loopback_only()` suits a dev server bound to `127.0.0.1`.
Behind a proxy, name its ranges with `TrustedProxies::from_cidrs`, or assert
the topology with `private_transport()` where the ranges cannot be pinned. A
wrong setting does not crash: it accepts forged addresses. *Session security*
in the book covers it.

## Security profile and session limits

The example runs under `SecurityProfile::Strict` (`axess::profile`). The
service is built through `ProfileValues::authn_service_builder`, so its
Argon2id cost, password-reset lifetimes and recency checks are the profile's,
and it refuses to build with a looser setting. The store serves
`ProfileValues::lockout_policy`. Sessions take
`ProfileValues::session_config_builder`: 15 minutes idle and 8 hours from the
login, against the library defaults of 24 hours and 7 days.
`docs/production/strict-profile.md` lists every value. A product that wants
longer sessions sets them on the builder after the profile.

## Not included

No database, TOTP, OAuth, CSRF step, or rate limit beyond the per-account
login limit; each has its own example. `examples/sqlite` is the same flow on
a real store, with an audit trail and password reset.

`MemorySessionStore` is unbounded and per process, so it is for demos.
Expired sessions are purged every five minutes. Production uses a persistent
store (see `examples/sqlite`).
