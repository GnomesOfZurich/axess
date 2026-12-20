# Axess Examples

Seven runnable crates to copy from:

| Crate | Run with | What it shows |
|---|---|---|
| [`minimal/`](minimal/) | `cargo run -p axess-example-minimal` | **The smallest working login.** Password login with in-memory stores, in one file. The *Getting started* chapter walks through it. |
| [`sqlite/`](sqlite/) | `cargo run -p axess-example-sqlite` | **The reference application.** Signup, password and TOTP login, recovery codes, password reset, lockout, CSRF, rate limiting, sessions, health and metrics, on SQLite, with tests that drive it as a browser does. |
| | `cargo run -p axess-example-sqlite --bin device` | **Device identity.** Fingerprinting with a per-tenant pepper, the Unknown → Seen → Trusted ladder, a cached device store and the retention sweep. |
| [`authz/`](authz/) | `cargo run -p axess-example-authz` | **Authorization.** Cedar policies for roles (RBAC), ownership (ReBAC) and attributes such as "MFA was used" (ABAC). In memory. |
| [`oauth/`](oauth/) | `cargo run -p axess-example-oauth` | **Sign in with an OpenID Connect provider** (Google, Keycloak, Auth0, …): discovery, PKCE, ID-token validation. |
| | `cargo run -p axess-example-oauth --bin social` | **Sign in with a provider that lacks OIDC** (GitHub, Discord, Twitter/X, …), and why that is weaker. |
| [`fapi/`](fapi/) | `cargo run -p axess-example-fapi` | **FAPI 2.0.** `private_key_jwt` client authentication, PAR, DPoP sender-constrained tokens, form_post, RP-initiated logout, revocation. Ships a Keycloak realm; `FAPI_MOCK=1` runs a mock provider. |
| [`fido2/`](fido2/) | `cargo run -p axess-example-fido2` | **Passkeys and security keys (WebAuthn).** Browser script and server: passkey, security-key and attested registration, username-first and passwordless sign-in, cross-device authentication, and a step-up when a Cedar policy answers `step_up_required`. In memory. |
| [`workload-identity/`](workload-identity/) | `cargo test -p axess-example-workload-identity` | **Machine callers.** Tested recipes for GitHub Actions and Kubernetes service accounts, and signed requests over a shared secret as the last resort. |
| | `cargo run -p axess-example-workload-identity --bin local-idp` | **An in-process identity provider** minting workload JWTs from a file-backed, rotating key store. |
| | `cargo run -p axess-example-workload-identity --bin spire` | **A workload on a SPIRE node.** Takes its X.509 and JWT SVIDs from the local agent's socket and follows their rotation. Needs a SPIRE agent. |

[`dev-env/`](dev-env/) is not an example; it holds what the examples share:

- `serve_beside` serves until the server stops or the background loop beside
  it (a session purge, a device sweep) ends. A loop that dies stops the
  process with its reason.
- `secure_cookies` reads `AXESS_DEV_INSECURE_COOKIES`. Set to `1` in a debug
  build, cookies go without `Secure`, for local development over plain HTTP.
  A release build ignores it and says so.

## Which example to read

- Least code that logs someone in: `minimal/`
- Login for an Axum app: `sqlite/`
- Two-factor login, with recovery when the phone is lost: `sqlite/`
- Device tracking (fingerprinting, trust, retention): `sqlite/`, `--bin device`
- Access control: `authz/`
- Google or any OIDC single sign-on: `oauth/`
- Login with GitHub or another non-OIDC provider: `oauth/`, `--bin social`
- Passkeys, or a hardware key as a second step: `fido2/`
- A stronger login before a sensitive action: `fido2/`
- Financial-grade security (PSD2, Open Banking): `fapi/`
- CI or Kubernetes workloads calling a service: `workload-identity/`
- A job or relay that can only hold a secret: `workload-identity/src/shared_secret.rs`, after reading why it is the last resort
- An IdP for integration tests: `workload-identity/`, `--bin local-idp`
- A workload with a SPIRE agent: `workload-identity/`, `--bin spire`

## Common setup

Every example that builds an authentication service (`minimal/`, `sqlite/`,
`oauth/`, `fapi/`, `fido2/`) runs under `SecurityProfile::Strict`
(`axess::profile`). The profile is applied before the example's own
settings, so those stay as written. The store serves the profile's lockout
policy, and sessions take its lifetimes: 15 minutes idle, 8 hours from the
login. `workload-identity/` builds no service; its recipes verify under the
profile's clock-skew tolerance (`ProfileValues::jwt_leeway_only`).
`docs/production/strict-profile.md` lists each value and why.

Every serving binary except two serves through the stack (`AuthStack`): an
edge that resolves each request's client address, and a session assembly
around the routes that read a session (`local-idp` has none). `authz/` and
`oauth/`'s `--bin social` serve a plain axum router, since each shows one
piece rather than an application.

`sqlite/`'s default binary puts its browser routes inside CSRF
(`guarded(..)`). `minimal/`, `oauth/`, `fapi/` and `fido2/` take their writes
from `curl`, a provider or their own page's script, and `sqlite/`'s
`--bin device` serves only `GET` routes; each opts out by name
(`session_without_csrf(..)`). The book's *The stack* chapter has the whole
order.

## Running

Everything that serves listens on `http://127.0.0.1:3000`, so run one at a
time. No outside services are needed, except:

- `oauth/` needs OAuth client credentials (Google for the default binary,
  GitHub for `--bin social`); its README lists the variables.
- `fapi/` talks to a Keycloak container (see
  [`fapi/README.md`](fapi/README.md)), or to an in-process mock provider
  with `FAPI_MOCK=1`.

## Valkey instead of SQLite for sessions

The `sqlite` example uses `SqliteSessionStore`. To use Valkey (needs a
running Valkey or Redis):

```rust
// Replace this:
let session_store = SqliteSessionStore::new(pool.clone(), crypto.clone());

// With this:
use axess::backends::valkey::{
    SessionRegistry as ValkeySessionRegistry, SessionStore as ValkeySessionStore,
};
use fred::prelude::*;

// Valkey uses the redis:// URI scheme.
let config = Config::from_url("redis://127.0.0.1:6379")?;
let client = Client::new(config, None, None, None);
client.init().await?;

let session_store = ValkeySessionStore::new(client.clone(), encryption_key);
// The registry refuses to start on a server that does not run scripts.
let registry = ValkeySessionRegistry::new(client).await?;
let authn = AuthnService::builder(identity, factors)
    .with_registry(registry.clone())
    .build();
// `authn.sessions(session_store, signing_key)` passes the registry to
// `Sessions::new` for you.
```

Handlers and the auth flow stay the same.
