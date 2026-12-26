# Local IdP

`axess::local_idp` is an in-process workload-identity issuer. It mints JWTs
under a signing key it holds, publishes the matching JWKS, and serves an
OpenID Connect Discovery document (the RFC 8414 metadata shape). It comes in
two layers on the same primitives:

- **Production:** [`LocalIdp`](https://docs.rs/axess/latest/axess/local_idp/struct.LocalIdp.html).
  You supply a `LocalIdpKeyStore` (file system, Vault, KMS, ...); `LocalIdp`
  reads the current and historical keys from it, mints, and rotates through
  it on request.
- **Testing:** [`LocalIdpFixture`](https://docs.rs/axess/latest/axess/local_idp/struct.LocalIdpFixture.html).
  An in-process value that mints with a generated keypair and exposes a
  `JwkSet` handle a `JwtVerifier` can read. No HTTP endpoints and no key
  store: `mint()` and `jwks_handle()`.

Both share `MintClaims`, `LocalIdpSigningKey` and the issuance pipeline in
[`axess::local_idp::primitives`](https://docs.rs/axess/latest/axess/local_idp/primitives/index.html),
so the same downstream verifier runs in tests and in production.

## What neither layer does

Neither is an OAuth 2.0 Authorization Server. There is no authorization-code
flow or PKCE, no end-session endpoint, no refresh-token rotation, no consent
UI and no user store. Use an Authorization Server (Keycloak, Ory Hydra, Okta,
Auth0, Azure AD) for those. `LocalIdp` is for direct workload-identity
issuance: a process mints short-lived JWTs for service-to-service flows it
controls.

## Feature flags

`local-idp` (off by default), with a JWT backend:
`features = ["local-idp", "jwt-aws-lc"]` on the `axess` facade. It enables
`jwt` and nothing else; it does not enable `oauth` or `oidc`. `jwt` needs a
crypto backend beside it: `jwt-aws-lc` (aws-lc-rs: FIPS-capable, needs a C
toolchain), for production, or `jwt-rust-crypto` (pure Rust), for a target
without a C toolchain. The IdP signs ES256 or ES384: in aws-lc-rs on
`jwt-aws-lc`, and in p256 0.14 and p384 0.14 on the pure-Rust backend. See
[security posture](../production/security-posture.md#crypto-backends) for
both backends.

---

## Production: `LocalIdp`

### When to use

- A service mints workload-identity JWTs for its own flows, which downstream
  services verify against the published JWKS.
- A development or staging deployment needs a self-contained IdP. The code
  path is the production one; only the `LocalIdpKeyStore` backend changes.
- An air-gapped or single-tenant deployment issues tokens on the host, with
  no external dependency.

For a user-facing IdP with a login UI, the OIDC code flow, refresh tokens or
federation, use an Authorization Server. `LocalIdp` stops at issuance.

### The `LocalIdpKeyStore` trait

You implement persistence against your own key material:

```rust
# use axess::local_idp::{LoadedKeys, LocalIdpSigningKey};
pub trait LocalIdpKeyStore: Send + Sync + 'static {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn load_all(&self) -> Result<LoadedKeys, Self::Error>;

    async fn rotate(&self, new_current: LocalIdpSigningKey)
        -> Result<(), Self::Error>;

    async fn retire(&self, key_id: &str) -> Result<bool, Self::Error>;
}
# axess_check_book::same_key_store!(LocalIdpKeyStore);
```

`load_all` returns the current and historical keys from one consistent read:

```rust
# mod listed {
# use axess::local_idp::LocalIdpSigningKey;
pub struct LoadedKeys {
    pub current: LocalIdpSigningKey,
    pub historical: Vec<LocalIdpSigningKey>,
}
# }
# axess_check_book::same_struct!(axess::local_idp::LoadedKeys => listed::LoadedKeys { current, historical });
```

The JWKS at `/jwks.json` holds all of them, so tokens signed under a
rotated-out key keep verifying until that key is removed from the store.

`rotate` stores a new current key and moves the previous one to historical.
The store makes that step atomic (a pointer flip, a transaction); axess adds
no atomicity of its own. The store also refuses a key whose `kid` it already
holds, current or historical, and leaves the set unchanged. `LocalIdp` checks
the `kid` against its own snapshot first, but only the store sees a rotation
another replica made since. Expose rotation through your own admin endpoint
or out-of-band tooling.

`retire` removes a historical key from the JWKS. Call it through
`LocalIdp::retire_historical_key` once no token signed under the key can be
valid: the rotation time plus the longest lifetime the IdP mints. The current
key is refused. The key leaves this replica's JWKS even when the store re-read
that follows fails (the failure is logged); other replicas drop it at their
next `reload`. Keep the removed key material (the file store moves it aside)
so an audit can still verify what it signed.

### `MemoryLocalIdpKeyStore` for prototyping

`MemoryLocalIdpKeyStore` keeps keys in process memory, for development and
tests:

```rust
use axess::local_idp::{LocalIdp, LocalIdpSigningKey, MemoryLocalIdpKeyStore};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let key = LocalIdpSigningKey::generate_es256().with_key_id("v1");
let store = MemoryLocalIdpKeyStore::with_current(key);
let idp = LocalIdp::from_key_store("https://idp.example.com", store)
    .await?;
assert_eq!(idp.jwks_url(), "https://idp.example.com/jwks.json");
# Ok(())
# }
```

It is not for production: a restart loses the keys and publishes a fresh JWKS,
which breaks tokens in flight. The `local-idp` binary of
`examples/workload-identity/` implements a file-backed `LocalIdpKeyStore` with
atomic rotation; the same shape adapts to Vault, AWS KMS, GCP KMS or another
key management backend.

### Minting

```rust
use axess::local_idp::MintClaims;
use axess::{Clock, SignedDuration};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let idp = axess_check_book::setup::oauth::local_idp().await?;
# let clock = axess::SystemClock;
// `clock` is the one the deployment gave the IdP (`with_clock`).
let now = clock.now();
let expires = now.checked_add(SignedDuration::minutes(5)).ok_or("past the last time")?;
let token = idp
    .mint(
        &MintClaims::new("worker-1", expires)
            .with_audience("https://api.example.com")
            .with_issued_at(now),
    )
    .await?;
# let verifier = axess::jwt::verifier::JwtVerifier::new(idp.jwks_handle().await)
#     .with_issuer("https://idp.example.com")
#     .with_audience("https://api.example.com");
# let claims = verifier.verify::<serde_json::Value>(&token).await?;
# assert_eq!(claims.sub.as_deref(), Some("worker-1"));
# Ok(())
# }
```

A new `LocalIdp` is strict by default:

- Tokens are capped at one hour (`DEFAULT_MAX_TTL`). `with_max_ttl(...)`, which
  takes a `std::time::Duration`, sets another cap; `without_max_ttl()` removes
  it. A mint over the cap returns `IssuanceError::LifetimeExceedsCap`.
- A mint without an audience returns `IssuanceError::MissingAudience`. A
  verifier that pins no audience accepts a token without `aud`, so minting
  one takes `allow_no_audience()`.

`MintClaims` is a builder: `new(subject, exp)` is the minimum; `with_audience`,
`with_audiences`, `with_issued_at`, `with_not_before`, `with_jwt_id` and
`with_custom_claim` cover the standard fields. `mint_with_header` takes a
caller-supplied `jsonwebtoken::Header` for custom header fields (`typ`, `cty`).
The IdP sets `kid` and `alg` from the signing key and clears `jku`, `jwk`,
`x5u` and `x5c`, because its tokens must be checked with its own key.

`.with_clock(...)` sets the clock: `SystemClock` in production, `MockClock` in
[deterministic simulation tests](../intro/architecture.md#deterministic-simulation-testing).

### Rotation

```rust
use axess::local_idp::LocalIdpSigningKey;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let idp = axess_check_book::setup::oauth::local_idp().await?;
let new_key = LocalIdpSigningKey::generate_es256().with_key_id("v2");
idp.rotate_signing_key(new_key).await?;

let jwks = idp.jwks().await;
let published: Vec<_> = jwks.keys.iter().map(|key| key.common.key_id.as_deref()).collect();
assert_eq!(published, [Some("v2"), Some("v1")]);
# Ok(())
# }
```

The call:

1. Takes the instance's write lock, so no mint sees a half-rotated state and
   two rotations on one instance run in turn.
2. Stores the new current key through `LocalIdpKeyStore::rotate`.
3. Re-reads the key set with `load_all` and rebuilds the JWKS from it, so a
   rotation another replica made is kept.

Tokens under the old `kid` keep verifying: the historical key stays in the
JWKS.

#### Several replicas

Each replica holds its own copy of the key set, loaded at startup and
refreshed by its own `rotate_signing_key`, `retire_historical_key` and
`reload`. The store is the source of truth; replicas converge when they re-read
it. To rotate a fleet:

1. The store's `rotate` must be atomic and must append to the historical set,
   not overwrite it. Two concurrent rotations then give two ordered
   rotations, not a lost one.
2. Rotate on exactly one replica.
3. Call `reload()` on every other replica. Until it reloads, a replica signs
   under the previous key, which is still published, so tokens verify
   throughout.
4. Retire a historical key only after the longest token lifetime has passed,
   then `reload()` the others.

`jwks_handle()` returns a snapshot. A handle given to a verifier before a
rotation, retirement or reload does not see it: build a new handle from
`jwks()`, or serve the JWKS to verifiers over HTTP from `router()`.

### Key algorithms and imported keys

A key is an EC key unless the `local-idp-rsa` feature is on: ES256 over P-256
(`generate_es256`) or ES384 over P-384 (`generate_es384`). The `from_ec_*`
loaders read a key on the curve of the algorithm they are given.

`local-idp-rsa` adds the RSA constructors (`generate_rsa`, `from_rsa_pem`, the
DER forms) and compiles the `rsa` crate. A generated RSA key is 3072 bits; an
imported one must be at least 2048. RSA signatures run in `jsonwebtoken`'s
backend: rsa 0.10.0 under `jwt-rust-crypto` (the release that fixes the
timing side channel of RUSTSEC-2023-0071), aws-lc-rs under `jwt-aws-lc`. EC
keys are faster to make and give smaller tokens; use RSA only for a verifier
that cannot take EC.

The loaders (`from_ec_pem`, `from_rsa_pem`, the DER forms) return
`LocalIdpKeyError` instead of panicking: `UnsupportedAlgorithm` for an
unsupported algorithm, `WeakKey` for an RSA key under 2048 bits.
`try_generate_rsa_with_algorithm` is the non-panicking RSA generator.

### Discovery and JWKS endpoints

`LocalIdp::router()` returns an Axum router for the two endpoints:

```rust
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let idp = axess_check_book::setup::oauth::local_idp().await?;
# let issue = || async {};
let app = axum::Router::new()
    .merge(idp.router())
    .route("/issue", axum::routing::post(issue));
# for path in ["/.well-known/openid-configuration", "/jwks.json"] {
#     let request = axum::http::Request::get(path).body(axum::body::Body::empty())?;
#     let answer = tower::ServiceExt::oneshot(app.clone(), request).await?;
#     assert!(answer.status().is_success(), "{path}");
# }
# Ok(())
# }
```

- `GET /.well-known/openid-configuration`: the OIDC Discovery document
  (RFC 8414 shape).
- `GET /jwks.json`: the current and historical public JWKs.

`with_base_url(...)` sets the `jwks_uri` the discovery document advertises,
for an IdP behind a reverse proxy. `with_metadata_field(name, value)` adds
fields to the discovery document (`scopes_supported`, `claims_supported`, FAPI
fields). The handlers in
[`axess::local_idp::discovery`](https://docs.rs/axess/latest/axess/local_idp/discovery/index.html),
`openid_configuration` and `jwks`, can be mounted on their own.

### Reference example

The `local-idp` binary in [`examples/workload-identity/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/workload-identity)
(`cargo run -p axess-example-workload-identity --bin local-idp`) has:

- a file-backed `LocalIdpKeyStore` (`FileLocalIdpKeyStore`) with
  `historical/{kid}.pem` files and an atomic `current.kid` pointer file;
- `POST /admin/rotate` and `POST /admin/retire` operator endpoints;
- a `POST /issue` endpoint that requires an audience and caps the lifetime at
  one hour;
- a curl walkthrough of discover, mint and rotate.

---

## Testing: `LocalIdpFixture`

### When to use

Integration tests of:

- the inbound JWT-SVID resolver (`axess::jwt::svid::JwtSvidResolver`);
- the OAuth Resource Server resolver path;
- the [cloud STS adapters](../workload-identity/cloud-sts.md);
- any `JwtVerifier`.

A test mints a token with `mint()` and passes it to the code under test, with
no external IdP.

### What it is not

The fixture is not an HTTP service: no authorize or token endpoint, no Tower
service. A test constructs it, mints with `idp.mint(&MintClaims::...)`, and
wires a `JwtVerifier` to `idp.jwks_handle()`, so verification reads the JWKS
the fixture signed against.

It needs the `testing` and `local-idp` features and lives at
`axess::local_idp::LocalIdpFixture`.

### Construction

```rust
use axess::local_idp::LocalIdpFixture;

let idp = LocalIdpFixture::new("https://test.idp.local");
assert_eq!(idp.issuer(), "https://test.idp.local");
# assert_eq!(idp.algorithm(), axess::local_idp::Algorithm::ES384);
```

`new(issuer)` generates a fresh P-384 keypair per call and signs with ES384.
Other constructors:

- `LocalIdpFixture::with_algorithm(issuer, Algorithm::ES256)`: a key for the
  given algorithm (`axess::local_idp::Algorithm`, the type of `jsonwebtoken`):
  ES256 or ES384, or RS256, RS384 and RS512 with `local-idp-rsa`.
  `try_with_algorithm` returns `UnsupportedAlgorithm` instead of panicking for
  any other algorithm, and for RSA without that feature.
- `LocalIdpFixture::new_rsa(issuer)` (feature `local-idp-rsa`): a fresh
  RSA-3072 keypair under RS256, for a verifier that cannot take EC.
- `LocalIdpFixture::with_signing_key(issuer, key)`: an explicit key, for a
  keypair stable across runs (from a checked-in PEM file or an environment
  variable).

Builder methods:

- `.with_clock(clock)`: `mint`, `mint_with_header` and `mint_jwt_svid` measure
  the max-TTL cap, and the JWT-SVID's `iat` and `exp`, from this clock (the
  system clock unless set). Pass the `MockClock` the test's world runs on. The
  `_at` forms take the instant as an argument.
- `.with_historical_signing_key(key)`: add a key to the JWKS without signing
  with it, for JWKS-cache-refresh tests.
- `.with_extra_public_jwk(jwk)`: add an external public JWK to the set.
- `.rotate_signing_key(new_key)`: sign with a new key; the old key stays in
  the JWKS as historical.
- `.with_max_ttl(duration)`: cap the token lifetime at a
  `std::time::Duration`. A mint over the cap panics.
- `.with_issuance_listener(arc)`: install an `IssuanceListener` that records
  issuances for assertions.
- `.with_key_id(kid)`: override the generated `kid`.

### Minting in a test

```rust
use axess::local_idp::{LocalIdpFixture, MintClaims};
use axess::testing::{MockClock, Shift};
use axess::{Clock, SignedDuration};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
// The fixture mints at the time of the clock the test's world runs on.
let clock = MockClock::at_reference();
let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());

// Standard JWT.
let token = idp.mint(
    &MintClaims::new("alice", clock.now().plus(SignedDuration::hours(1)))
        .with_audience("https://api.example.com"),
);

// SPIFFE JWT-SVID shape (subject = SPIFFE ID, audience required).
// Subject is spiffe://<trust_domain>/<service>/<tenant>, the same
// segment order `WorkloadId::build` renders. All five are required.
let svid = idp.mint_jwt_svid(
    "test.example.org",             // trust domain
    "worker",                       // service
    "acme",                         // tenant
    "sts.amazonaws.com",            // audience
    SignedDuration::minutes(5),     // signed, so a test can mint an expired token
);
# let verifier = axess::jwt::verifier::JwtVerifier::new(idp.jwks_handle())
#     .with_issuer(idp.issuer())
#     .allow_any_audience()
#     .with_clock(std::sync::Arc::new(clock));
# let workload = "spiffe://test.example.org/worker/acme";
# for (token, subject, audience) in [
#     (token, "alice", "https://api.example.com"),
#     (svid, workload, "sts.amazonaws.com"),
# ] {
#     let claims = verifier.verify::<serde_json::Value>(&token).await?;
#     assert_eq!(claims.sub.as_deref(), Some(subject));
#     assert_eq!(claims.aud, Some(vec![audience.to_owned()]));
# }
# Ok(())
# }
```

### Sharing the JWKS with `JwtVerifier`

```rust
use axess::jwt::policy::JwsPolicy;
use axess::jwt::verifier::JwtVerifier;
# use axess::local_idp::{LocalIdpFixture, MintClaims};
# use axess::{Clock, SignedDuration};

#[derive(serde::Deserialize)]
struct MyClaims {
    role: String,
}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let idp = LocalIdpFixture::new("https://test.idp.local");
# let expires = axess::SystemClock.now().checked_add(SignedDuration::minutes(5)).ok_or("a time")?;
# let claims = MintClaims::new("alice", expires).with_audience("https://api.example.com");
# let token = idp.mint(&claims.with_custom_claim("role", "admin"));
let verifier = JwtVerifier::new(idp.jwks_handle())
    .with_issuer(idp.issuer())
    .with_audience("https://api.example.com")
    .with_policy(JwsPolicy::new(idp.verifier_algorithms())?);

let claims = verifier.verify::<MyClaims>(&token).await?;
assert_eq!(claims.sub.as_deref(), Some("alice")); // a registered claim
assert_eq!(claims.custom.role, "admin"); // one of yours
# Ok(())
# }
```

`jwks_handle()` returns an `Arc<RwLock<JwkSet>>` holding a snapshot of the
JWKS. `rotate_signing_key` returns a new fixture and leaves earlier handles
untouched, so after a rotation call `jwks_handle()` again and build a new
verifier.

### Feeding a cloud STS adapter

`mint_jwt_svid` produces SPIFFE-shaped tokens for cloud STS exchange tests:

```rust
use axess::SignedDuration;
# use axess::jwt::verifier::JwtVerifier;
use axess::local_idp::LocalIdpFixture;
use axess::workload::outbound::cloud_sts::aws::{AssumeRoleWithWebIdentityRequest, AwsStsClient};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# axess::tls::install_default_provider()?;
let idp = LocalIdpFixture::new("https://oidc.test.local");
let token = idp.mint_jwt_svid(
    "test.example.org", "worker", "acme",
    "sts.amazonaws.com",
    SignedDuration::minutes(5),
);

# let verifier = JwtVerifier::new(idp.jwks_handle())
#     .with_issuer(idp.issuer())
#     .with_audience("sts.amazonaws.com");
# let mock_sts = axess_check_book::setup::oauth::aws_sts(verifier).await?;
// `mock_sts` is the URL of your mocked AWS STS; no request reaches AWS.
let sts = AwsStsClient::new()?.with_endpoint(mock_sts.parse()?);
let request = AssumeRoleWithWebIdentityRequest::new(
    "arn:aws:iam::123456789012:role/reader", "worker", token,
);
let assumed = sts.assume_role_with_web_identity(&request).await?;
assert_eq!(assumed.subject_from_web_identity_token, "spiffe://test.example.org/worker/acme");
# Ok(())
# }
```

---

## How the two layers relate

`LocalIdp` and `LocalIdpFixture` share `axess::local_idp::primitives`:
`LocalIdpSigningKey`, `MintClaims`, `IssuanceEvent`, `IssuanceListener` and
the JWT-encode pipeline. Both mint through it, so with the same signing key a
fixture token verifies against `LocalIdp`'s published JWKS exactly as a
production token does.

Each adds what its setting needs:

- `LocalIdp` adds the `LocalIdpKeyStore`, so keys survive restarts and rotate
  without code changes. It cannot mint without a key store.
- `LocalIdpFixture` adds in-memory key generation, the
  `MockIssuanceListener` and builders for test assertions. Its keys are lost
  on restart.
