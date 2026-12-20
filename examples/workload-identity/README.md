# Axess Example: Machine Callers

Recipes for machine callers. Three wire JWT-bearer workload-identity flows
into axess's generic `WorkloadResolver`:

- **GitHub Actions OIDC** (`src/github_actions.rs`): tokens from
  `https://token.actions.githubusercontent.com`.
- **GitLab CI ID tokens** (`src/gitlab.rs`): keyed on `project_id` and
  `namespace_id`, with `ref_protected` and `environment` allowlists.
- **Kubernetes service-account projected tokens** (`src/kubernetes.rs`): the
  `kubernetes.io.{namespace,serviceaccount.name}` claims. OpenShift and EKS
  use the same recipe; `src/openshift.rs` and `src/eks.rs` hold each
  platform's issuer and audience.

A fourth is the last resort, for a caller no identity provider vouches for
(an intake worker, a relay, a cron job):

- **Shared secret** (`src/shared_secret.rs`, feature `service-secret`): the
  caller signs each request with a secret both ends hold, and the route
  refuses altered, stale and replayed requests. It is the weakest machine
  credential axess offers; prefer the recipes above. Replay memory is per
  process, so with several replicas keep the handler idempotent (for example,
  dedupe on the report's contents) or route the webhook to one instance;
  otherwise a signed request can be replayed to another replica within its
  five-minute window. The book chapter *Shared secrets: the last resort*
  compares the options.

`--bin local-idp` runs an in-process IdP that mints workload JWTs from a
file-backed, rotating key store, for trying the JWT recipes without a real
IdP ([below](#a-local-idp---bin-local-idp)).

## Why a recipes crate, not a library feature

axess ships no per-issuer features (no `wif-github`, `wif-k8s` or
`wif-gitlab`). Each IdP's claim shape is small, and an application cares
about its own IdP's exact claims. The library's generic
[`WorkloadResolver<C, F, R>`][resolver] does JWT verification, trust-domain
pinning and `Principal` construction; this crate supplies the claim struct
`C` and the mapper `F` for common IdPs, as starting points to copy.

## Using a recipe

1. **Copy the source** and adjust the SPIFFE path layout and attributes.
   Recommended for production.
2. **Depend on the crate** and call its public functions, for prototypes
   and tests.
3. **Read the source** to write a recipe for another IdP (CircleCI or
   Buildkite OIDC, an internal JWT format). Each recipe is a
   `#[derive(Deserialize)] struct Claims { ... }` and a mapper that turns
   verified claims into a `WorkloadMapping`.

## Example: GitHub Actions

```rust,ignore
use axess_example_workload_identity::github_actions::{
    github_actions_mapper, GitHubActionsClaims, GitHubAllowlist,
};
use axess::profile::SecurityProfile;
use axess_factors::federation::workload::WorkloadResolver;
use axess_factors::jwt::verifier::JwtVerifier;
use axess_identity::{Issuer, TrustDomain};
use std::sync::Arc;

// At process startup; cache and reuse. The strict profile's clock-skew
// tolerance, with no `at+jwt` check: these are not access tokens.
let verifier = Arc::new(
    SecurityProfile::Strict.values().jwt_leeway_only(
        JwtVerifier::new(github_jwks_handle)
            .with_issuer("https://token.actions.githubusercontent.com")
            .with_audience("axess-platform"),
    ),
);
let trust_domain = TrustDomain::new("github.actions").unwrap();

// Per request:
let resolver = WorkloadResolver::<GitHubActionsClaims, _, _>::new(
    verifier.clone(),
    trust_domain.clone(),
    |owner_id| tenants.get(owner_id).copied(), // None refuses the token
    Issuer::custom("github_actions").unwrap(),
    bearer_token,
    // Trust owners and repositories by their immutable numeric ids, never by
    // name: a renamed or deleted organisation frees its old name.
    github_actions_mapper(
        GitHubAllowlist::new()
            .owner_id("123456")
            .repository_id("987654321")
            .git_ref("refs/heads/main")
            .event("push"),
    ),
);
let principal = resolver.resolve().await?;
```

The mapper requires the `repository_id` and `repository_owner_id` claims and
refuses a token without them, or with an owner id not on the allowlist. The
names (`repository`, `repository_owner`) are kept as attributes for audit.

The allowlist fails closed: the token's `ref` or `environment` must be listed
with `git_ref` or `environment`, and its `event_name` with `event`. A token
without the claim, or an empty allowlist, admits nothing.

For Kubernetes, `k8s_sa_mapper_pinned` with `SaUidPins` refuses a service
account whose UID is not the one registered for its namespace and name, so a
deleted and recreated account does not inherit the old name.

## Writing your own recipe

For a new IdP, such as CircleCI:

1. Decode a sample JWT and find the claims that carry the workload identity
   (a project id, a tenant id, a user login).
2. Define a `#[derive(Deserialize)] struct YourClaims { ... }` with only the
   fields needed; `JwtVerifier` ignores unknown claims.
3. Write a mapper, `Fn(&VerifiedClaims<YourClaims>) ->
   Result<WorkloadMapping, IdentityError>`, that produces
   `(service_name, tenant_slug, attributes)`. The resolver builds the
   workload id from them under its own trust domain.
4. Wire it as above, with `Issuer::custom("your_idp_label").unwrap()` for
   audit-log attribution.

The library does signature verification, the `iss`, `aud`, `exp`, `nbf` and
`alg` checks, JWKS rotation, the workload id and the tenant lookup. The
recipe only translates the claim shape.

## See also

- The cloud walkthroughs, which chain a recipe to an STS adapter and run
  against mock Azure AD, Key Vault and STS servers:
  [`tests/cloud_azure.rs`](tests/cloud_azure.rs) and
  [`tests/cloud_aws.rs`](tests/cloud_aws.rs), explained in
  [`docs/workload-identity/azure.md`](../../docs/workload-identity/azure.md) and
  [`docs/workload-identity/aws.md`](../../docs/workload-identity/aws.md).
- [`axess_factors::federation::workload`][resolver]: the generic resolver
  the recipes plug into.
- [`axess_factors::jwt::svid::JwtSvidResolver`][svid]: the one per-IdP type
  in the library. SPIFFE JWT-SVID is a specification (a mandatory `spiffe://`
  URI in `sub`, the trust domain taken from it), not only a claim shape. Use
  it when the IdP issues JWT-SVIDs.

[resolver]: https://docs.rs/axess-factors/latest/axess_factors/federation/workload/struct.WorkloadResolver.html
[svid]: https://docs.rs/axess-factors/latest/axess_factors/jwt/svid/struct.JwtSvidResolver.html

## A local IdP: `--bin local-idp`

An in-process workload-identity IdP on [`axess::local_idp::LocalIdp`],
backed by the file system. It serves RFC 8414 discovery and JWKS and rotates
keys atomically.

### What it shows

- A [`axess::local_idp::LocalIdpKeyStore`] implementation,
  `FileLocalIdpKeyStore`: directory layout, atomic rotation and
  `LocalIdpKeyError` propagation.
- `LocalIdp::router`, which mounts the two discovery endpoints.
- `POST /admin/rotate`, which mints a key, persists it and swaps it in with
  `LocalIdp::rotate_signing_key`.
- `POST /issue`, which mints a token with `LocalIdp::mint`.
- Serving through the stack's edge (`AuthStack::edge`, then `serve()`), which
  resolves each request's client address. The routes are sessionless.

### Running

```sh
cargo run -p axess-example-workload-identity --bin local-idp
```

On first launch the example generates an RSA-2048 key in
`./keys/historical/v1.pem`. The server binds to `127.0.0.1:3000` with issuer
`http://localhost:3000`. `LOCAL_IDP_KEY_DIR` overrides the key directory.

Two kinds of bearer token guard the mutating routes; neither opens the
other's routes:

- `/admin/rotate` and `/admin/retire` take the admin token. Set
  `LOCAL_IDP_ADMIN_TOKEN` (16 or more characters), or read the generated one
  from `keys/admin-token`, a file only its owner can read. The log names the
  path, never the token.
- `/issue` takes an issue token that belongs to one caller and names the
  subjects and audiences that caller may request. Set `LOCAL_IDP_ISSUE_CALLERS`
  to a JSON array, for example
  `[{"name":"ci","token":"<16+ characters>","subjects":["worker-1"],"audiences":["https://api"]}]`.
  Unset, the server generates one `demo` caller (`worker-1` at `https://api`)
  and writes its token to `keys/issue-token`. Another subject or audience is
  refused with 403. Every mint is logged with the caller, subject and audience.

### File layout

```
keys/
  current.kid          text file naming the current kid
  historical/
    v1.pem             every key (current and historical) as PKCS#8 PEM
    v2.pem
    v3.pem.new         a key minted for a rotation not yet made; not published
  rotated_at/
    v1                 when v1 stopped being current
  retired/
    v0.pem             keys taken out of the JWKS, kept for audit
```

- Rotation flips `current.kid` atomically (temporary file and rename).
  Historical keys stay in the JWKS, so tokens they signed verify until the
  key is retired.
- `POST /admin/retire` refuses a key until one hour (the longest token
  lifetime) after the rotation that replaced it.
- A kid that was ever used is refused for a new key, and a failed rotation
  removes the key file it wrote.
- A new key is staged as `{kid}.pem.new` and renamed to `.pem` inside the
  rotation, so a crash before the pointer flip publishes no key without a
  rotation record.
- A historical key with no `rotated_at` record is stamped the first time the
  store loads it, and can be retired one hour later.

### Curl walkthrough

```sh
# 1. Discover
curl -s http://localhost:3000/.well-known/openid-configuration | jq .
# { "issuer": "http://localhost:3000", "jwks_uri": "http://localhost:3000/jwks.json", ... }

# 2. JWKS (current + historical)
curl -s http://localhost:3000/jwks.json | jq '.keys[].kid'
# "v1"

# 3. Mint a token (an issue token: $ISSUE_TOKEN is the contents of keys/issue-token)
curl -s -X POST http://localhost:3000/issue \
  -H "authorization: Bearer $ISSUE_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"subject":"worker-1","audience":"https://api","ttl_secs":300}'
# { "token": "eyJhbGciOiJSUzI1NiIsImtpZCI6InYxIn0..." }

# 4. Rotate to a new key (the admin token: $ADMIN_TOKEN is keys/admin-token)
curl -s -X POST http://localhost:3000/admin/rotate \
  -H "authorization: Bearer $ADMIN_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"new_kid":"v2"}'
# { "new_current": "v2", "historical": ["v2", "v1"] }

# 5. JWKS now lists both keys
curl -s http://localhost:3000/jwks.json | jq '.keys[].kid'
# "v2"
# "v1"

# 6. New mints are signed under v2; tokens minted under v1 still
#    verify (the kid -> JWK lookup hits the historical entry).
```

### Not included

- **HTTPS.** Terminate TLS upstream, or serve with `axum-server` and a
  `RustlsConfig`.
- **Per-operator authorization on `/admin/*`.** One shared bearer token
  guards both admin routes, and the issue callers are a static list. A real
  deployment gates the routes to named operators (see `axess::require_authz!`)
  and takes callers from its own directory.
- **Non-blocking file I/O.** The example uses `std::fs` for clarity; a
  production store uses `tokio::fs`.
- **Out-of-band key generation.** `/admin/rotate` generates the RSA key
  itself. In operation, generate keys with `openssl genrsa` or in an HSM or
  KMS, copy the PEM into `historical/` as `{kid}.pem.new`, then call rotate.

### Other file layouts

`FileLocalIdpKeyStore` is simple on purpose. Common changes:

- **One PEM bundle.** Replace `read_dir(historical/)` with a multi-PEM parse
  over one file.
- **kid in a header.** Read `kid` from each PEM's leading comment instead of
  its file name.
- **Read-only.** Make `rotate` return an error and rotate by swapping files
  and restarting.
- **File watch.** Use `notify` to reload the store on out-of-band edits.
- **Object store.** Replace `std::fs::*` with `aws-sdk-s3`,
  `google-cloud-storage` or similar; the trait stays the same.

### KMS, Vault or HSM

[`docs/factors/local-idp.md`](../../docs/factors/local-idp.md), section
"The `LocalIdpKeyStore` trait", shows where a KMS-, Vault- or HSM-backed
store plugs in.

## A workload on a SPIRE node: `--bin spire`

[`src/bin/spire.rs`](src/bin/spire.rs) is a workload with no credential of
its own. It asks the SPIRE agent on its node through
`axess::workload::spire::SpireClient` (feature `spire`) and follows the
agent's rotations.

```sh
export SPIFFE_ENDPOINT_SOCKET=unix:///run/spire/sockets/agent.sock
export SPIFFE_TRUST_DOMAIN=example.org
export SPIFFE_JWT_AUDIENCE=https://api.example.org   # optional
cargo run -p axess-example-workload-identity --bin spire
```

It prints the X.509 SVID, the trust domains it holds bundles for and, when
an audience is named, a JWT SVID. Then it prints each rotation, each failed
refresh with the wait before the next attempt, and an expiry if the agent
stays away that long. It needs a running SPIRE agent and a registration entry
for the process. With no agent it reports each failed attempt for up to 30
seconds (`START_WAIT`), then exits with the error.

Copy from `main`: one client for the process, one source per credential, and
a read of the source wherever the credential is used. The book chapter
[*SPIRE Workload API client*](../../docs/workload-identity/spire.md) covers
where the credentials go next (outbound mTLS, the cloud STS exchanges, the
verifiers) and how to test without SPIRE.
