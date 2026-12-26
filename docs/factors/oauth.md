# OAuth 2.0 and OIDC

OAuth lets users sign in with an identity provider (IdP) you do not run:
Google, Okta, a corporate Microsoft Entra ID. OAuth 2.0 carries the
authorization flow; OpenID Connect adds the identity assertion. Axess
supports OIDC login and SSO against standard providers configured from their
issuer metadata and client credentials. SAML and Shibboleth are not supported.

The feature flag is `oauth` (off by default), with a JWT backend:
`features = ["oauth", "jwt-aws-lc"]` on the `axess` facade.

- `oauth` enables `oidc` (discovery and the JWKS cache) and `jwt`
  (`jsonwebtoken`, which verifies logout tokens and JARM responses and signs
  client assertions and DPoP proofs).
- `jwt` needs a crypto backend beside it: `jwt-aws-lc` (aws-lc-rs,
  FIPS-capable), for production, or `jwt-rust-crypto` (pure Rust).
- The ID token is verified by `openidconnect` on RustCrypto (rsa 0.9, p256,
  p384, ed25519-dalek) whichever backend is named.
- `oauth` always compiles aws-lc-rs for its HTTP client's TLS, which needs a C
  toolchain (and NASM on Windows).

The [security posture](../production/security-posture.md#crypto-backends)
says what each backend verifies with.

## The shape of the flow

A federated login involves the user, the application (the OAuth client,
which axess implements) and the IdP (the authorization server). The flow is
the authorization code grant with PKCE.

```mermaid
sequenceDiagram
    actor User
    participant App as Application (axess client)
    participant IdP as Identity Provider

    User->>App: GET /auth/login/google
    App->>App: build auth URL with PKCE + state + nonce
    App->>User: 302 to IdP authorize endpoint
    User->>IdP: GET /authorize?...
    IdP->>User: login + consent
    User->>App: GET /auth/callback?code=...&state=...
    App->>IdP: POST /token (code + pkce_verifier)
    IdP->>App: { id_token, access_token, refresh_token }
    App->>App: validate ID token (issuer, audience, nonce, signature)
    App->>App: optionally fetch /userinfo
    App->>App: transition session to Authenticated
    App->>User: 302 to /dashboard
```

Axess owns six pieces of the flow:

- the PKCE verifier and challenge
- the CSRF state, generated and bound
- the OIDC nonce, generated and bound
- discovery of the IdP's endpoints and signing keys
- the token exchange
- ID token validation: signature, audience, `azp` when present, and
  nonce

Your integration owns three:

- the redirect to the IdP authorize URL
- the callback handler that picks up the code
- mapping validated claims onto a user record in your identity store

## Configuring a provider

### The provider

`OAuthProvider` is the trait for an IdP; its methods are async because any of
them may fetch the JWKS, run discovery or call the token endpoint. You do not
normally implement it: `OAuthProviderConfig::discover` reads the IdP's
discovery document into a builder, and `build` checks the settings and returns
the provider. The exception is a server
[without OIDC](#social-login-without-oidc).

```rust,no_run
use axess::federation::oauth::OAuthProviderConfig;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (client_id, client_secret) = ("example-api", "example-secret");
let provider = OAuthProviderConfig::discover(
    "google",
    "https://accounts.google.com",
    client_id,
    client_secret,
    "https://your-app.example.com/auth/callback/google",
)
.await?
.build()?;
# Ok(())
# }
```

The provider's HTTP client runs on the rustls crypto provider the process
installed: call `axess::tls::install_default_provider()` at start, and stop
when it returns `OtherProviderInstalled` (see
[Security posture](../production/security-posture.md#tls-crypto-provider)).
With none installed, discovery fails with an error naming the missing
provider.

Discovery runs under `EgressPolicy::screened()`: the issuer URL, every
endpoint the document names and every address a request connects to must be
HTTPS to a public address. For an IdP on your own network, or a loopback mock
in development, call `discover_screened` with `EgressPolicy::unscreened()` or
`EgressPolicy::screened_allowing_loopback_http()`.

The discovery document must name the authorization endpoint and the JWKS URI.
`discover` also reads the token, userinfo, end-session, revocation and PAR
endpoints when named, checks the transport of each, and loads the IdP's
signing keys into the JWKS cache. A call that needs an endpoint the document
did not name fails when made. The cache is single-flight (concurrent misses
make one request) and debounced (it refreshes at most once a minute, and
every five seconds after a refresh that failed), so a flood of unknown `kid`s cannot force constant fetches.

`discover` returns an `OAuthProviderBuilder`. Its `with_*` methods record a
setting each, in any order; a later call to the same setting replaces an
earlier one (`with_dpop()` and `without_dpop()` are one setting). `build`
checks every setting together: the transport of every endpoint a setter
named, the FAPI profile's demands, DPoP against the profile and the IdP, and
the ID token policy against the profile and the IdP's algorithms. A provider
that cannot work fails at startup with a `Config` error naming the rule.

A provider holds:

- the client id and secret provisioned at the IdP;
- the redirect URI the IdP returns the user to;
- the ceremony timeout: how long the in-flight login state may live;
- the scopes: `openid` and `profile` at least, `email` for the address,
  `offline_access` for a refresh token.

### Authenticating the client

The code exchange, the refresh, the pushed authorization request and the
revocation call each authenticate the client, in one of two ways per
provider.

A **client secret** is what `OAuthProviderConfig::discover` takes. It travels
as a Basic header (RFC 6749 section 2.3.1) on every such call, so whoever reads
the request or the secret store can impersonate the client.

**`private_key_jwt`** (RFC 7523, OpenID Connect Core section 9) replaces the
secret with a signature: a short-lived JWT, the client assertion, signed with
a private key whose public half the IdP holds, sent as `client_assertion`
with `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
Each assertion lives 60 seconds and carries a fresh `jti`, so nothing the IdP
could leak is replayable. Microsoft Entra requires it for a certificate
credential; FAPI 2.0 allows only it or mTLS.

```rust,no_run
use axess::federation::oauth::{Algorithm, ClientAssertionSigner, OAuthProviderConfig};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (client_id, certificate_thumbprint) = ("example-api", "x5t");
let private_key_pem = std::fs::read_to_string("client-key.pem")?;
let signer = ClientAssertionSigner::from_pem(client_id, &private_key_pem, Algorithm::PS256)?
    .with_key_id("2026-10")                 // IdPs that pick the key by kid
    .with_x5t_s256(certificate_thumbprint); // Entra: the certificate's SHA-256 thumbprint

let provider = OAuthProviderConfig::discover_with_private_key_jwt(
    "entra",
    "https://login.microsoftonline.com/<tenant-id>/v2.0",
    signer,
    "https://your-app.example.com/auth/callback/entra",
)
.await?
.build()?;
# Ok(())
# }
```

`Algorithm` is the type of `jsonwebtoken` 12. An application that also calls
that crate depends on it with `default-features = false`, so the backend stays
the one that `axess` was built with.

`with_private_key_jwt` on the builder `discover` returns does the same and
drops the secret: while a signer is set, no request carries a
`client_secret` or a Basic header. The same signer authenticates the outbound
client (`ClientAuthMethod::PrivateKeyJwt`) and, through a stored `SignerSpec`,
a tenant's provider.

`ClientAssertionSigner::from_pem` reads a PKCS#1 or PKCS#8 RSA key and a
PKCS#8 EC or Ed25519 key; `ClientAssertionSigner::new` takes a
`jsonwebtoken::EncodingKey` you built. Both refuse a symmetric algorithm and
sign one throw-away assertion, so a key that does not suit its algorithm
fails with a `ClientAssertionError` at startup. RSA keys under 2048 bits:

- `from_pem` reads the modulus and refuses them with
  `ClientAssertionError::WeakRsaKey` on either backend;
- `new` sees only the signature: on `jwt-aws-lc`, aws-lc-rs will not sign, so
  the error is `ClientAssertionError::KeyMismatch`; on `jwt-rust-crypto` the
  signature is measured in whole bytes, so a modulus of 2040 bits or fewer is
  `WeakRsaKey` and one of 2041 to 2047 bits passes as 2048.

RSA keys (`RS*`, `PS*`) sign in the `jsonwebtoken` crypto provider in place:
aws-lc-rs on `jwt-aws-lc`, rsa 0.10.0 on RustCrypto.

The assertion's `iat` and `exp` come from the provider's clock (`with_clock`)
and its `jti` from the provider's RNG (`with_rng`), so a `MockClock` and a
seeded `MockRng` reproduce it exactly. Its `aud` is the endpoint called, as
Entra and Keycloak accept; under [`with_fapi`](fapi.md) it is the issuer, as
FAPI 2.0 requires. `ClientAssertionSigner::with_audience` fixes another
value. The assertion authenticates the client; DPoP or mTLS constrain the
tokens, and DPoP works with a client secret too (see
[Binding tokens to a key](#binding-tokens-to-a-key-dpop)). `build` refuses a
FAPI provider that would authenticate by a secret.

If the IdP answers `invalid_client`, check in order: the registered public key
or certificate is the signing one; the `kid` or thumbprint header names it;
the host clock is right (the assertion lives 60 seconds); the `aud` is what
the IdP expects.

### Multiple providers

Several IdPs side by side (Google, GitHub, Microsoft) are separate
`OAuthProvider` instances built at startup and registered under a
`provider_name`. The login and callback URLs carry the name
(`GET /auth/login/google`, `GET /auth/callback/google`), and axess dispatches
per request.

When each tenant federates to its own IdP (an Okta workspace, an Entra ID
directory) and tenants change while the service runs, resolve the provider by
`(tenant, name)` from a store at request time instead (next section).

### Bring your own IdP per tenant

When every customer signs in with its own IdP, the provider is chosen by
`(tenant, name)` at request time, from configuration an operator edits while
the service runs. Two tenants may each have a provider called `sso`, against
different issuers, in one process.

#### The record

`TenantOAuthProviderRecord` is one tenant's provider:

- issuer, client id, redirect URL and scopes;
- a `TenantClientCredential`: a secret, or a `private_key_jwt` key (the PEM
  and a `SignerSpec`: algorithm, `kid`, certificate thumbprints, audience,
  assertion lifetime);
- `dpop`, a `TenantDpop` with the three behaviours of
  [DPoP](#binding-tokens-to-a-key-dpop): `Advertised` (on where the IdP
  advertises it; the default, and what a record without the field reads as),
  `Off` (as `without_dpop()`, for resource servers that accept only Bearer
  tokens) and `Required` (as `with_dpop()`: without IdP support the provider
  is not built and the login is refused);
- `kind`, the `FederatedProvider` every login through it records (`None`, the
  default, records `Custom(name)`);
- `id_tokens`, a `TenantIdTokens` with what its ID tokens verify under, as in
  [Pinning the token algorithms](#pinning-the-token-algorithms): `policy`, a
  `JwsPolicy` of the tenant's own (`None` is `JwsPolicy::default()`; name
  `EdDSA` there for an IdP that signs with Ed25519), and `client_secret`,
  which admits ID tokens keyed by the client secret;
- `dpop_algorithm`, which pins the proofs' algorithm as
  `with_dpop_algorithm()` does. `None`, the default, signs `ES384` where the
  IdP lists it and `ES256` otherwise; a pin the IdP does not list is refused
  at build. A pin is stored as `"ES256"` or `"ES384"` exactly; any other value
  (`"es384"`, `"PS256"`) fails the read of the whole record, and a call for
  that provider fails with `OAuthError::Store`.

A field left at its default reads and is written absent.

#### The store

`TenantOAuthProviderStore` keeps records. `MemoryTenantOAuthProviderStore` is
for tests and fixed tenant lists; `SqliteTenantOAuthProviderStore` (`sqlite`
feature) uses a `tenant_oauth_providers` table. The store gives each record a
`revision`: 1, then one more per update.

The store holds each `(issuer, client_id)` pair in one record only, across all
tenants (a tenant's own second record of a pair under another name is refused
too). It enforces this atomically (the SQLite store with a unique index) and
answers `TenantOAuthProviderStoreError::pair_held()` for a write that would
take a held pair. A store of your own must do the same: two records of one
pair make that client's back-channel logout ambiguous, and the directory's
own check holds within one process only. The directory checks first, so its
refusal names the kind of registration that holds the pair, and nothing is
sealed or written.

#### The directory

`StoredTenantOAuthProviders` is the `TenantOAuthProviders` over a store. It
discovers and builds a provider on first use and keeps it. Each resolution
reads the record and compares revisions, so an update written by any process
is used by the next login, with no restart. `invalidate` drops a provider
early; `remove` deletes a record.

`StoredTenantOAuthProviders::new(store, cipher, ownership)` takes the
`FactorSecretCipher` you use for OTP secrets, and `upsert` seals the
credential with it. The seal binds the tenant and the name, so a row copied
to another tenant does not open, and the issuer, client id, redirect URL,
scopes, DPoP mode, credential kind and signer spec, so a row rewritten in the
store does not open either. `new_unencrypted(store, ownership)` is for tests
and development only.

Credentials sealed by 0.15 to 0.19 are bound to the issuer and client id only.
`started()` runs `reseal_earlier_bindings()`, which lists every record
(`TenantOAuthProviderStore::list_all`), re-seals each such credential with one
`put_if_revision`, logs its counts and returns a `ResealReport` (`moved`,
`not_moved`). A credential that opens under no binding the cipher knows stops
the start, naming the record. A second pass moves nothing. A directory not
started runs the pass before its first resolution and resolves nothing until
it succeeds. A store whose `put_if_revision` returns
`put_if_revision_unsupported()` writes nothing; the pass counts each such
record in `not_moved` and names it in a warning.

The cipher's `with_earlier_tenant_binding` policy decides whether a credential
still under the earlier binding opens at use. Under the default,
`LegacyBlobs::Reject`, it is refused and logged at `warn` with its tenant and
provider. Under `Accept` or `AcceptUntil(cutoff)` it opens and is re-sealed on
first use, or serves with a warning each time when the store cannot write.

#### Proof of client ownership

The first record to register an `(issuer, client_id)` pair holds it, so the
directory stores a record only once the tenant's ownership of the client is
proven. `OwnershipProofs` names the proofs a deployment accepts, for every
tenant (`accept`, `or_accept`) or one (`for_tenant`), with no default. Every
write (`upsert`, `upsert_attested` and an operator's hand-over) checks them,
and a refusal is `OAuthError::Config` naming only the kind of each refusal
(not authenticated, unproven, public client, not attested). What the provider
answered (error code and status, or a transport failure) is traced as a
warning and never shown to the tenant, who chose the issuer. A check of your
own implements `ClientOwnershipProof`.

**`TokenEndpointProbe`** makes a token request as the client, with the
record's credential (`client_secret_basic`, `with_client_secret_post()`, or
the `private_key_jwt` assertion), for an authorization code the provider never
issued, through the directory's egress policy.

- `invalid_grant`, `unauthorized_client`, `unsupported_grant_type` or
  `invalid_scope` with HTTP 400 prove the client: the provider authenticated
  it before refusing the grant (RFC 6749 section 5.2).
- `invalid_client` with HTTP 400 or 401 refuses it.
- Anything else (a grant error under another status, a token, a redirect, a
  failure) refuses it as unproven.

A grant refusal counts only when a control request with a credential known to
be wrong, sent once before the client's own request and once after, is
refused as `invalid_client` both times. The control changes the secret's last
letter or digit to another of its class (same length, characters and prefix),
or flips the lowest bit of the assertion's signature. A first control not
refused as `invalid_client` ends the probe before the client's credential is
sent. A provider that skips authentication for a client it holds as public,
checks the code first, or checks only a secret's length or characters refuses
a control as it refuses the client; one that rate-limits or fails between the
requests answers a control otherwise. Either way the record is refused as
unproven until an operator attests it.

The probe does not catch a provider that validates a structured secret's
format (a checksum, a base64 suffix) and then skips the value: a one-character
change breaks the format, while a well-formed guess passes it. For tenants of
such a provider, accept the attestation alone:
`OwnershipProofs::accept(TokenEndpointProbe::new()).for_tenant(tenant, OperatorAttestation)`.

For a free pair the probe makes up to four requests (discovery, the first
control, the client's request, the second control) from your deployment's
address on each call; an `upsert` of a held pair is refused before any proof
runs. Rate-limit registrations per tenant on the path that accepts them. The
limiter counts in its own process, so each instance allows the limit again:

```rust
use axess::{AuthGate, RateLimitConfig, RateLimiter, RouterGates};
# use axess::{MemorySessionStore, testing::test_signing_key};
# use axess_check_book::setup::sessions::{Browser, application, backend, routes, serve};
# use axum::{Router, body::Body, http::{Request, StatusCode}, routing::post};
# use std::time::Duration;

/// Tenant OAuth registrations a tenant may make per hour; each may send
/// four requests to the identity provider it names.
pub const TENANT_OAUTH_REGISTRATIONS_PER_HOUR: u32 = 10;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let register = || async {};
let per_tenant = RateLimiter::by_tenant(
    RateLimitConfig::builder()
        .max_requests(TENANT_OAUTH_REGISTRATIONS_PER_HOUR)
        .window(Duration::from_secs(3600))
        .build(),
);
let registrations = Router::new()
    .route("/identity-provider", post(register)) // calls `tenants.upsert(record)`
    .gate_routes(AuthGate::authenticated().then(per_tenant));
# let state = application(backend());
# let sessions = state.authn.sessions(MemorySessionStore::new(), test_signing_key(1))?;
# let mut browser = Browser::new(serve(routes().merge(registrations), state, sessions)?);
# browser.get("/sign-in").await?;
# let mut register = async || browser.send(Request::post("/identity-provider").body(Body::empty())?).await;
# for _ in 0..TENANT_OAUTH_REGISTRATIONS_PER_HOUR {
#     assert_eq!(register().await?.status(), StatusCode::OK);
# }
# assert_eq!(register().await?.status(), StatusCode::TOO_MANY_REQUESTS);
# Ok(())
# }
```

**`OperatorAttestation`** holds when the write carries an
`OwnershipAttestation`. Only
`RequestAuthnService::attest_tenant_oauth_client_as(operator, &record, purpose)`
makes one, for the record's tenant, provider name, pair, redirect URL and
credential, after writing a `MethodEnabled` row naming the operator, the
tenant, the provider (by its configured kind), the pair, the redirect URL and
the write it is for (`CLIENT_OWNERSHIP_ATTESTED_REASON`, then
`purpose=register` or `purpose=hand_over`). It is the only route for a public
client, whose secret is empty.

- A write whose record has another redirect URL or credential is refused as
  not attested (`OwnershipRefused::NotAttested`).
- The attestation keeps the SHA-256 of the credential text in memory only,
  never on the row or in its `Debug`, so attest the record with its
  credential in clear text, as the write will hand it over; a record whose
  credential is already sealed is refused
  (`ProviderChangeError::SealedCredential`).
- It holds for fifteen minutes by the directory's clock
  (`OwnershipRefused::AttestationExpired` after that), and only for its
  `OwnershipPurpose`.
- It is not `Clone` and a write takes it by value, so each write needs its
  own attestation and audit row.

The attesting operator checks ownership out of band (with the IdP's
administrator, in its console). It is an active user the identity store
places in `TenantId::SYSTEM`, the tenant axess reserves for platform
operators and keeps self-service signup out of. Create your operators there.
The service refuses, each with a failure row:

- a user of the tenant it would attest for, including an operator attesting
  `TenantId::SYSTEM` (`ProviderChangeError::OperatorActsForTenant`);
- a user of any other tenant (`NotADeploymentOperator`), so a party holding
  two tenants cannot attest one for the other;
- an operator not `Active` on the service's clock, suspended or pending
  verification (`OperatorNotActive`);
- the reserved `UserId::SYSTEM` (`OperatorIsSystemUser`), which automated
  paths such as seeding and signup act as;
- an unknown user (`OperatorUnknown`).

#### Reading and re-proving records

- `store()` returns the records read-only (`TenantOAuthRecords`: `get`,
  `list`, `list_by_issuer`, `list_all`). Every write goes through the
  directory, so none skips the proof, the egress check, the pair rule or the
  sealing. A migration or repair that must bypass them uses the store handle
  you built the directory from: build the directory over an `Arc` of the
  store (an `Arc` of a store is a store), keep a clone, and never hand it to
  a path a tenant reaches.
- `reprove(tenant, name)` runs the accepted proofs against a stored record
  and writes nothing: `Reproved::Proven`, `Reproved::Refused` with the
  refusal, or `Reproved::NoRecord`. A record already stored keeps serving
  until removed, so run `reprove` over every stored pair (`list` per tenant)
  and hand each refused pair to its owner or remove the record. An
  `OperatorAttestation` never holds here, since none is offered.

#### Wiring it up

```rust
use axess::authn::{AuthnService, FactorSecretCipher};
use axess::federation::oauth::{
    OAuthLoginOptions, OperatorAttestation, OwnershipProofs, OwnershipPurpose,
    SqliteTenantOAuthProviderStore, StoredTenantOAuthProviders, TokenEndpointProbe,
};
use std::sync::Arc;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess::authn::{AuditContext, RequestAudit};
# use axess_check_book::setup::{oauth::{CLIENT_ID, CLIENT_SECRET, Idp, with_operator}, sessions::backend};
# let (idp, backend) = (Idp::start().await?, backend());
# let (identity, operator) = with_operator(&backend).await?;
# let (factors, tenant_id) = (backend.factor_store().clone(), axess::testing::tenant("acme"));
# let record = idp.record(tenant_id, "sso", (CLIENT_ID, CLIENT_SECRET));
# let public_record = idp.record(tenant_id, "public", ("example-public", ""));
# let audit = RequestAudit::for_test(AuditContext::default());
# let session = axess::testing::test_session();
# let key = std::array::from_fn(|byte| byte as u8);
# let pool = sqlx::SqlitePool::connect("sqlite::memory:").await?;
let store = SqliteTenantOAuthProviderStore::new(pool);
store.init_schema().await?;
// The cipher of the OTP secrets, over a key of 32 random bytes.
let cipher = Arc::new(FactorSecretCipher::try_new(key)?);
// Confidential clients prove themselves to their IdP; an operator attests
// a public one.
let ownership = OwnershipProofs::accept(TokenEndpointProbe::new()).or_accept(OperatorAttestation);
// `started` moves every earlier-binding credential, or names the one it
// cannot open.
let tenants = Arc::new(
    StoredTenantOAuthProviders::new(store, cipher, ownership)
#         .with_egress_policy(Idp::egress())
        .started()
        .await?,
);

let authn = AuthnService::builder(identity, factors)
    .with_tenant_oauth_providers(tenants.clone())
    .build();

// An operator saves a tenant's IdP; the next login uses it. A confidential
// client proves itself to its IdP; a public one carries an attestation,
// made by an active operator of `TenantId::SYSTEM`.
tenants.upsert(record).await?;
let attestation = authn
    .with_audit_context(audit)
    .attest_tenant_oauth_client_as(&operator, &public_record, OwnershipPurpose::Register)
    .await?;
tenants.upsert_attested(public_record, attestation).await?;

// Login: the tenant comes from the route or the host, never the body.
let (url, _) = authn
    .begin_oauth_login_with_tenant_provider("sso", &OAuthLoginOptions::default(), &tenant_id, &session)
    .await?;
# assert!(url.as_str().starts_with(idp.issuer()), "{url}");
# Ok(())
# }
```

`begin_oauth_login_with_tenant_provider` takes the arguments of
`begin_oauth_login_in_tenant`, in the same order. It stores the tenant in the
server-side session and binds the ceremony to it, so `complete_oauth_login`
refuses a user of another tenant. The callback (`finish_oauth_login`, or the
JARM form) reads the tenant from the session, so the callback request chooses
neither tenant nor provider; the route it arrived on must be this tenant's for
this provider. A ceremony begun before an update fails the issuer check
against the new issuer, and the login restarts.

#### The tenant's callback route

Two tenants' providers of one name are two authorization servers, and the
name alone does not tell their callbacks apart. Give each record a
`redirect_url` with the tenant in its path,
`https://app.example.com/auth/callback/{tenant}/{provider}`, register that URI
at the tenant's IdP, and mount one route for the shape. The handler reads both
segments from the routed path, never from a query or body:

```rust
# use axess::authn::{RequestAudit, TenantId};
use axess::federation::oauth::OAuthCallbackRoute;
# use axess::{App, AuthSession};
# use axess_check_book::setup::oauth::{AppState, Idp, linked_user_of, login_routes, round_trip, serve, tenants};
# use axum::{extract::{Path, Query}, http::StatusCode, response::Redirect, routing::get};
# #[derive(serde::Deserialize)]
# struct CallbackQuery { code: String, state: String, iss: Option<String> }
# fn unauthorized(error: impl std::fmt::Display) -> (StatusCode, String) {
#     (StatusCode::UNAUTHORIZED, error.to_string())
# }

async fn tenant_callback(
    session: AuthSession,
    App(state): App<AppState>,
    Path((tenant, provider)): Path<(TenantId, String)>,
    Query(callback): Query<CallbackQuery>,
    audit: RequestAudit,
) -> Result<Redirect, (StatusCode, String)> {
    let authn = state.authn.with_audit_context(audit);
    let claims = authn
        .finish_oauth_login(
            OAuthCallbackRoute::of_tenant(&tenant, &provider),
            &callback.code,
            &callback.state,
            callback.iss.as_deref(),
            &session,
        )
        .await
        .map_err(unauthorized)?;
    // Your lookup of this tenant's user by issuer and subject.
    let user = linked_user_of(&state, &tenant, &claims)
        .await
        .ok_or_else(|| unauthorized("no account for this identity"))?;
    authn.complete_oauth_login(&user, &claims, &session).await.map_err(unauthorized)?;
    Ok(Redirect::to("/dashboard"))
}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let idp = Idp::start().await?;
# let acme = axess::testing::tenant("acme");
# let state = AppState::with_tenants(tenants(&idp, acme).await?);
# let routes = login_routes().route("/auth/callback/{tenant}/{provider}", get(tenant_callback));
# let mut browser = serve(routes, state)?;
# assert_eq!(round_trip(&mut browser, &idp, &format!("{acme}/sso")).await?, "/dashboard");
# assert_eq!(browser.get("/whoami").await?, "alice");
# Ok(())
# }
```

`finish_oauth_login` refuses, before the code is exchanged, a callback on any
route but the registration's the login began with: another tenant's route for
a provider of the same name, the global route (`OAuthCallbackRoute::global`)
for a tenant's provider, or a tenant's route for a global one. Without the
tenant in the comparison, a tenant with a hostile IdP could send a user on to
another tenant's honest IdP and have the returned code posted to its own token
endpoint. A login begun with `begin_oauth_login_in_tenant` uses the global
registration's provider and redirect URI, so its route is the global one.

The global registration remains the single-tenant form. A name registered with
`with_oauth_provider` is reached by `begin_oauth_login`, a tenant's by
`begin_oauth_login_with_tenant_provider`; neither shadows the other.

#### Calls after the login

No helper takes a provider by name alone: a name is unique only within one
tenant's providers or the global registration, and a token sent to the wrong
one of two same-named providers is disclosed to it. Every call names its
scope, and returns a `ScopedOAuth` whose `refresh_oauth_token`,
`fetch_userinfo`, `build_end_session_url`, `generate_dpop_proof` and
`revoke_oauth_token` reach only that scope's providers:

| Call | Scope | Use |
|---|---|---|
| `oauth_for_session(&session)` | the tenant `complete_oauth_login` recorded, or the global registration for a session that logged in through it or through no OAuth provider | a request of a signed-in user |
| `oauth_global_for_session(&session)` | the global registration, with the session's user and tenant on the audit rows | a tenant user's request that means a global provider |
| `oauth_in_tenant(&tenant)` | that tenant's providers; never falls back to the global ones | a worker that holds a tenant id |
| `oauth_global()` | the global registration; its rows name no user or tenant | a job with neither session nor tenant |

For a session of a tenant's provider, any other name answers
`OAuthError::UnknownProvider`, a global provider's included, since its tokens
came from the tenant's IdP. A session whose login-tenant record does not read
(a tenant that is not an id, a missing or empty provider name) refuses every
name (`ScopedOAuth::is_refused`). A single-tenant product writes
`oauth_for_session(&session)` in a request and `oauth_global()` in a worker.

```rust
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess::authn::{AuditContext, RequestAudit};
# use axess_check_book::setup::oauth::{AppState, Idp, tenants};
# let (idp, session) = (Idp::start().await?, axess::testing::test_session());
# let tenant_id = axess::testing::tenant("acme");
# let state = AppState::with_tenants(tenants(&idp, tenant_id).await?);
# let claims = state.sign_in(&idp, "sso", Some(&tenant_id), &session).await?;
# let refresh_token = claims.refresh_token.clone().ok_or("a refresh token")?;
# let (subject, nonce, key) = (claims.subject, claims.nonce, claims.dpop_key);
# let (authn, audit) = (state.authn, RequestAudit::for_test(AuditContext::default()));
let authn = authn.with_audit_context(audit);

// A request of a signed-in tenant user.
let outcome = authn
    .oauth_for_session(&session)
    .await
    .refresh_oauth_token("sso", &refresh_token, &subject, nonce.as_deref(), key.as_deref())
    .await?;

// A worker that holds the tenant id.
let info = authn
    .oauth_in_tenant(&tenant_id)
    .fetch_userinfo("sso", &outcome.access_token, &subject, key.as_deref())
    .await?;
assert_eq!(info.sub, subject);
# Ok(())
# }
```

#### Audit rows of these calls

A revocation writes two `LogoutAttempt` rows naming the provider and, where
the scope has them, the user and tenant, under one `request_id` (the audit
context's, or one drawn for the revocation):

1. a request row before the provider is asked (a `Failure` with the reason
   `OAUTH_REVOCATION_REQUESTED_REASON`);
2. an outcome row after it answers (`Success`, its refusal, or unconfirmed
   when it did not answer).

The provider's error text is escaped and cut at 1024 bytes, as every remote
party's error text is. If the request row cannot be written, nothing is sent
and the call answers `OAuthError::AuditStore`; if the outcome row cannot be
written, the call answers `OAuthError::AuditStore` with the provider's answer,
and the token may be revoked.

A failed UserInfo call writes a `LoginAttempt` failure row naming the
provider and, where known, the user and tenant, with the reason:
`userinfo_no_token`, `userinfo_unknown_provider`, `userinfo_subject_mismatch`
(the response is about another subject: a substituted access token),
`userinfo_dpop_key_missing` (a binding provider asked without the key;
nothing is sent) or `userinfo_provider_rejected`. A successful call writes no
row. A row that cannot be written fails the call with `OAuthError::AuditStore`.

Each row of a refresh, revocation or UserInfo call names the provider by the
kind read together with the provider, so a reload in between cannot mislabel
it. A login does the same: the finish's row, the login's row and the
session's assurance name the kind read at the callback, even if the provider
changes before `complete_oauth_login` runs.

#### Back-channel logout for tenant providers

An IdP-initiated logout arrives with only an issuer: no session, no tenant.
Build the back-channel handler with the tenant source so it finds the
provider by issuer:

```rust
use axess::federation::oauth::BackChannelLogoutHandler;
use axess::{SessionRegistryAdapter, SystemClock};
use axum::{Router, routing::post};
use std::sync::Arc;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess_check_book::setup::oauth::{AppState, Idp, tenants};
# let (idp, session) = (Idp::start().await?, axess::testing::test_session());
# let tenant_id = axess::testing::tenant("acme");
# let state = AppState::with_tenants(tenants(&idp, tenant_id).await?);
# state.sign_in(&idp, "sso", Some(&tenant_id), &session).await?;
# let alice = session.user_id().await.ok_or("a signed-in user")?;
# let (authn, registry) = (state.authn, state.registry);
let handler = BackChannelLogoutHandler::for_tenants(
    authn.tenant_oauth_providers().ok_or("no tenant providers")?,
    Arc::new(SessionRegistryAdapter(registry)), // the registry of `authn`
    authn.sid_map(),
    Arc::new(SystemClock),
)
.with_audit(authn.backchannel_logout_audit());
// Or, beside the service's global providers:
// BackChannelLogoutHandler::for_live_providers(
//     authn.live_oauth_providers(), registry, authn.sid_map(), clock,
// )
// .with_tenant_providers(source)

let app: Router = Router::new()
    .route(
        "/auth/backchannel-logout",
        post(BackChannelLogoutHandler::handle_backchannel_logout),
    )
    .with_state(handler);
# let form = format!("logout_token={}", idp.logout_token());
# let request = axum::http::Request::post("/auth/backchannel-logout")
#     .header("content-type", "application/x-www-form-urlencoded")
#     .body(axum::body::Body::from(form))?;
# assert_eq!(authn.active_sessions(&alice).await?.len(), 1);
# assert!(tower::ServiceExt::oneshot(app, request).await?.status().is_success());
# assert!(authn.active_sessions(&alice).await?.is_empty());
# Ok(())
# }
```

The handler asks the source for every tenant provider of the token's issuer;
the one whose client id the token's `aud` names verifies it, and the session
the `(issuer, sid)` maps to ends. Two tenants may share an issuer when their
client ids differ.

- A token ends only the verifying tenant's sessions: the login records the
  tenant beside each `sid` mapping and subject record, so a token verified by
  tenant A's provider never ends tenant B's session for the same `sub`.
- A token verified by a global provider ends the subject's sessions in every
  tenant, since the provider is shared.
- A tenant provider that matches a global one never shadows it: the global
  provider decides the token, and the tenant's is ignored and logged.
- When two tenant providers share issuer and client id, the token cannot be
  attributed: the handler refuses it with `LogoutProviderError::Ambiguous` and
  ends nothing. `StoredTenantOAuthProviders::upsert` refuses the second such
  record (`OAuthError::Config`, "its issuer and client id are already
  registered by another record"), so one tenant cannot create the ambiguity
  for another. Name the global registration's pairs with
  `with_global_registration(issuer, client_id)` so no tenant can take those.
- When the tenant source fails, the handler answers 503, so the IdP retries.

#### Handing a pair back to its owner

When a record holds a pair that belongs to another tenant, `reprove` refuses
it and `holder_of(issuer, client_id)` names it.
`RequestAuthnService::reassign_tenant_oauth_pair_as(operator, &tenants, owner_record, attestation)`
writes the owner's record and removes the holder's in a single store write,
so the holder cannot take the pair again in between. The owner's record
proves itself as any write does, or carries an attestation made for
`OwnershipPurpose::HandOver`; the operator is a deployment operator in
`TenantId::SYSTEM`.

The hand-over writes, under one `request_id` (the audit context's, or
`client-pair-hand-over-` and 32 hex digits):

1. a request row before the store is asked
   (`CLIENT_PAIR_HAND_OVER_REQUESTED_REASON`), a `Failure` that means pending,
   so a hand-over whose outcome was never recorded never reads as done;
2. a `Success` row for the record stored and a `MethodDisabled` row for each
   record removed, attributed to that record's tenant
   (`CLIENT_PAIR_HANDED_OVER_REASON`), or a `Failure` row with the refusal.

Each row names a record's provider by its configured kind. Count hand-overs by
the outcome rows. The call returns each removed record as stored
(`ReassignedPair::removed`). A store of your own implements
`TenantOAuthProviderStore::reassign_pair`, a required method; one that cannot
make the removal and the write one step returns `reassign_pair_unsupported()`
and changes nothing.

## Back-channel logout across instances

By default the `sid` map and subject registry live in the process that handled
the login. Behind a load balancer without stickiness, a logout token can reach
another instance, which finds no mapping, answers `200` (the OpenID Connect
answer for an unknown session) and leaves the session valid. A shared store
and a shared replay log close that:

```rust,no_run
use axess::authn::AuthnService;
use axess::federation::oauth::{
    BackChannelLogoutHandler, SidStore, ValkeyReplayLog, ValkeySidStore,
};
use fred::interfaces::ClientLike;
use std::sync::Arc;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess::{MemorySessionRegistry, SessionRegistryAdapter, SystemClock};
# use axess_check_book::setup::{oauth::{Idp, tenants}, sessions::backend};
# let (config, identity, factors) = (Default::default(), backend(), backend());
# let source = tenants(&Idp::start().await?, axess::testing::tenant("acme")).await?;
# let registry = Arc::new(SessionRegistryAdapter(MemorySessionRegistry::new()));
# let (clock, session_metrics) = (Arc::new(SystemClock), Arc::new(axess::NoopMetrics));
let client = fred::prelude::Client::new(config, None, None, None);
client.init().await?;
let store: Arc<dyn SidStore> = Arc::new(ValkeySidStore::new(client.clone()));

// The login path writes to the shared store...
let authn = AuthnService::builder(identity, factors)
    .with_sid_store(store)
    // ...
    .build();

// ...and every instance's handler reads it, and shares the replay log.
let handler = BackChannelLogoutHandler::for_tenants(source, registry, authn.sid_map(), clock)
    .with_sid_store(authn.sid_store())
    .with_replay_log(Arc::new(ValkeyReplayLog::new(client)))
    .with_metrics(session_metrics);
# Ok(())
# }
```

`SidStore` and `LogoutReplayLog` are traits, so a store of your own (SQL, say)
plugs in the same way. A sid store names a session by its `SessionKey`, so no
record holds a value a cookie could carry. `look_up` answers more than `get`:
it tells a `sid` recorded for another tenant (`SidLookup::OutOfScope`) from one
that maps to nothing, on which a logout token that names the `sid` goes by its
subject and ends every session of theirs in its own tenant. `note_logout` keeps
who a logout named, and when, for an hour, and `logout_noted_after` finds it
for a login whose callback came before: the login has no session yet that the
logout could end. A store that wraps another (metrics, a retry) passes every
method on. Keep the `sid` that
`register_subject_session` is given with the subject record, and answer it from
`subject_sessions`: the mapping of a `sid` may expire or be another login's
while the session lives.

It also keeps the sessions owed an end. A login that displaces another
session's mapping ends that session afterwards, on a task a crash can take
with it, so `insert_displacing` records the displaced session as owed in the
same step; `settle_owed_end` drops the record once the session has ended, and
`restore_if_vacant` drops it with the mapping it puts back. That mapping goes
back also when its session has ended meanwhile (`RestoreOutcome::Gone`), or a
logout token sent again would find the `sid` unmapped. Every login reads
records older than five minutes (`owed_ends_before`) and ends those sessions,
so a store that outlives the process carries the end through a crash. Call
`AuthnService::drain_owed_ends` in a graceful shutdown (`OPERATIONS.md`).

A mapping is kept for as long as its session may live, in both stores, whether
or not the session has ended: seven days and an hour (`DEFAULT_SID_TTL`),
which is longer than a session at the default cap on its age
(`max_authenticated_age`).

The in-process map keeps the mapping of a session in use however old. A login
that carries a `sid` takes the mappings that are a day old, at most 128, asks
the session registry for each, and sets those whose session is gone apart:
they stay on record for their time, and no longer count toward
`with_sid_map_capacity`. Of ended sessions it keeps up to 10,000 mappings, or
as many as it has of live ones where that is more; the oldest go first.

`ValkeySidStore` ages keys out by time (`with_sid_ttl`, `with_subject_ttl`),
so `with_sid_map_capacity` does not apply to it. A mapping there is not
renewed: it lives for `with_sid_ttl` from the login. With a longer cap on the
age of a session, or none, raise it to match: a session that outlives its
mapping is found by a logout that names the `sub`, and not by one that names
the `sid` alone. Its scripts address a
session's records together, so it wraps its whole prefix in a hash tag: every
key begins `{<prefix>}:v2:` and shares one slot on any cluster, with no hash
tag of yours. A prefix that is empty or begins with `}` would split them, and
`with_prefix` refuses it with `SidPrefixError`. The replay log's keys
(`<prefix>:jti:...`) need no shared slot: each script takes one key. A Valkey
user restricted by command or key needs
[the rights of both](../sessions/backends.md#what-the-valkey-user-needs).

A token with a `sid` ends the session that `sid` maps to and, when it names the
`sub` as well, older logins of the same `sid`; the subject's other sessions stay.
The mapping outlives the session, until it ages out or a login
takes the `sid` over, because the provider sends one token to each of its
clients and sends one again that got no answer. A `sid` that maps to nothing
falls back to the `sub`, which ends every session of the subject: the mapping
may have been dropped at capacity while its session is live.

A provider's logout ends sessions, not the refresh tokens the service issued
to the user (`issue_refresh_token`), which go on making new ones. Where the
provider's logout has to end those too, revoke them in a `LogoutAudit` of your
own, which is told the user of every session that ended.

A logout can also arrive while a login has no session yet: after
`finish_oauth_login`, while the application resolves the user or shows a sign-up
page. The back-channel handler notes every logout (`note_logout`), and
`complete_oauth_login` asks for one later than its callback
(`logout_noted_after`) and is refused with `AuthnError::NoFlow` when it finds
one; a session whose `sid` that login had taken over ends as well. The store
keeps a note for an hour, so a login has to be completed within 59 minutes of
its callback and is refused the same way after that: a sign-up page that takes
longer sends the user to the provider again. A front-channel logout, which
nothing signs, leaves no note. Neither method has a default, so a store of your
own writes both. The times are the instances' own: keep their clocks
synchronised.

A login whose subject record or `sid` mapping the sid store cannot write is
refused (`AuthnError::NoFlow`) and its session ended, as is a login the
session registry cannot register: no session exists that the provider's
logout cannot reach. A sid store outage is therefore a federated sign-in
outage; make the store as available as the session registry. A logout whose
store cannot be read is answered `503`, so the IdP sends the token again.

`with_metrics` counts tokens that verified but ended no session
(`back_channel_logout_unmatched`); the answer stays `200`. A rate that does not
fall points to instances that do not share a store, or to logouts of sessions
already ended.

## Changing a provider on a running service

`reload_oauth_provider_as(actor, name, kind, candidate)` replaces or adds a
global provider; `remove_oauth_provider_as(actor, name)` removes one.
`reload_tenant_oauth_provider_as` and `remove_tenant_oauth_provider_as` do the
same in a registry keyed by tenant and name (`LiveTenantOAuthProviders`). Each
is called on `authn.with_audit_context(audit)` and records the administrator
it names.

- `kind` is the `FederatedProvider` every login through the new provider
  records (as `with_oauth_provider_of_kind` and a tenant record's `kind` set
  it); the change's audit row names it.
- The candidate is the future of `OAuthProviderConfig::discover(..)` finished
  with `.build()`, so discovery and the issuer check run before the swap; a
  refusal leaves the previous provider serving.
- A login begun before the swap finishes only if the issuer is unchanged.
- The live registry holds an `(issuer, client_id)` pair in one provider, as
  the stored directory does: a tenant reload (by an administrator or a
  `ProviderSource` follower) whose pair another provider holds is refused as
  `ProviderReloadError::PairHeld`. It asks for no proof of ownership: an
  operator installs these providers through
  `reload_tenant_oauth_provider_as`, which records who did.

See
[live provider reload](../authentication/live-provider-reload.md).

## The login flow

### Begin the login

The handler that starts the login stores the PKCE verifier, the CSRF state and
the nonce on the session and redirects to the IdP's authorize URL with them
bound in.

```rust
use axess::federation::oauth::OAuthLoginOptions;
use axess::{App, AuthSession};
use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect};
# use axess_check_book::setup::oauth::{AppState, Idp, redirect, serve};

async fn begin_oauth_login(
    session: AuthSession,
    App(state): App<AppState>, // its `authn` is the `Arc<AuthnService<..>>`
    Path(provider_name): Path<String>,
) -> impl IntoResponse {
    match state
        .authn
        .begin_oauth_login(&provider_name, &OAuthLoginOptions::default(), &session)
        .await
    {
        Ok((auth_url, _)) => Redirect::to(auth_url.as_str()).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, format!("{e}")).into_response(),
    }
}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let idp = Idp::start().await?;
# let state = AppState::with_provider(idp.discover("sso").await?.build()?);
# let begin = axum::routing::get(begin_oauth_login);
# let mut browser = serve(axum::Router::new().route("/auth/login/{provider}", begin), state)?;
# let to_idp = redirect(&mut browser, "/auth/login/sso").await?;
# assert!(to_idp.starts_with(&format!("{}/authorize?", idp.issuer())), "{to_idp}");
# Ok(())
# }
```

`begin_oauth_login` does three things:

1. Generates the PKCE verifier through `SecureRng` and derives the S256
   challenge that travels in the authorize URL.
2. Generates the CSRF state and the OIDC nonce, also through `SecureRng`,
   and stores all three in the session's intermediate state.
3. Composes the authorize URL from the client id, redirect URI, scopes,
   challenge, state and nonce, and returns it.

The ceremony goes into the session's custom data in one write held to its cap
(`max_custom_bytes`, 64 KiB by default) and to what the session store's row
can hold. A ceremony that does not fit is refused with
`OAuthError::CeremonyTooLarge` before the user leaves for the IdP, since the
callback would find nothing. The begin also calls
`AuthSession::must_persist`: if the session cannot be stored, the redirect
becomes a 500, so the user does not return from the IdP to `OAuthError::NoFlow`.

Under the FAPI profile the parameters are pushed to the IdP (PAR) and the URL
carries the `request_uri` it answers. Before the push the begin reserves a
single-use marker in the session, in the write that checks it: while an
earlier begin's marker is live (the ceremony timeout, at most ten minutes), a
FAPI begin is refused with `OAuthError::ParInFlight`, so one session does not
push twice and strand the first. A begin whose push fails or whose ceremony
does not fit releases the reservation and leaves the session as it was. Only
the callback of the ceremony the marker names removes it early; a begin or
callback of a provider without the profile leaves it. Two requests with the
same cookie at once each hold their own copy of the session and may both
push; the IdP enforces single use of each `request_uri`, and the marker is
defence in depth.

The redirect URI must exactly match the one registered at the IdP; a mismatch
is the most common reason a new federated login fails.

### Where the ceremony secrets live

Between begin and callback, the ceremony sits in the session's custom data:
the PKCE verifier, the state, the nonce and, for a binding provider, the DPoP
key. Axess does not seal these fields separately; they are as private as the
session store, which seals the whole row when built with a `SessionCrypto`
key and stores plain text only through the plaintext constructors (for
development and tests). Run OAuth against a store with a key, and treat read
access to the session store as access to in-flight ceremonies. A ceremony
lasts at most `ceremony_timeout`, and the callback removes it.

### Handle the callback

The IdP redirects the user to the registered redirect URI with `code` and
`state`, and `iss` when it supports RFC 9207. The callback handler calls
`finish_oauth_login` with its route (`OAuthCallbackRoute::global(name)` for a
global provider, `OAuthCallbackRoute::of_tenant(tenant, name)` for a tenant's).
Axess checks the state against the session (against CSRF), the route and
`iss` against the login's registration (against mix-up), and exchanges the
code.

```rust
use axess::authn::RequestAudit;
use axess::federation::oauth::OAuthCallbackRoute;
use axess::{App, AuthSession};
use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
# use axess_check_book::setup::oauth::{AppState, Idp, linked_user, login_routes, round_trip, serve};

async fn oauth_callback(
    session: AuthSession,
    App(state): App<AppState>,
    Path(provider_name): Path<String>,
    Query(callback): Query<CallbackQuery>,
    audit: RequestAudit,
) -> Response {
    let authn = state.authn.with_audit_context(audit);
    let finished = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global(&provider_name),
            &callback.code,
            &callback.state,
            callback.iss.as_deref(),
            &session,
        )
        .await;
    let claims = match finished {
        Ok(claims) => claims,
        Err(e) => return (StatusCode::UNAUTHORIZED, format!("{e}")).into_response(),
    };
    // Not signed in yet: `linked_user` is your lookup of the local user by
    // the issuer and `claims.subject`.
    let Some(user) = linked_user(&state, &claims).await else {
        return (StatusCode::FORBIDDEN, "no account for this identity").into_response();
    };
    match authn.complete_oauth_login(&user, &claims, &session).await {
        Ok(()) => Redirect::to("/dashboard").into_response(),
        Err(e) => e.into_response(),
    }
}

#[derive(serde::Deserialize)]
struct CallbackQuery {
    code: String,
    state: String,
    iss: Option<String>,
}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let idp = Idp::start().await?;
# let state = AppState::with_provider(idp.discover("sso").await?.build()?);
# let callback = axum::routing::get(oauth_callback);
# let mut browser = serve(login_routes().route("/auth/callback/{provider}", callback), state)?;
# assert_eq!(round_trip(&mut browser, &idp, "sso").await?, "/dashboard");
# assert_eq!(browser.get("/whoami").await?, "alice");
# Ok(())
# }
```

`finish_oauth_login` does six things:

1. Reads the PKCE verifier, CSRF state and nonce from the session's
   intermediate state.
2. Compares the supplied state with the stored one first. A callback whose
   state is not the ceremony's is refused with `OAuthError::CsrfMismatch`,
   on any callback route, and the ceremony stays for the real callback:
   anyone can send a browser to the callback, and such a request does not
   cancel the login in progress. With the state matched, it checks the
   callback's route against the registration the login began with, refuses
   a ceremony older than the ceremony timeout (`OAuthError::Expired`), and
   checks `iss` against the provider the login began with (the mix-up
   defence described under ID token validation).
3. POSTs to the IdP's token endpoint with the code, the PKCE verifier and
   the redirect URI, authenticating the client with its secret (a Basic
   header) or, under `private_key_jwt`, its client assertion.
4. Extracts the ID token, access token and optional refresh token.
5. Validates the ID token: signature against the cached JWKS, issuer,
   audience, `azp` when present, nonce and expiry.
6. Clears the ceremony from the session, records the login attempt, then
   leaves a claim lock bound to this provider, subject and session, in one
   value with the tenant the login was begun for, and returns the
   `OAuthClaims`. A finish whose audit row cannot be written fails with
   `OAuthError::AuditStore` and leaves no lock.

The session is not signed in yet. The application resolves the local user
from the claims (find or create) and calls
`complete_oauth_login(&user, &claims, &session)`, which checks the claim lock
and the ceremony's tenant and moves the session to `Authenticated`.
`fetch_userinfo` fetches claims the ID token does not carry.

**Which tenant to look in.** A login begun with `begin_oauth_login_in_tenant`
is held to that tenant: `complete_oauth_login` refuses a user of another. The
callback cannot read the tenant back, though. `OAuthClaims` does not name it,
and `pending_tenant_id` answers `None`, since no factor login is pending. An
application with several tenants keeps the id beside the ceremony and reads it
in the callback to resolve the user:

```rust
use axess::authn::TenantId;
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess::authn::{AuditContext, IdentityLookup, RequestAudit};
# use axess::federation::oauth::{OAuthCallbackRoute, OAuthLoginOptions};
# use axess_check_book::setup::oauth::{AppState, Idp, linked_user_of};
# let (idp, session) = (Idp::start().await?, axess::testing::test_session());
# let state = AppState::with_provider(idp.discover("sso").await?.build()?);
# let (tenant, options) = (state.accounts.default_tenant().await?, OAuthLoginOptions::default());
# let authn = state.authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));

// Begin the login, and keep the tenant before the redirect.
let (url, _) = authn
    .begin_oauth_login_in_tenant("sso", &options, &tenant.id, &session)
    .await?;
if !session.set_custom("oauth_tenant", tenant.id.to_string().into()).await {
    return Err("over the custom data's cap: begin again".into());
}
# let (back, route) = (idp.sign_in(url.as_str())?, OAuthCallbackRoute::global("sso"));
# let iss = Some(back.iss.as_str());
# let claims = authn.finish_oauth_login(route, &back.code, &back.state, iss, &session).await?;

// In the callback, before `complete_oauth_login` clears the custom data.
let tenant = session
    .get_custom("oauth_tenant")
    .await
    .and_then(|id| TenantId::try_new(id.as_str()?).ok())
    .ok_or("no login of a tenant began here")?;
let user = linked_user_of(&state, &tenant, &claims).await.ok_or("no account")?;
authn.complete_oauth_login(&user, &claims, &session).await?;
# assert!(session.is_authenticated().await);
# Ok(())
# }
```

A tenant in the callback's path or query is the caller's word and not this
login's.

If any step fails, `finish_oauth_login` returns an `OAuthError`. A failed token
exchange or ID token check is `OAuthError::TokenExchange`; the provider's own
error (such as `OAuthError::IdTokenValidation`, below) goes to the server log,
not the caller. The session does not move, and the ceremony is cleared against
replay, except after a callback whose state is not the ceremony's.

### ID token validation

Axess runs every check RFC 6749 and OpenID Connect Core 1.0 require:

**Signature** against the IdP's JWKS, by `openidconnect` on RustCrypto
whichever JWT backend is named: rsa 0.9 for RSA (no key over 4096 bits), p256
and p384 for ECDSA, ed25519-dalek for EdDSA. If the token's `kid` matches no
cached key, the cache refreshes (single-flight, debounced) and the check runs
once more. A failed signature is `OAuthError::IdTokenValidation` with the
reason as a string. A `kid` the refreshed JWKS still lacks is the same
variant, saying no key in the refreshed JWKS matches; alert on it, since it
usually means the IdP rotated keys in a way the cache cannot follow.

**Issuer.** `iss` must exactly match the discovery document's `issuer`. A
mismatch (a misconfigured IdP, a substituted discovery document, a token from
another issuer) is `OAuthError::IdTokenValidation`. There is one validation
variant whose string names the failed claim: match the variant and log the
string.

**Audience.** `aud` must contain the client id and no other audience: an array
that also names another client is refused, whatever `azp` says. A present
`azp` must equal the client id, even when `aud` names only this client. This
stops a token issued for one client being replayed at another.

**Nonce.** `nonce` must exactly match the nonce `begin_oauth_login` stored in
the session, so a captured ID token cannot be reused.

**Expiry.** `exp` must be in the future, with no clock-skew allowance, on the
injected `Clock`, so simulation tests can drive expiry deterministically.

There is no age bound on `iat`: `openidconnect` accepts any, and axess relies
on the single-use code, the session-bound nonce, the ceremony timeout and
`exp`. Logout tokens differ: their `iat` must be within five minutes. Under
`with_fapi`, axess caps `exp - iat`.

**Mix-up defence** (RFC 9207), in two parts, both after the state check:

1. `finish_oauth_login` takes the callback's route, an `OAuthCallbackRoute`:
   the `{provider}` of `/callback/{provider}` for the global registration, or
   `{tenant}` and `{provider}` of `/callback/{tenant}/{provider}` for a
   tenant's provider. A callback on any other route than the login's
   registration (another provider, another tenant's same-named provider,
   global for tenant or the reverse) is refused before the code is exchanged,
   so an authorization server that sent the browser on to another cannot have
   the other's code redeemed at its own token endpoint. Register one redirect
   URI per provider at each IdP, and one per tenant for a tenant's provider.
2. The callback's `iss` must equal the provider's issuer exactly. A missing
   `iss` is refused when the provider advertises
   `authorization_response_iss_parameter_supported`, and accepted otherwise.

Both refusals are recorded as a `provider_mismatch` login failure and clear the
ceremony.

## Social login without OIDC

Some providers offer OAuth 2.0 and no OIDC: GitHub user login, Discord,
Twitter/X, Reddit. `axess::social::SocialProvider` (feature `social`) runs that
flow: the redirect with a state and PKCE, the code exchange, and a request to
the provider's userinfo endpoint whose answer your mapper turns into
`SocialClaims`. Those claims are trusted through TLS and not through a
signature, so use OIDC wherever the provider has it.

**`SocialClaims` alone sign no one in.** No call of `AuthnService` takes them.
The login of this chapter does, and asks its provider for no more than the
`OAuthProvider` trait, so implement the trait over the `SocialProvider` and
register it with `with_oauth_provider`. The begin, the callback and the
completion are then those above, with the same state, claim lock, tenant check,
session registration and audit rows. From `examples/oauth/src/social_login.rs`,
whose test runs it against a mock provider:

```rust,ignore
{{#include ../../examples/oauth/src/social_login.rs:adapter}}
```

- **Name an issuer.** The callback is held to the issuer the login began with,
  so `try_build` refuses a provider whose `issuer()` is `None`, the trait's
  default, with `AuthnBuildError::ProviderWithoutIssuer`. One that a reload
  or a tenant's configuration brings in is not checked there, and each login
  through it is refused at the callback. Use the issuer the server publishes or
  sends as `iss`, or its origin.
- **Leave PKCE on.** A ceremony without a verifier is refused.
- **Link on `(issuer, subject)`**, as for OIDC, and use the provider's stable
  id as the subject, never a user name or an address.

## Refreshing tokens

`refresh_oauth_token` returns a `RefreshOutcome`. A refresh response's ID token
is optional (OIDC Core 12.2), so `id_token_claims` is `None` when the IdP sent
none. Store the rotated refresh token returned either way: a rotating IdP has
already spent the one sent.

A present ID token passes the login's checks, through the same code:
signature, issuer, audience, expiry, `at_hash` when present and, under FAPI,
the lifetime cap and `nbf`. Its subject must be the login's. A nonce, if
present, must equal the original login's (pass `OAuthClaims::nonce` as
`original_nonce`); a missing one is accepted. `groups`, `roles` and `sid` come
from the refreshed ID token.

For tokens bound to a DPoP key, pass the key as `dpop_key` (next section).

## Binding tokens to a key (DPoP)

A bearer token works for whoever holds it, including a copy from a log, a
cache or a compromised proxy. DPoP (RFC 9449) binds the access token to a key
the client holds: every request carries a proof, a short JWT signed by the key
and naming the request, and the authorization server writes the key's
thumbprint into the token (`cnf.jkt`). A stolen token without the key is
refused. DPoP works with any client authentication, a secret included, and
needs no FAPI profile.

**On by default where the IdP offers it.** When the discovery document's
`dpop_signing_alg_values_supported` lists `ES384` or `ES256`, the provider
binds its tokens with nothing configured. Otherwise it sends Bearer requests.
`OAuthProvider::binds_to_dpop` says which.

**`ES384` where the IdP lists it.** The login's key is then on P-384 and every
proof is `ES384`; where the IdP lists only `ES256`, the key is P-256. Under the
FAPI profile proofs are always `ES256`, and a call given a P-384 key is refused
with `OAuthError::DpopKeyAlgorithm` before anything is sent.
`OAuthProvider::dpop_algorithm` names the provider's algorithm. The same key
signs proofs to resource servers, so a resource server that verifies only
`ES256` (the `DpopVerifyRequest` default) needs `ES384` added, or the provider
pinned with `with_dpop_algorithm(DpopAlgorithm::Es256)` (in a tenant record,
`dpop_algorithm: Some(DpopAlgorithm::Es256)`). A pin the IdP does not list
fails the build. Outside FAPI, a restored key signs with its own curve's
algorithm.

What a bound provider does:

- `begin_oauth_login` makes a key for the login and keeps it with the
  ceremony. The code exchange carries a proof signed by it; a response whose
  `token_type` is not `DPoP`, or whose access token names another key in
  `cnf.jkt`, is refused. The key comes back in `OAuthClaims::dpop_key`. A
  provider that sends no proof takes a `Bearer` token only, whatever the
  grant.
- Every later call with the tokens takes the key: the `dpop_key` argument of
  `refresh_oauth_token` and `fetch_userinfo`, the `dpop` argument of the
  provider's client credentials and device grants. A call given `None` is
  refused with `OAuthError::DpopKeyRequired` before anything is sent, because
  a bound token presented as Bearer is refused by a resource server that
  checks the binding, and accepted by one that does not. Revocation is the
  exception: a revocation issues no token, so `revoke_oauth_token` is sent
  when its `dpop_key` is `None` too, and with a proof when given the key.
- An authorization or resource server that wants a nonce answers
  `use_dpop_nonce` (RFC 9449 sections 8 and 9); the request is sent once more
  with a proof that echoes it. No other refusal is retried.

**Keep the key for the tokens' life.** Axess does not store it, and a new key
does not match tokens already issued. Store its bytes beside the refresh
token, as secret as the token, and restore it in whichever process refreshes.
The bytes name the curve, so a key comes back as it was:

```rust
use axess::federation::oauth::DpopKey;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess::authn::{AuditContext, RequestAudit};
# use axess_check_book::setup::oauth::{AppState, Idp};
# let (idp, session) = (Idp::start().await?, axess::testing::test_session());
# let state = AppState::with_provider(idp.discover("sso").await?.build()?);
# let claims = state.sign_in(&idp, "sso", None, &session).await?;
# let authn = state.authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
# let refresh_token = claims.refresh_token.clone().ok_or("a refresh token")?;
# let (subject, nonce) = (&claims.subject, claims.nonce.clone());
// After the login: keep the key's bytes with the refresh token.
let stored_bytes = claims.dpop_key.as_ref().map(|key| key.to_bytes());

// Later, in any process: restore it and refresh with it.
let key = stored_bytes.as_deref().map(|bytes| DpopKey::from_bytes(bytes)).transpose()?;
let outcome = authn
    .oauth_global() // or `oauth_in_tenant(&tenant)` for a tenant's provider
    .refresh_oauth_token("sso", &refresh_token, subject, nonce.as_deref(), key.as_ref())
    .await?;
# assert_eq!(&*outcome.refresh_token, "refresh-2");
# Ok(())
# }
```

Stored bytes that are not read are an error (`StoredDpopKeyError`), never an
absent key: the tokens are bound to that key. A P-256 key stored by 0.20 as
its bare 32-byte seed is refused as `StoredDpopKeyError::Untagged`;
`DpopKey::tag_stored_seed` gives the bytes to store in its place, and the
migration page *0.21.0 to 0.22.0* shows the sweep. The OAuth example keeps the key beside the
refresh token, in a store keyed by the session
(`examples/oauth/src/refresh_tokens.rs`).

Sessions signed in while the provider did not bind tokens hold Bearer tokens
and no key. A confidential client's refresh token is not bound to a key (RFC
9449 section 5), so where the IdP accepts it, such a session refreshes with a
new key from `ScopedOAuth::new_dpop_key` and keeps it; otherwise it signs in
again.

**`without_dpop()`** turns DPoP off where the IdP advertises it, for resource
servers that accept only Bearer tokens (they refuse the `DPoP` scheme). It
gives up the binding; use it only there.

**`with_dpop()`** requires DPoP: `build` refuses the provider when the IdP
does not advertise it, so an IdP that loses DPoP fails at startup instead of
issuing Bearer tokens. The later of the two settings wins.

```rust
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess::federation::oauth::OAuthProvider;
# use axess_check_book::setup::oauth::Idp;
# let idp = Idp::start().await?;
# let discovered = async || idp.discover("sso").await;
// `discovered()` is `OAuthProviderConfig::discover(..)`.
// Resource servers that take only Bearer tokens:
let provider = discovered().await?.without_dpop().build()?;
assert!(!provider.binds_to_dpop());

// DPoP or nothing:
let provider = discovered().await?.with_dpop().build()?;
assert!(provider.binds_to_dpop());
# assert!(discovered().await?.without_dpop().with_dpop().build()?.binds_to_dpop());
# Ok(())
# }
```

Without PAR the authorization request does not name the key, so the code is
not bound to it; the tokens are. Under [FAPI](fapi.md) with
`SenderConstraint::DPoP`, the pushed request names it too (`dpop_jkt`), DPoP is
on whatever the IdP advertises, and `build` refuses `without_dpop()`. Under
FAPI with mTLS, DPoP is off and `with_dpop()` is refused.

## Endpoint transport

Every endpoint that receives a client secret, a token or a code (token,
userinfo, revocation, PAR, device authorization) must be HTTPS; plain HTTP is
allowed only for `localhost`, `127.0.0.1` and `[::1]`. Discovery refuses a
remote plain-HTTP endpoint, and `build` refuses one set by hand. The optional
endpoints (`end_session_endpoint`, `revocation_endpoint`, PAR, device
authorization) are read from the raw discovery document, since the typed
metadata drops them. A setter of `OAuthProviderBuilder`, such as
`with_device_authorization_endpoint`, names one the document leaves out, or
replaces the one it names. Under FAPI with mTLS an advertised alias wins over
both ([FAPI 2.0](fapi.md)).

## Logging out

### Back-channel logout

An IdP that supports OIDC back-channel logout POSTs a `logout_token` to your
registered logout endpoint; the application validates it and ends the
session. Build the handler with
`BackChannelLogoutHandler::for_live_providers(authn.live_oauth_providers(), ..)`:
a token is then verified by the providers in force when it arrives, a
reloaded one included. `BackChannelLogoutHandler::new` keeps the providers it
is given, and refuses the tokens of one installed later.
`OAuthProvider::verify_logout_jwt` validates and returns the claims:

- the issuer check, as for ID tokens;
- `aud` contains the client id; a present `azp` equals it; a multi-valued
  `aud` carries that `azp`;
- `events` holds `http://schemas.openid.net/event/backchannel-logout`;
- `typ` is `logout+jwt`, `JWT`, `Logout` or absent by default; the types of
  other tokens the key signs (`dpop+jwt`, `at+jwt`) are refused.
  `OAuthProviderBuilder::with_required_logout_typ` accepts only `logout+jwt`;
- at most eight kilobytes (against oversized-token denial of service), `iat`
  within five minutes, sixty seconds of clock skew. The JWT verifier's
  tolerance may be at most `MAX_LEEWAY` (300 s), in whole seconds; a larger or
  fractional setting is refused before any token is read.

A token with a `sid` ends the one session the `sid` maps to and, when it names
the `sub` as well, older logins of that `sid`, whose own mapping expired or was
dropped for room; the subject's other sessions end only when there is no `sid`
or it maps to nothing. Tenants
that share an issuer share its sessions: when the `sid` maps to a login of
another tenant, that login stays, and of the subject's sessions in the tenant
whose provider signed the token those end whose login carried the `sid`, or
carried none that is on record.
Providers that share an issuer are told apart by the client id in `aud`. The
`jti` replay log is bounded per issuer: when an issuer's share is full of live
entries, its tokens are answered 503 (retry later), nothing is evicted, and
other issuers are still served.

The sid store keeps the key the login registered, and finds the session by it
for its whole life: after a step-up, `rotate_session` or `regenerate`, the
registry returns the current key (`SessionRevoker::current_key`) and ends that
session. So a logout by `sid` or `sub`, back-channel or front-channel, ends a
rotated session. A back-channel logout that arrives between a login's callback
and its completion refuses the completion: send the user to the provider again.
A logout for a session already ended ends nothing: no `SessionInvalidated` row,
and the token counts as unmatched (`back_channel_logout_unmatched`). A session a
logout ended, by its `sid` or by its `sub`, leaves its subject's record, and the
`sid` stays on record until it ages out.

### RP-Initiated Logout

RP-Initiated Logout ends the user's IdP session as well as yours.
`OAuthProvider::build_end_session_url` builds the end-session URL from the ID
token hint (the user's last ID token), an optional `post_logout_redirect_uri`
and an optional state.

The `post_logout_redirect_uri` must be on the exact-match allowlist set with
`with_allowed_post_logout_redirect_uris`, against open redirects after logout.
A redirect not on the list is dropped from the URL, and so is every redirect
while the list is empty (the default).

## Threat model

| Attack | Defence |
|---|---|
| CSRF on the callback | The state binds the callback to the session that began the login. A callback with a mismatched state is refused without ending the ceremony, so it cannot cancel a login in progress either |
| ID token replay | The nonce binds the token to the session's login attempt |
| ID token forgery | Signature validation against the JWKS |
| Audience confusion | The audience check (no audience but the client) and the `azp` check |
| Authorization code interception | PKCE: the code is useless without the verifier |
| Open redirect on logout | The `allowed_post_logout_redirect_uris` allowlist |

Not covered: real-time phishing of the IdP's own login page (FIDO2 defends
against that), and a compromised IdP, which issues valid tokens. Monitor
which IdPs you accept, and rotate the client secret after an IdP breach.

## Troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| Callback returns `OAuthError::Expired` | The user took longer than the ceremony timeout at the IdP. It defaults to ten minutes and is capped there (the code lifetime RFC 6749 section 4.1.2 recommends); `with_ceremony_timeout` can only shorten it | Start the login again |
| `OAuthError::NoFlow` | The session holds no ceremony: the callback came without the session the login began in, or the ceremony was used | Check cookies across the redirect |
| `OAuthError::CeremonyTooLarge` from a begin | The ceremony does not fit the session's custom data | Keep less in custom data, or raise `max_custom_bytes` |
| `OAuthError::CsrfMismatch` | The callback's `state`, route or `iss` does not match: a forged callback, one on another provider's redirect URI, or an earlier login's callback after a second began. A mismatched `state` leaves the ceremony; a refused route or `iss` ends it | Start the login again |
| `OAuthError::ParInFlight` from a FAPI begin | An earlier begin in the session pushed a request whose single-use window (the ceremony timeout, at most ten minutes) is open: a double start, or two begins from a front end | Wait for the window, or finish the earlier login |
| Token exchange answers invalid client | Client id or secret does not match the IdP's registration; often public at the IdP and confidential in axess, or the reverse | Check the IdP's client registration |
| ID token audience mismatch | `aud` names another client beside this one, or `azp` names another | Configure the IdP to issue this client's ID tokens for it alone; the checks have no bypass |
| Userinfo answers 401 after a good exchange | The access token lacks the scopes userinfo needs | Add them (typically `profile` and `email`) to `scopes` |

## Pinning the token algorithms

A `JwsPolicy` (`axess::federation::oauth::JwsPolicy`; `JwsPolicyError` for one
that cannot be built) names the algorithms a token may use and the smallest
RSA key. The default, `JwsPolicy::default()`, is `RS256`, `RS384`, `RS512`,
`PS256`, `PS384`, `PS512`, `ES256` and `ES384`, with RSA keys of at least 2048
bits.

- A logout token or JARM response is accepted when its algorithm is in the
  policy.
- An ID token is accepted when its algorithm is in the policy and in the
  IdP's `id_token_signing_alg_values_supported`. The advertised list narrows
  the policy, never widens it: an IdP that advertises `EdDSA` gets no `EdDSA`
  ID token accepted by a policy without it. `build` refuses a policy that
  shares no algorithm with the list, naming both.
- An RSA key below the policy's floor verifies none of the three: it is left
  out of the ID-token key set and refused for the other two.

The ID-token verifier reads no RSA key over 4096 bits (rsa 0.9, under
`openidconnect`); logout tokens and JARM responses read RSA keys up to 8192
bits (`axess_factors::jwt::policy::MAX_RSA_BITS`), the highest floor a policy
takes. A provider key over 4096 bits is left out of the ID-token key set with
a warning naming its `kid` and size. `build` refuses with `OAuthError::Config`
a policy whose RSA floor is above 4096 bits while an advertised RSA algorithm
remains for ID tokens, since no such token could verify:
`JwsPolicy::cnsa_transition().with_min_rsa_bits(7680)` builds only for an IdP
that advertises `ES384` and none of the policy's RSA algorithms for ID tokens.
For an IdP that signs ID tokens with RSA, keep the floor at 4096 or below.

OpenID Connect Core 3.1.3.7 asks for the algorithm the client registered
(`id_token_signed_response_alg`, `RS256` unless registered otherwise). Pin it
with `OAuthProviderBuilder::with_id_token_policy(JwsPolicy::new([Algorithm::RS256])?)`,
and every other algorithm is refused for all three kinds of token. The same
call names `EdDSA` for an Ed25519 IdP, or `JwsPolicy::cnsa_transition()` for
one moving to the CNSA suite. Under `with_fapi` the provider accepts what the
pin and the profile both hold; `build` refuses a pin the profile shares
nothing with. [Conformance](conformance.md) shows why: the suite signs a
logout token with a second algorithm under a published key and expects a 400.

No policy holds `HS256`, `HS384` or `HS512`, so an ID token signed with the
client secret (OpenID Connect Core 1.0 section 10.1) is refused, and `build`
refuses a provider whose IdP advertises only those. For such an IdP,
`OAuthProviderBuilder::with_client_secret_id_tokens()` adds the ones it
advertises, checked with the client secret; such a token shows only that its
signer holds the shared secret. Logout tokens and JARM responses still verify
under the policy alone. `build` refuses the call for a provider with no client
secret: under `with_fapi`, with a `private_key_jwt` signer, or with an empty
secret.

## Further reading

*FAPI 2.0* covers the financial-grade profile on top of this provider: PAR,
DPoP under the profile's rules (required, with the code bound too) and JARM.
*Workload identity overview* covers the inbound side, where your service is
the resource server that accepts federated workload tokens and resolves them
into a `Principal::Workload`. *Local IdP* covers the in-process issuer
(`LocalIdp`) and its test fixture (`LocalIdpFixture`).
