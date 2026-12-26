# FAPI 2.0

FAPI 2.0 is the OpenID Foundation's security profile for regulated financial
APIs, on top of OAuth 2.0 and OIDC. Over baseline OAuth it requires Pushed
Authorization Requests (PAR) and sender-constrained tokens (DPoP or mTLS),
offers signed authorization responses (JARM), and bounds ID token lifetimes.

> **Scope.** Axess is the relying party. `OAuthProviderBuilder::with_fapi`
> switches the profile on for a provider: the token request is
> sender-constrained (a DPoP proof, or a client certificate), the client
> authenticates by `private_key_jwt` or mTLS and never by a secret, the ID
> token is held to the profile's lifetime, `nbf` and algorithm rules, and the
> authorization response can be required to arrive as a signed JWT (JARM).

The `oauth` feature carries the client side of the profile and the
resource-server side of DPoP, `axess::federation::oauth::verify_dpop_proof`;
`fapi` is an alias for it.
*OAuth 2.0 and OIDC* covers what stays the same under FAPI; this chapter
covers what changes.

## Whether FAPI applies to you

### Axess is the relying party, not the OpenID Provider

A FAPI deployment has two parties. The **OpenID Provider** (OP, or IdP) owns
user identity, runs the login UI and issues tokens; in open banking it is
typically the bank's SSO or a hosted Keycloak, Ory Hydra or Curity. The
**relying party** (RP) delegates identity to the OP, accepts its tokens and
runs a session on top. Axess is the RP. PAR, DPoP, JARM and RP-Initiated
Logout are RP-side protocols for talking to an external OP.

Axess does not implement a FAPI OP; point it at one. The
[`examples/fapi/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/fapi)
crate ships a Keycloak realm in a podman container as a local OP; in
production the issuer URL points at your organisation's OP. The `local-idp`
feature issues workload-identity tokens for service-to-service flows, not
user logins; see *Local IdP*.

### What FAPI changes

#### PAR: parameters off the redirect URL

Pushed Authorization Requests ([RFC 9126]) POST the authorization
parameters to the IdP, which returns an opaque `request_uri`. The authorize
URL carries only the client id and that reference, so the parameters never
reach browser history or a referer header, and the user cannot alter them.

#### DPoP: tokens bound to a key

DPoP ([RFC 9449]) binds the access token to a key pair the client holds.
Every request carries a JWT signed with that key, and the resource server
checks that the token was issued for that key's thumbprint. A token lifted
from logs, a misconfigured proxy or a debugging surface is useless without
the private key, which never leaves the client.

DPoP is not FAPI-only: outside the profile a provider binds its tokens to a
DPoP key whenever the IdP advertises DPoP (see
[OAuth 2.0 and OIDC](oauth.md#binding-tokens-to-a-key-dpop)). FAPI makes the
binding unconditional: it is on whether or not the IdP advertises DPoP, the
code is bound too through PAR, and it cannot be switched off. Under the
profile the client signs proofs `ES256` with a P-256 key, even where the
server also lists `ES384`; outside it, the client signs `ES384` wherever the
server lists it.

#### DPoP algorithms

Both halves sign and verify ECDSA over a NIST curve only. A proof is signed
with its key's curve: `ES256` for a P-256 `DpopKey`, `ES384` for P-384. The
resource-server half, `verify_dpop_proof`, accepts the algorithms named in
`DpopVerifyRequest::algorithms`: `ES256` alone by default, `ES384` as well or
alone when the server names it. The key's curve must match the proof's `alg`.
RFC 9449 leaves the accepted set to the server; `ES256` is in every set FAPI
2.0 allows, and P-384 is the curve CNSA 2.0 names. A proof carries a key the
sender chooses, so the verifier reads EC keys on these two curves only, never
an RSA modulus or another curve. A resource server that challenges with
`WWW-Authenticate: DPoP` sends its set as `algs`, spelled by
`DpopAlgorithms::challenge_algs` (`algs="ES256"` at the default).

#### DPoP replay

A proof's `jti` is recorded so the proof is not accepted twice:

- `verify_dpop_proof` records it in a `DpopJtiCache`, which is synchronous and
  so lives in the process (`MemoryJtiCache`). Behind a load balancer each node
  keeps its own, and a proof accepted on one node is accepted once more on
  every other.
- A fleet calls `verify_dpop_proof_with_store`, which runs the same checks
  and records the `jti` in a `JtiReplayStore` every node reaches, such as
  `ValkeyJtiReplayStore`. A store that cannot answer refuses the proof.

The `jti` is recorded with `axess.dpop:<key thumbprint>:` as its sender, so
one client's `jti` never refuses another's, and other verifiers sharing the
store stay apart. The key is the one the proof carries, which the client may
change with every proof, and the `jti` is recorded before the application
compares the key with the token's `cnf.jkt`. A store that bounds each sender's
share (`MemoryJtiReplayStore`) therefore bounds one key, not one client: a
client that signs each proof with a new key is held only by the store's
capacity. `MemoryJtiCache` used as a `JtiReplayStore` reports a full cache as a
store that cannot answer, not as a replay.

The Valkey server must run `maxmemory-policy noeviction`: under any other
policy it may drop a live record under memory pressure, and a dropped record
is a proof accepted twice. `ValkeyJtiReplayStore::new` asks the server when
built and refuses any other policy, or a server that does not report one; on
a cluster it asks every node. `ValkeyJtiReplayStore::assuming_noeviction`
does not ask, for a managed server that does not answer `CONFIG GET`; the
operator must confirm the policy.

#### JARM: signed authorization responses

The IdP returns the authorization response as a signed JWT instead of query
parameters, so it cannot be altered after issuance. JARM is optional in FAPI
2.0.

#### Short ID token windows

Axess refuses an ID token whose `exp` is more than five minutes after its
`iat` (the default of `max_id_token_lifetime`), which narrows replay of stale
tokens. It also refuses one whose `nbf` is more than 60 seconds in the future,
the rule FAPI 2.0 (section 5.3.2.1) sets for every JWT. `nbf` is optional in an
ID token; Keycloak issues none.

[RFC 9126]: https://www.rfc-editor.org/rfc/rfc9126
[RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449

### When to use FAPI

Use FAPI when a regulator or a partner requires it, as in open banking: an
account-information service provider needs it; a SaaS that takes card
payments through a processor does not. It costs real operational work: every
client manages DPoP keys, every authorize call goes through PAR, and every IdP
must offer a PAR endpoint. Without that requirement, the baseline OAuth
chapter covers what you need.

## The mechanisms

### Configuration

`FapiConfig` describes the profile, and `OAuthProviderBuilder::with_fapi`
attaches it to the builder `discover` returns; it is the only way to turn the
profile on. `build` returns a provider that keeps all of it, or an
`OAuthError::Config` naming what is missing, whatever order the settings were
applied in.

```rust
use axess::federation::oauth::{FapiConfig, SenderConstraint};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess::federation::oauth::{Algorithm, ClientAssertionSigner, OAuthProvider};
# use axess_check_book::setup::oauth::{CLIENT_ID, CLIENT_KEY, Idp};
# let builder = Idp::start().await?.discover("bank").await?;
# let signer = ClientAssertionSigner::from_pem(CLIENT_ID, CLIENT_KEY, Algorithm::ES256)?;
let provider = builder
    .with_private_key_jwt(signer) // the client's authentication, below
    .with_par_endpoint("https://idp.example.com/par") // if discovery did not find it
    .with_fapi(FapiConfig {
        sender_constraint: SenderConstraint::DPoP,
        require_jarm: true,
        ..FapiConfig::default()
    })
    .build()?;
assert!(provider.binds_to_dpop());
# Ok(())
# }
```

* `sender_constraint` chooses DPoP or mTLS, below.
* `require_jarm` makes the authorization request ask for `response_mode=jwt`
  and the callback finish through `finish_oauth_login_jarm`, below. A plain
  `finish_oauth_login` for such a provider is refused and ends the ceremony.
* `max_id_token_lifetime`, a `Duration`, bounds the ID token's `exp - iat`
  (300 s by default, compared in whole seconds). An `nbf`, when present, must
  not be more than 60 seconds in the future.
* `jws_policy`, a `JwsPolicy` (`axess::federation::oauth::JwsPolicy`), holds
  the algorithms and the smallest RSA key for every signature the profile
  covers: the ID token, the back-channel logout token, the JARM response and
  the client assertion.
  - The default, `JwsPolicy::fapi2()`, is `PS256`, `ES256` and `EdDSA` with
    RSA keys of at least 2048 bits; `JwsPolicy::fapi2().with_min_rsa_bits(3072)?`
    raises the floor for all four. The profile does not accept `RS256`.
  - `with_id_token_policy(JwsPolicy::new([Algorithm::PS256])?)` pins the
    IdP's tokens (ID token, logout token, JARM response) to the algorithms
    both policies hold; the client assertion stays under `jws_policy`.
    `build` refuses a pin that shares no algorithm with the profile.
  - Narrowing `jws_policy` itself, as
    `JwsPolicy::fapi2().restrict_to([Algorithm::PS256])?`, narrows the client
    assertion too, and `build` then refuses a signer under `ES256`.
  - An ID token verifies under the policy's algorithms that the IdP lists in
    `id_token_signing_alg_values_supported`; `build` refuses a policy that
    shares none with them.
* A PAR endpoint is required. `begin_oauth_login` then pushes the
  authorization request there.
* The client authenticates by `private_key_jwt` or mTLS, never by a
  client secret, below.

### Client authentication

FAPI 2.0 (Security Profile section 5.3.1.1) allows two client authentication
methods: `private_key_jwt` (RFC 7523) and mTLS (`tls_client_auth` or
`self_signed_tls_client_auth`, RFC 8705). A shared secret is not one of them.
`build` refuses a provider that holds neither a `private_key_jwt` signer nor
an mTLS sender constraint, with an `OAuthError::Config` naming both, and drops
any secret the provider was discovered with. No request a FAPI provider makes
(PAR, code exchange, refresh, `client_credentials`, the device grant,
revocation, userinfo) carries a secret.

**`private_key_jwt`.** Give the provider its signer: discover with
`discover_with_private_key_jwt`, or call `with_private_key_jwt` on the builder
`discover` returns, before or after `with_fapi`. Each request carries a fresh
`client_assertion` with the issuer as audience (section 5.3.2.1), unless
`ClientAssertionSigner::with_audience` sets another. Sign with an algorithm of
`jws_policy` (`PS256`, `ES256` or `EdDSA` by default) and, for `PS256`, an RSA
key at or above its floor: `build` refuses a signer under `RS256` or `ES384`,
or with a smaller key. A key read by `ClientAssertionSigner::from_pem` is
measured exactly; one given as an `EncodingKey`, in whole bytes. The
[OAuth chapter](oauth.md) covers the signer, its key formats and the `kid` and
thumbprint headers.

```rust,no_run
use axess::federation::oauth::{
    Algorithm, ClientAssertionSigner, FapiConfig, OAuthProviderConfig,
};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (client_id, issuer) = ("example-api", "https://idp.example.com");
let private_key_pem = std::fs::read_to_string("client-key.pem")?;
let signer = ClientAssertionSigner::from_pem(client_id, &private_key_pem, Algorithm::ES256)?
    .with_key_id("2026-11");
let provider = OAuthProviderConfig::discover_with_private_key_jwt(
    "bank", issuer, signer, "https://app.example.com/auth/callback",
)
.await?
.with_fapi(FapiConfig::default()) // DPoP-bound tokens, assertion-authenticated client
.build()?;
# Ok(())
# }
```

**mTLS.** Choose `SenderConstraint::Mtls` with the certificate and key paths.
The certificate authenticates the client and binds its tokens, so no signer is
needed: requests carry `client_id`, and the handshake carries the proof. A
signer added as well authenticates by assertion over the same connection.

The order of the builder calls never matters: nothing brings a secret back
under the profile.

### Sender-constrained token requests

**DPoP.** The profile turns on the provider's one DPoP switch, the same one
discovery turns on for an IdP that advertises DPoP, so what follows is also
what a provider outside the profile does when it binds its tokens. Under the
profile it is on whatever discovery says, and `build` refuses
`without_dpop()`.

For each login the service makes a `DpopKey` from its `SecureRng`. The token
request carries a `DPoP` header: a proof with `htm` POST, `htu` the token
endpoint, a fresh `jti` and `iat` from the provider's clock. When the server
answers `use_dpop_nonce` with a `DPoP-Nonce` header, the request is sent once
more with a proof that echoes the nonce. The response must say `token_type`
`DPoP`; a `Bearer` answer is refused, and so is a JWT access token whose
`cnf.jkt` is not the key's thumbprint. The key comes back as
`OAuthClaims::dpop_key`.

Refresh and userinfo calls are bound to the same key:
`refresh_oauth_token` and `fetch_userinfo` take it as `dpop_key`, sign their
requests with it, and send the access token under the `DPoP` authorization
scheme with a proof that carries the token's hash. A provider configured for
DPoP refuses them when no key is given (`OAuthError::DpopKeyRequired`), since
they would send the token unbound.

The key is the caller's to keep: axess does not store it. Store
`DpopKey::to_bytes` beside the refresh token and restore it with
`DpopKey::from_bytes` in the process that refreshes; see
[DPoP key management](#dpop-key-management).

**mTLS.** `build` loads the certificate and key (PEM) from the configured
paths into the HTTP client every request uses, so a TLS server that asks for
a client certificate gets one. The client authenticates with the certificate
(`tls_client_auth`) and sends no client secret. When the discovery document
has `mtls_endpoint_aliases`, the token, userinfo, revocation, PAR and device
authorization requests go to those aliases, including an endpoint set with
`with_par_endpoint`, `with_revocation_endpoint` or
`with_device_authorization_endpoint`. Missing or unreadable files, a bad PEM, or an
alias that is not an HTTPS URL fail `build`, not the first login. The tokens
are certificate-bound but say `Bearer`, as RFC 8705 has it. Under mTLS, DPoP
is off even where the IdP advertises it, and `build` refuses `with_dpop()`:
the certificate is the binding.

### JARM

With `require_jarm` the authorization response is a signed JWT in the
callback's `response` parameter. Finish the login with
`finish_oauth_login_jarm(route, response, &session)`, where `route` is the
`OAuthCallbackRoute` the callback arrived on. The JWT is verified against the
provider's key set with the profile's algorithms (never `none`, never
symmetric): `iss` must be the provider's issuer, `aud` this client, and `exp`
is required and enforced. A stale key set is refreshed once. The `code`,
`state` and `iss` inside then pass the same checks as in
`finish_oauth_login`, the route included and `iss` required. A response
carrying `error` ends the ceremony.

### The PAR flow

Under FAPI, a federated login starts through PAR:

```rust
use axess::federation::oauth::OAuthLoginOptions;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess_check_book::setup::oauth::{AppState, Idp};
# let (idp, session) = (Idp::start().await?, axess::testing::test_session());
# let service = AppState::with_provider(idp.fapi_provider().await?).authn;
let (auth_url, _) = service
    .begin_oauth_login("bank", &OAuthLoginOptions::default(), &session)
    .await?;
// auth_url looks like:
//   https://idp.example.com/authorize?client_id=...&request_uri=urn:ietf:params:oauth:request_uri:...
let names: Vec<_> = auth_url.query_pairs().map(|(name, _)| name).collect();
assert_eq!(names, ["client_id", "request_uri"]);
# Ok(())
# }
```

`begin_oauth_login` POSTs the authorization parameters (client id, redirect
URI, scopes, PKCE challenge, CSRF state, nonce) to the IdP's PAR endpoint,
receives the `request_uri` and its `expires_in`, and builds the short
authorize URL the user is redirected to.

With DPoP, the login's key is made when the login begins. The pushed request
names it in `dpop_jkt` and carries a proof signed by it (RFC 9449 sections 10
and 10.1), so the authorization server binds the code to the key before the
token request presents it. A PAR endpoint that answers `use_dpop_nonce` is
retried once with its nonce. The key travels in the session's ceremony state,
beside the PKCE verifier; the token request at `finish_oauth_login` presents
it, and `OAuthClaims::dpop_key` returns it. On the trait,
`build_auth_url_par` and `push_authorization_request` take the signer in their
`dpop` argument; without one they push no `dpop_jkt` and no proof, which the
RFC allows since the token request binds the code.

The PAR exchange is server-to-server and authenticated like every request of
a FAPI provider: by a `private_key_jwt` assertion (audience the issuer) or the
mTLS client certificate.

Without JARM, the callback is the baseline one: the IdP redirects back with a
code, and you call `finish_oauth_login` with the callback route, the code, the
state and the `iss` parameter when present; axess exchanges the code and
validates the ID token. With `require_jarm` that call is refused; use
`finish_oauth_login_jarm` (see JARM above).

### DPoP key management

DPoP binds each access token to a public key the client controls (`cnf.jkt`
in the token). RFC 9449 requires every proof presented with that token to be
signed by that key.

`DpopKey` is that key. A login against a DPoP provider makes it and returns it
in `OAuthClaims::dpop_key`. Keep it as long as the token lives (`to_bytes`
exports it with its curve for storage beside the token; `from_bytes` restores
it), and pass it to every proof and to the refresh and userinfo calls.

- `ScopedOAuth::new_dpop_key` makes a key from the service's `SecureRng`, on
  the curve the provider signs with (`OAuthProvider::dpop_algorithm`): `ES256`
  under the profile; outside it, `ES384` when the IdP lists it.
- Under the profile with DPoP, every call that would sign a proof refuses a
  key not on P-256 with `OAuthError::DpopKeyAlgorithm` before sending
  anything. A session whose key was made on P-384 before the profile was
  switched on signs in again.
- `thumbprint` returns the RFC 7638 thumbprint, the `jkt` the token is bound
  to. `Debug` prints the algorithm and thumbprint only, never the scalar.

`ScopedOAuth::generate_dpop_proof` builds a proof with the key. It draws the
`jti` from the service's `SecureRng` and stamps `iat` from the service's
`Clock`, so a seeded RNG and a mock clock reproduce the proof exactly. The
trait method it calls, `OAuthProvider::generate_dpop_proof`, takes the key,
`iat` and `jti_bytes` as arguments and reads no clock or random source.

```rust
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess::authn::{AuditContext, RequestAudit};
# use axess_check_book::setup::oauth::{AppState, Idp};
# let (idp, session) = (Idp::start().await?, axess::testing::test_session());
# let state = AppState::with_provider(idp.fapi_provider().await?);
# let claims = state.sign_in(&idp, "bank", None, &session).await?;
# let access_token = claims.access_token.ok_or("an access token")?;
# let authn = state.authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
# let http_client = reqwest::Client::new();
# let data = format!("{}/data", idp.issuer());
// Kept for the token's life: a DPoP login returns its key.
let key = claims.dpop_key.ok_or("no key: the provider does not bind tokens")?;

// `data` is the target, such as `https://resource.example.com/data`.
let proof = authn
    .oauth_for_session(&session)                       // the provider the login used
    .await
    .generate_dpop_proof(
        "bank",                                        // provider name
        &key,                                          // the token's key
        "GET",                                         // HTTP method
        &data,                                         // target URL
        Some(&access_token),                           // bind to this access token
    )
    .await?;

let response = http_client
    .get(&data)
    .header("Authorization", format!("DPoP {}", &*access_token))
    .header("DPoP", &proof.proof_jwt)
    .send()
    .await?;
assert!(response.status().is_success());
# Ok(())
# }
```

The proof JWT holds the HTTP method, the target URL, a unique `jti`, an `iat`,
the access token's hash (`ath`) when one is passed, and the public key in its
header. With `verify_dpop_proof` the resource server checks the method and URL
against the request, `iat` against its clock, `jti` against a replay cache and
`ath` against the access token. The application then compares the key's
thumbprint, returned as `DpopVerified::thumbprint`, with the access token's
`cnf.jkt` claim.

A key per session limits a compromise to one session; a key per application
instance is easier to manage but binds every token to one key. Guard the
exported scalar as you guard the refresh token.

### Token revocation

FAPI 2.0 expects compromised tokens to be revocable at the IdP's revocation
endpoint (RFC 7009). Call it at logout, when a session is ended by an
administrator, or when token theft is detected, through
`ScopedOAuth::revoke_oauth_token`. It calls `OAuthProvider::revoke_token` and
writes the audit rows of a revocation
([Audit rows of these calls](oauth.md#audit-rows-of-these-calls)):

```rust
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess::authn::{AuditContext, RequestAudit};
# use axess_check_book::setup::oauth::{AppState, Idp};
# let (idp, session) = (Idp::start().await?, axess::testing::test_session());
# let state = AppState::with_provider(idp.fapi_provider().await?);
# let claims = state.sign_in(&idp, "bank", None, &session).await?;
# let access_token = claims.access_token.ok_or("an access token")?;
# let refresh_token = claims.refresh_token.ok_or("a refresh token")?;
# let key = claims.dpop_key.ok_or("a key")?;
# let authn = state.authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
let provider = authn.oauth_for_session(&session).await;
provider.revoke_oauth_token("bank", &refresh_token, Some("refresh_token"), Some(&key)).await?;
provider.revoke_oauth_token("bank", &access_token, Some("access_token"), Some(&key)).await?;
# assert_eq!(idp.revoked(), ["refresh-1", "access-1"]);
# Ok(())
# }
```

The hint is the RFC 7009 string, passed through as is, because an IdP may
accept hints the RFC does not list; `None` makes the IdP search both token
types. A provider with no revocation endpoint returns `OAuthError::Config`
instead of succeeding silently. The IdP answers 200 whether or not the token
existed.

Revoke the refresh token above all. The access token is short-lived and
expires on its own; an unrevoked refresh token keeps minting new access
tokens.

## Testing FAPI flows

**Unit and integration tests.** Pair the FAPI feature with `local-idp` and
`testing`. `LocalIdpFixture` mints tokens in process and exposes a `JwkSet`
handle for a `JwtVerifier`. It is not an HTTP service and has no PAR or
discovery endpoint; for a real PAR exchange, use Keycloak or another OP. Write
tests against an `OAuthProvider` trait object, run them over the fixture and a
live OP in CI. *Local IdP* covers the fixture.

**End-to-end walkthrough.** [`examples/fapi/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/fapi)
ships a Keycloak realm under `examples/fapi/keycloak/`. `podman compose up -d`
starts Keycloak with PAR and PKCE S256 required, DPoP-bound tokens, ID tokens
signed `ES256` (Keycloak's default `RS256` is outside the profile), the
`axess-fapi-client` client registered for `private_key_jwt` with a development
key, and a seeded user (`alice`/`alice`). The example's
`OAuthProviderConfig::discover_with_private_key_jwt(...)` call reads the
issuer from environment variables and signs with that development key unless
`FAPI_PRIVATE_KEY_FILE` names another; pointed elsewhere, the same code talks
to a production IdP. `docker compose` works in place of `podman compose`.

**Certification.** The OpenID Foundation's hosted conformance suite at
<https://www.certification.openid.net/> acts as a scripted OP and drives an RP
through the FAPI 2.0 test matrix, adversarial cases included (missing PAR, bad
DPoP, replay, wrong audience). Point it at the example's `/auth/callback`.

## Threat model

FAPI 2.0 closes what baseline OAuth leaves open in regulated settings:

- parameter tampering: PAR moves the parameters off the URL;
- bearer-token theft: DPoP or mTLS binds tokens to a key the attacker lacks;
- replay of stale ID tokens: the lifetime bound shrinks the window to minutes.

It does not help against a compromised IdP, which issues valid tokens
regardless, or a compromised client device, which exposes the DPoP private
key with everything else.

## Troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| `build` fails with "FAPI 2.0 does not allow a client secret" | The provider has no `private_key_jwt` signer and no mTLS constraint | Call `with_private_key_jwt` (or discover with `discover_with_private_key_jwt`), or choose `SenderConstraint::Mtls` |
| PAR fails with `invalid_client` | Client authentication does not match the IdP's registration: method (`private_key_jwt` or `tls_client_auth`), public key or certificate, `kid`, or assertion audience | Fix the registration; for an IdP that accepts only the token endpoint as audience, use `ClientAssertionSigner::with_audience` |
| DPoP verification fails at the resource server | Clock skew: the proof's `iat` is checked within `DpopVerifyRequest::max_iat_skew` (a `std::time::Duration`, no default, at most `MAX_IAT_SKEW`, one day) | Synchronise both sides against the same NTP source; RFC 9449 suggests a few seconds, 60 is a typical upper bound |
| JARM verification fails | The IdP signs JARM with a key other than the ID-token key, and the discovery document omits it | Inspect the discovery document and the IdP's JWKS |

## Further reading

*OAuth 2.0 and OIDC* covers the base machinery this chapter extends.
*Workload identity overview* covers the resource-server side, where axess
verifies tokens. *Local IdP* covers the test fixture.
