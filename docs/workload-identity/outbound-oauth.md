# Outbound: OAuth

Your application authenticates as a workload to a downstream
OAuth-protected service. The application is the OAuth client and the
downstream the resource server; the credential is an access token from
an OAuth client flow (client credentials, token exchange, or refresh of
a stored token). *Inbound: federation* covers the opposite direction.

The feature flag is `outbound-oauth` (off by default).

## When to use it

**A service-to-service call** between two services your
deployment owns, where the receiving service authenticates
inbound OAuth (typically through the generic `WorkloadResolver`
from *Inbound: federation*). The application fetches a token through the client-credentials
grant and sends it on the request; the receiving service validates it.

**A call to a SaaS service** that requires OAuth (Slack,
Stripe, Twilio, an enterprise CRM). The application is registered
as an OAuth client at the SaaS, holds a client id and secret, and
fetches tokens to call the SaaS's API.

**A call on a user's behalf** to a downstream service,
where the credential is a token exchanged from the user's session
or from a stored refresh token. This is the OBO case, covered in
*Delegated and OBO access*; the outbound-oauth machinery in this
chapter is what `delegated-stored` and `delegated-exchange` build
on.

## Configuration

`OutboundOAuthClient` fetches tokens through the client-credentials
grant. Its HTTP client runs on the rustls crypto provider the process
installed: call `axess::tls::install_default_provider()` at start and stop
when it returns `OtherProviderInstalled` (see
[Security posture](../production/security-posture.md#tls-crypto-provider)).
With none installed, the constructor returns `ClientBuild` naming the
missing provider.
The configuration:

```rust
use axess::authn::ZeroizedString;
use axess::workload::outbound::oauth_client::{
    ClientAuthMethod, OutboundOAuthClient,
};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
# axess::tls::install_default_provider()?;
# let secret = "example-secret";
let client = OutboundOAuthClient::new(
    "https://idp.example.com/oauth/token".parse()?,
    ClientAuthMethod::ClientSecretBasic {
        client_id: "billing-api-prod".into(),
        client_secret: ZeroizedString::new(secret),
    },
)?
.with_scopes(["https://api.downstream.example/.default"]);
# drop(client);
# Ok(())
# }
```

`new` returns an error for a token URL that is not HTTPS, since the
request carries the client secret. The default HTTP client is built by an
`EgressPolicy`: it follows no redirects and has connect and request
timeouts. `new` uses `EgressPolicy::screened()`: the token URL may not be a
reserved address (`localhost` included), and the token request follows no
proxy from the environment and connects to no reserved address.
`new_screened(url, method, policy)` names another policy:
`EgressPolicy::unscreened()` for a token endpoint on the deployment's own
network, `EgressPolicy::screened_allowing_loopback_http()` for a mock on
loopback in tests. Plain HTTP is accepted only under these two, and only
to a loopback host (`localhost`, or a loopback address such as
`127.0.0.1` or `[::1]`). `OutboundOAuthClient` accepts no HTTP client the caller built:
`with_client_settings` adds a `User-Agent`, a trusted root certificate, a
client certificate or timeouts to the client the policy builds, and
nothing it offers can undo the redirect rule, the proxy rule or the
connect-time screen. A token
fetch times out after `with_request_timeout` (30 seconds by default, two
minutes at most, a longer one held to two minutes), holds
no lock on the cache, and is shared between callers that arrive together.

The first argument is the OAuth server's token endpoint, as its
discovery document names it.

The client authenticates to that endpoint with a `ClientAuthMethod`:

```rust
# use axess::{authn::ZeroizedString, workload::outbound::oauth_client::ClientAssertionSigner};
pub enum ClientAuthMethod {
    ClientSecretBasic { client_id: String, client_secret: ZeroizedString },
    ClientSecretPost  { client_id: String, client_secret: ZeroizedString },
    PrivateKeyJwt(Box<ClientAssertionSigner>),
}
# axess_check_book::same_enum!(axess::workload::outbound::oauth_client::ClientAuthMethod => ClientAuthMethod {
#     ClientSecretBasic { client_id, client_secret },
#     ClientSecretPost { client_id, client_secret },
#     PrivateKeyJwt(signer),
# });
```

`ClientSecretBasic` puts `client_id` and `client_secret` in an
`Authorization: Basic` header, which is what most off-the-shelf IdPs
expect (Okta, Auth0, Entra). `ClientSecretPost` sends the same pair as
form fields, which some older IdPs require instead; check the IdP's
documentation. Both secrets are zeroized on drop.

`PrivateKeyJwt` (RFC 7523) is the method for a FAPI-grade
integration: axess signs a short-lived assertion with its
private key and the IdP validates it against the published JWKS, so
there is no shared secret to rotate. It takes the same
`ClientAssertionSigner` the user login uses, with its `kid`, `x5t` and
`x5t#S256` headers (Microsoft Entra finds a certificate credential by the
thumbprint). The assertion's `aud` is the token URL unless the signer sets
another with `with_audience`. Per RFC 7523 §3 it is a value the IdP recognises
as naming itself: usually the token endpoint URL, though some IdPs want their
`issuer` URL instead. It does not name the downstream API. The signer signs
one assertion when it is built, so a key that does not suit its algorithm
fails at startup rather than on the first call. `from_pem` also refuses an
RSA key under 2048 bits there; [Authenticating the
client](../factors/oauth.md#authenticating-the-client) gives what `new`
refuses on each backend.

```rust
use axess::workload::outbound::oauth_client::{
    Algorithm, ClientAssertionSigner, ClientAuthMethod, EgressPolicy, OAuthClientError,
    OutboundOAuthClient,
};

/// The client that signs with the EC key `private_key_pem`, under `egress`.
fn signing_client(
    token_url: &str,
    client_id: &str,
    private_key_pem: &str,
    egress: EgressPolicy,
) -> Result<OutboundOAuthClient, Box<dyn std::error::Error>> {
    let signer = ClientAssertionSigner::from_pem(client_id, private_key_pem, Algorithm::ES256)?
        .with_key_id("2026-10");
    let method = ClientAuthMethod::PrivateKeyJwt(Box::new(signer));
    let client = OutboundOAuthClient::new_screened(token_url.parse()?, method, egress)?;
    Ok(client.with_scopes(["https://api.downstream.example/.default"]))
}

# use axess_check_book::setup::workload::downstream::{Downstream, client_key};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# axess::tls::install_default_provider()?;
# let ((registered, key), (_, other_key)) = (client_key()?, client_key()?);
# let token_url = Downstream::start(Some(&registered)).await?.token_url;
// The token endpoint of this example is on loopback. In production the policy
// is `EgressPolicy::screened()`, the one of `OutboundOAuthClient::new`.
let egress = EgressPolicy::screened_allowing_loopback_http();
let client = signing_client(&token_url, "billing-api-prod", &key, egress.clone())?;
assert!(client.get_access_token().await.is_ok());

// A key the IdP does not hold for this client.
let client = signing_client(&token_url, "billing-api-prod", &other_key, egress)?;
let refused = client.get_access_token().await;
assert!(matches!(refused, Err(OAuthClientError::TokenEndpoint { status: 401, .. })));
# Ok(())
# }
```

`Algorithm` is the type of `jsonwebtoken` 12. For Microsoft Entra, sign with an RSA key and `Algorithm::PS256`, and name the certificate with
`with_x5t_s256(thumbprint)` in place of the key id.

An RSA key (`RS*`, `PS*`) signs on either backend, in the `jsonwebtoken`
crypto provider in place: in aws-lc-rs on `jwt-aws-lc`, where axess
installs that provider, and in rsa 0.10.0 where RustCrypto's is in place.

mTLS is not a variant here. Outbound client-certificate
authentication is a property of the connection rather than of the token
request; see *Outbound mTLS*.

The rest of the builder is small: `with_scopes` sets the requested
scopes, `with_refresh_threshold` moves the cache's refresh point
(default 30 seconds before expiry), `with_clock` and `with_rng`
substitute the ambient dependencies for deterministic tests, and
`with_client_settings` names a `User-Agent`, a private root, timeouts or
an outbound-mTLS certificate for the HTTP client.

Request the narrowest scopes that work; over-broad scopes leak
privilege if the token is compromised.

There is no audience parameter. The builder does not cover token endpoints that bind a token to a
specific resource through a non-standard `audience` form field (Auth0,
some Azure AD configurations); where the
IdP accepts a resource-shaped scope instead (`.default` for Entra, for
example), express it through `with_scopes`.

## Getting a token

`get_access_token` returns the current token as a `String`, fetching
one if the cache has nothing fresh:

```rust
use axess::workload::outbound::oauth_client::{OAuthClientError, OutboundOAuthClient};

/// The downstream's report. `api` is the base of its URLs.
async fn report(
    client: &OutboundOAuthClient,
    http: &reqwest::Client,
    api: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let token = client.get_access_token().await?;

    let response = http
        .get(format!("{api}/data"))
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?;
    Ok(response.text().await?)
}

# use axess::workload::outbound::oauth_client::{ClientAuthMethod, EgressPolicy};
# use axess_check_book::setup::workload::downstream::Downstream;
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# axess::tls::install_default_provider()?;
# let Downstream { token_url, api } = Downstream::start(None).await?;
# let http = reqwest::Client::new();
# let with_secret = |secret: &str| {
#     let (client_id, client_secret) = ("billing-api-prod".into(), secret.to_owned().into());
#     let method = ClientAuthMethod::ClientSecretBasic { client_id, client_secret };
#     let egress = EgressPolicy::screened_allowing_loopback_http();
#     let client = OutboundOAuthClient::new_screened(token_url.parse()?, method, egress)?;
#     let client = client.with_scopes(["https://api.downstream.example/.default"]);
#     Ok::<_, Box<dyn std::error::Error>>(client)
# };
let client = with_secret("example-secret")?;
assert_eq!(report(&client, &http, &api).await?, "the report");

// With a secret the IdP does not know there is no token to call with.
let refused = with_secret("another-secret")?.get_access_token().await;
assert!(matches!(refused, Err(OAuthClientError::TokenEndpoint { status: 401, .. })));
# Ok(())
# }
```

`with_secret` builds the client of *Configuration* for a token endpoint on
loopback.

`OutboundOAuthClient` always caches the token itself; there is no wrapper to
add. The first call
fetches and stores the response under a write lock, later calls inside
the validity window read it under a read lock, and the window ends
`refresh_threshold` before `expires_in` so a token does not expire
mid-flight. Call it per request rather than holding the returned
`String`; the client then handles the refresh.

A refresh that fails while the cached token is still unexpired is not
an error: the token is returned until it expires and each later call
tries the endpoint again, so a short outage at the IdP does not fail
every outbound call at once. Callers that waited for one fetch share
its outcome rather than fetching in turn.

`force_refresh` condemns the cached token and fetches its replacement.
Call it when the downstream rejects a token it accepted before, since the
IdP may have revoked it early. From that call on, no caller receives the
condemned token, either during the fetch or after a failed one. `force_refresh_of(&token)` condemns only the token the
401 was about, so a rejection reported after another caller already
replaced the token keeps the replacement instead of fetching again.

## Token exchange (RFC 8693)

The token-exchange flow is the alternative to client-credentials
when the outbound call is on behalf of an inbound principal
(human or workload). The application presents the inbound
credential to a token-exchange-capable IdP and receives a token
bound to the downstream audience.

```rust
use axess::authn::ZeroizedString;
use axess::delegated::exchange::{TokenExchangeClient, TokenExchangeRequest, token_types};

# use axess_check_book::setup::identity::delegated_obo::Downstream;
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# axess::tls::install_default_provider()?;
# let token_endpoint = Downstream::start().await?.token_endpoint.parse()?;
# let (client_secret, inbound_token) = ("example-secret", "session-credential");
let client = TokenExchangeClient::new(
    token_endpoint,
    "example-api",
    Some(ZeroizedString::new(client_secret)),
)?;

let token = client
    .exchange(
        &TokenExchangeRequest::new(inbound_token, token_types::ACCESS_TOKEN)
            .with_audience("https://api.example.org")
            .with_scopes(["read:data"]),
    )
    .await?;
# assert_eq!(&*token.access_token, "downstream-token");
# let foreign = TokenExchangeRequest::new("another-token", token_types::ACCESS_TOKEN)
#     .with_audience("https://api.example.org");
# assert!(client.exchange(&foreign).await.is_err());
# Ok(())
# }
```

For a subject token that is a JWT, such as an inbound workload token, the
type is `token_types::JWT`.

The client secret is optional. Pass `None` where the authorization
server authenticates axess through mTLS at the transport layer
instead, and name the certificate with
`with_client_settings(|settings| settings.client_certificate(chain, key))`,
the certificate chain (leaf first) and its key as rustls-pki-types values.

The exchange runs through the IdP's token endpoint with the
RFC 8693 parameters; the IdP validates the subject token,
applies whatever exchange policy it has, and returns a
`TokenExchangeResponse`. Its `access_token` is a `ZeroizedString`
rather than a `String`, so the in-memory copy zeroes on drop; deref it
where the HTTP client wants a `&str`. Most enterprise IdPs
support it (Azure AD, Okta, Auth0); *Delegated and OBO access* covers it
in detail.

## Sender-constrained tokens

*FAPI 2.0* covers DPoP and mTLS as ways to bind
an access token to a key the client controls. That machinery is
inbound: `SenderConstraint` is a field of `FapiConfig`, which applies
to an `OAuthProviderConfig` axess authenticates users against.

The outbound client does not generate DPoP proofs. Sender-constraining
an outbound call means one of two things instead. Either authenticate
to the token endpoint with `ClientAuthMethod::PrivateKeyJwt`, which
proves possession of a private key on every token request and removes
the shared secret a thief could replay; or present a client
certificate on the connection, which is *Outbound mTLS*, and ask the
IdP to bind the issued token to that certificate under RFC 8705.

Whether the second is available is the IdP's decision, not axess's:
the issuer records the binding in the token's `cnf` claim. Axess
presents the certificate; it does not verify that the issuer acted on
it.

## Threat model

The threats below concern your end of the call; a SaaS downstream and
its IdP are outside your control.

Against client credential theft: the credential lives in the
application's secrets store, so stealing it means compromising the
application. `PrivateKeyJwt` removes the shared secret.

Against access token theft in transit: TLS protects the wire.

Against access token theft at rest: tokens are short-lived
(typically minutes) and held in process memory. A long-lived
refresh token (in the stored OBO case) is what carries longer
exposure; the encrypted credential store decorator covers that.

Against scope creep: request the narrowest scopes you need, so a
compromised token can do little.

## Troubleshooting

If the token endpoint returns `invalid_client`, the client
credentials are not what the IdP expects. The most common cause
is using `ClientSecretBasic` against an endpoint that wants the
credentials as form fields (`ClientSecretPost`), or a shared secret
where the IdP expects `PrivateKeyJwt`.

If the token endpoint returns `invalid_scope`, the requested
scopes are not authorised for this client. Check the client's
registration at the IdP to see which scopes are permitted.

If the downstream returns 401 on every fresh token, from the first
call on, the audience does not match what the downstream expects. Some IdPs
default a client-credentials token's audience to the client id
rather than to a resource URL. The builder cannot override it, so fix it at
the IdP: register the downstream as a resource and request its scope
(`.../.default` and similar), or configure the default audience on the
client registration.

If a call fails on a token that worked moments earlier, the IdP
revoked it before its stated expiry. The cache has no way to learn
this, so call `force_refresh_of` with the rejected token on a 401 and
retry once before surfacing the error.

## Further reading

*OAuth 2.0 and OIDC* covers the inbound OAuth machinery and the
shared OIDC primitives. *FAPI 2.0* covers DPoP and the
sender-constrained-token pattern. *Delegated and OBO access*
covers the higher-level OBO machinery built on outbound OAuth. *Operations runbook* covers client-credential
rotation and the DPoP key lifecycle.
