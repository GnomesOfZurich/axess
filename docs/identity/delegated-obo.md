# Delegated and OBO access

On-behalf-of (OBO) access lets your application call a downstream service
as the user: read their inbox, post for them. axess supports two shapes in
the `delegated` module of `axess-core`.

The feature `delegated` turns on both shapes. The narrower features are
`delegated-stored`, `delegated-exchange`, and `delegated-stored-encrypted`
(which implies `delegated-stored`) for the encrypting store wrapper. All
are off by default.

## The two shapes

- **Stored OBO.** The user consents once through an OAuth flow. You store
  the refresh token, and each later call mints a fresh access token from
  it. Most "connect your account" flows work this way. Use it when you act
  while the user is away: a scheduled report, a background sync.
- **Token exchange (RFC 8693).** You present the user's session credential
  to a Security Token Service (STS) and receive a short-lived token for one
  downstream. Nothing is stored. Use it when you call only while the user
  is signed in and the downstream supports RFC 8693 (Google Cloud's STS,
  for one). Microsoft Entra ID's on-behalf-of flow uses the JWT bearer
  grant, which `TokenExchangeClient` does not send.

The shapes combine: token exchange for calls the user triggers, stored OBO
for background jobs. Turn on both features.

## The HTTP client

Both shapes send requests through a client on the rustls crypto provider
the process installed. Call `axess::tls::install_default_provider()` at
start and stop when it returns `OtherProviderInstalled` (see
[Security posture](../production/security-posture.md#tls-crypto-provider)).

- With no provider installed, building the client returns
  `DelegatedError::ClientBuild` naming the missing provider.
- `TokenExchangeClient::new` and `StoredDelegationSession::new` use the
  operating system's trust store and are refused the same way when it
  cannot be read or is empty (a container with no CA bundle). Their `new_with_trust_anchors`
  take the anchors instead
  ([Security posture](../production/security-posture.md#trust-anchors)),
  and `with_client_settings` keeps them when it rebuilds the client.

## Stored OBO

Stored OBO uses the `delegated-stored` feature: an OAuth grant, a
credential store, and a refresh path.

### The grant

The grant is an OAuth authorization code flow. Its scopes include the
downstream's (`https://mail.google.com/`, `channels:read`) and
`offline_access`, which asks for a refresh token.

- A `DelegatedProvider`'s authorization endpoint, token endpoint and
  `redirect_uri` must be HTTPS (or HTTP to a loopback host) with no
  userinfo. `begin_grant` and `complete_grant` refuse others with
  `DelegatedError::Transport`.
- `begin_grant` records the registration in the `GrantContext`
  (`registration`: the provider's name and a digest of its name, client
  id, both endpoints and `redirect_uri`). Persist it with the state and
  the verifier.
- `complete_grant` refuses any other registration, including one of the
  same name, with `DelegatedError::RegistrationMismatch` before any
  request. A code issued to one tenant's client is never posted to another
  token endpoint.
- The code exchange uses a client the library builds,
  `grant_client(|settings| settings)`, which follows no redirect.

### The credential store

`DelegatedCredentialStore` is keyed by `(tenant, user, provider)`:

```rust
# use axess::authn::{TenantId, UserId};
# use axess::delegated::stored::{CredentialSwap, StoredDelegation};
pub trait DelegatedCredentialStore: Send + Sync + 'static {
    fn load(
        &self,
        tenant: &TenantId,
        user: &UserId,
        provider: &str,
    ) -> impl Future<Output = Result<Option<StoredDelegation>, String>> + Send;

    fn save(
        &self,
        tenant: &TenantId,
        user: &UserId,
        credential: StoredDelegation,
    ) -> impl Future<Output = Result<(), String>> + Send;

    /// Replace the row only if it still equals `expected`, atomically.
    /// A store that cannot answers `Ok(CredentialSwap::Unsupported)`.
    fn save_if_unchanged(
        &self,
        tenant: &TenantId,
        user: &UserId,
        expected: &StoredDelegation,
        replacement: StoredDelegation,
    ) -> impl Future<Output = Result<CredentialSwap, String>> + Send;

    /// Whether a credential could be saved now. Provided: yes.
    fn can_save(&self) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    fn revoke(
        &self,
        tenant: &TenantId,
        user: &UserId,
        provider: &str,
    ) -> impl Future<Output = Result<(), String>> + Send;
}
# axess_check_book::same_credential_store!(DelegatedCredentialStore);
```

The credential it stores:

```rust
# use axess::Timestamp;
# use axess::authn::ZeroizedString;
# use axess::delegated::stored::GrantRegistration;
pub struct StoredDelegation {
    pub provider: String,
    pub registration: Option<GrantRegistration>,
    pub access_token: ZeroizedString,
    pub refresh_token: Option<ZeroizedString>,
    pub expires_at: Option<Timestamp>,
    pub scopes: Vec<String>,
    pub token_type: String,
}
# axess_check_book::same_struct!(axess::delegated::stored::StoredDelegation => StoredDelegation {
#     provider, registration, access_token, refresh_token, expires_at, scopes, token_type,
# });
```

- The futures are native `impl Future`. The error is a plain `String`, so
  any backend can report without converting into an axess type.
- One (tenant, user) pair holds independent credentials per provider
  (`"google"`, `"slack"`). `provider` is the `DelegatedProvider::name` of
  the grant.
- The name is only a label, so the credential also carries the
  `GrantRegistration` it was granted through, and every refresh keeps it.
  A store of your own persists it and returns it on `load`.
- `save` overwrites the whole credential. The first grant uses it.
- A refresh asks `can_save` before it sends the refresh token: a provider
  that rotates it spends it with its answer, and an answer that cannot be
  saved costs the user the connection. Override it when your store can know
  that a write would fail, and ask the inner store in one that wraps
  another. `EncryptedDelegatedCredentialStore` answers from its write key.
- `save_if_unchanged` has no default. A refresh writes through it, so a
  credential the user disconnected meanwhile is not written back, and a
  re-seal under a new key cannot overwrite a token another request
  rotated. In SQL it is one `UPDATE ... WHERE` on the columns of
  `expected`, answering `Saved` or `Changed`. A store that cannot compare
  answers `Ok(CredentialSwap::Unsupported)`; the refresh then falls back
  to `save` and logs a warning once, naming the store type.

**Encryption at rest is yours.** The token fields are `ZeroizedString`,
which zeroes the in-memory copy only; your `save` receives plaintext.
`MemoryDelegatedCredentialStore` holds plaintext and is for dev and tests.

`EncryptedDelegatedCredentialStore<S, K>` (feature
`delegated-stored-encrypted`) wraps any store `S` with a `KeyProvider`
`K`. It encrypts each token field with AES-256-GCM under a random 12-byte
nonce, and seals the registration into the associated data, so a row moved
under another registration's label does not open. The key provider keeps
earlier keys, so rows written before a key rotation still read.

### The refresh path

`StoredDelegationSession` wraps a store and a provider.
`get_access_token` returns the stored access token while it is fresh
against the configured skew, and otherwise refreshes, saves, and returns
the new one. Do not read `StoredDelegation::access_token` directly.

- Refresh is single-flight per `(tenant, user, provider)` within the
  process: a rotating refresh token is redeemed once, and waiting callers
  read the stored result.
- The lock is one per process. Of two instances that refresh one credential
  at once, the one the provider refuses reads the row again, for the last
  time half a second later, before it answers `RefreshRejected`. A provider
  that ends the whole grant when a spent token is replayed ends it for both
  instances: have one instance refresh a user's credential there.
- A credential stored under another registration of the same name, or
  under none, is refused with `DelegatedError::RegistrationMismatch` before
  its access token is returned or its refresh token is sent. The user
  grants again.
- A stored OBO credential has no token families, unlike the session's own
  [refresh tokens](../authentication/refresh-tokens.md).

## Token exchange

Token exchange uses the `delegated-exchange` feature. The request carries:

- a subject token identifying the user (a session credential, a JWT, a
  workload identity token);
- its type (`urn:ietf:params:oauth:token-type:access_token`,
  `urn:ietf:params:oauth:token-type:jwt`, or your own);
- the audience, the downstream the token is for;
- optional scopes (`with_scopes`). Without them the request has no
  `scope`, and the STS decides.

The STS validates the subject token and applies its own policy. axess
evaluates none of it: `TokenExchangeClient` posts the request and reads
the answer.

```rust
use axess::authn::ZeroizedString;
use axess::delegated::exchange::{TokenExchangeClient, TokenExchangeRequest, token_types};

# use axess_check_book::setup::identity::delegated_obo::Downstream;
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# axess::tls::install_default_provider()?;
# let Downstream { token_endpoint, api } = Downstream::start().await?;
# let token_endpoint = token_endpoint.parse()?;
# let (client_id, client_secret) = ("example-api", "example-secret");
# let (session_credential, http_client) = ("session-credential", reqwest::Client::new());
let client = TokenExchangeClient::new(
    token_endpoint,
    client_id,
    Some(ZeroizedString::new(client_secret)),
)?;

let downstream_token = client
    .exchange(
        &TokenExchangeRequest::new(session_credential, token_types::ACCESS_TOKEN)
            .with_audience("https://api.example.org")
            .with_scopes(["read:data"]),
    )
    .await?;

// `api` is the downstream's base URL.
let response = http_client
    .get(format!("{api}/data"))
    .bearer_auth(&*downstream_token.access_token)
    .send()
    .await?;
# assert_eq!(response.text().await?, "the user's data");
# Ok(())
# }
```

The exchange adds one round trip before the downstream call. The token is
short-lived, so exchange per call, or cache the token while it is valid if
the call rate justifies it.

## Audit and consent

**axess emits no delegated audit events.** `complete_grant` returns a
`StoredDelegation` and `TokenExchangeClient::exchange` returns a response;
neither writes an audit row, and the event vocabulary has no consent or
exchange event.

Write the trail yourself: each grant with its scopes and downstream, and
each use with its time, downstream and operation. Write it into the store
your `IdentityAuthnLog` writes to, so the trails line up. Delegated events
usually need longer retention, since disputes can surface months later;
see [Audit pipeline](../production/audit-pipeline.md).

## Revocation

**Stored OBO.** `StoredDelegationSession::revoke` calls
`DelegatedCredentialStore::revoke`, whose contract is removal:

- `MemoryDelegatedCredentialStore` deletes the row;
  `EncryptedDelegatedCredentialStore` passes the call on; a store that
  keeps revoked rows for audit must not return them from `load`.
- Afterwards `get_access_token` answers `DelegatedError::NotConnected`.
- It does not tell the provider, and a `DelegatedProvider` has no
  revocation endpoint. To make the provider forget the grant, post to its
  RFC 7009 revocation endpoint yourself before calling `revoke`.

**Token exchange.** Ending the user's session invalidates the subject
token, so later exchanges fail. Tokens already exchanged run until they
expire, typically minutes.

## Threat model

A compromise of your application is a compromise of the user's
downstream account. Defences:

- **Request the narrowest scopes** (`channels:read`, not `channels:*`).
- **Encrypt stored credentials** with `EncryptedDelegatedCredentialStore`.
- **Monitor the trail you write.** A spike in one user's delegated calls,
  especially unusual operations, signals compromise.
- **Bound consent in time.** Where the downstream has no consent expiry,
  ask the user to consent again on a schedule.

## Further reading

- [Refresh tokens and session continuity](../authentication/refresh-tokens.md):
  the session's own refresh tokens.
- [OAuth 2.0 and OIDC](../factors/oauth.md): the flow that grants consent.
- [Workload identity overview](../workload-identity/README.md): a workload
  as the subject of a token exchange.
- [Audit pipeline](../production/audit-pipeline.md): the sink your trail
  should share.
