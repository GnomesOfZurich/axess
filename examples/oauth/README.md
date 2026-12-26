# Axess Example: Federated Login

Signing in through someone else's identity provider, two ways:

| Binary | Run with | For |
|---|---|---|
| OpenID Connect (default) | `cargo run -p axess-example-oauth` | Providers with OIDC: Google, Auth0, Keycloak, Azure AD, … |
| Social login | `cargo run -p axess-example-oauth --bin social` | Providers without OIDC: GitHub, Discord, Twitter/X, … ([below](#social-login-without-oidc---bin-social)) |

## OpenID Connect

The Authorization Code flow with PKCE against an OIDC provider, through to a
session: redirect to the provider, handle the callback, verify the ID token,
find or create the local user, and make the session `Authenticated`.
`/profile` reads that session.

The stores are `MockIdentityStore` and `MockFactorStore`; the example is
about federation, not credential storage. A real application uses a
database store, as the SQLite example does. The federated-identity table in
`src/identities.rs` is one unique key, with its SQL in the module docs.

### What it shows

- OIDC discovery (`.well-known/openid-configuration` and JWKS), in one
  place: `ProviderSettings` in `src/app.rs`.
- The authorization URL with PKCE and state, begun for a tenant
  (`begin_oauth_login_in_tenant`).
- Token exchange, ID-token verification and the RFC 9207 mix-up checks on the
  callback's provider and its `iss` (`finish_oauth_login`).
- A federated-identity table from `(issuer, subject)` to local user id. The
  e-mail address is never the link, so the same address from a second issuer
  is a second user.
- Provisioning under a tenant policy: `Provisioning::JustInTime` creates the
  user on first login; `LinkedOnly` refuses an unlinked identity, and
  `Provisioner::invite` links one beforehand.
- The claim lock: `complete_oauth_login` refuses claims that did not come from
  this session's `finish_oauth_login`.
- `POST /auth/logout` and `POST /auth/refresh` refuse a request whose `Origin`
  (or `Sec-Fetch-Site`) is not the application's own.
- Logout from both ends: `POST /auth/logout` (local, then the provider's
  end-session endpoint with the ID token as hint) and
  `POST /auth/backchannel-logout` (the provider ends a session).
- A `/profile` that reads the axess session and the user store, not the
  claims.
- The stack: pages, login, callback and the two forms sit inside the sessions
  without a CSRF step (`session_without_csrf`), since the forms are held to
  the application's origin. The back-channel logout, posted by the provider
  without the user's cookie, sits outside the sessions.
- Refresh on demand: `POST /auth/refresh` exchanges the session's refresh
  token (`refresh_oauth_token`, with the DPoP key kept beside it), keeps the
  rotated one and asks userinfo about the same subject.
- The refresh token lives in its own store keyed by the session
  (`src/refresh_tokens.rs`). The exchange and the write-back run in a task the
  handler awaits, so a browser that gives up loses no token. The token sent is
  put back only when the library refused before sending it, never after the
  IdP may have spent it.
- A refresh token lasts no longer than its session. A sweep beside the server
  (`RefreshTokenSweep`, every minute) drops the entry of each ended session
  (idle timeout, cap, back-channel or forced logout) and revokes its token at
  the IdP.
- DPoP-bound tokens wherever the IdP advertises DPoP: the login's key
  (`OAuthClaims::dpop_key`) is kept beside the refresh token and signs the
  refresh and userinfo calls.
- `private_key_jwt` instead of a secret: set `OAUTH_PRIVATE_KEY_FILE` to a PEM
  key (`OAUTH_PRIVATE_KEY_ALG`, default `ES256`, or an RSA algorithm such as
  `RS256` or `PS256`; `OAUTH_PRIVATE_KEY_KID` optional).
- `OAUTH_ID_TOKEN_ALGS` names the ID-token signature algorithms (comma
  separated). Unset, it is `RS256`, so the provider's advertised list does
  not choose. A name that is not an asymmetric signature algorithm the
  provider verifies stops the start.

### Endpoints

| Route | Purpose |
|-------|---------|
| `GET /` | Home page with a sign-in link per provider |
| `GET /auth/login/:provider` | Starts the flow (redirects to the IdP) |
| `GET /auth/callback/:provider` | The IdP's answer: verifies it, finds or creates the user, signs in, redirects to `/profile` |
| `GET /profile` | The signed-in user, read from the axess session |
| `POST /auth/refresh` | Refreshes the IdP's tokens for the signed-in session |
| `POST /auth/logout` | Ends the session and goes to the IdP's logout endpoint |
| `POST /auth/backchannel-logout` | The IdP's signed logout token ends the session it names |

### Running with Google

1. Create OAuth credentials at [Google Cloud Console](https://console.cloud.google.com/apis/credentials).
2. Set the redirect URI to `http://localhost:3000/auth/callback/google`.
3. Run:

```sh
OAUTH_CLIENT_ID=your-id \
OAUTH_CLIENT_SECRET=your-secret \
cargo run -p axess-example-oauth
```

The server listens on [http://127.0.0.1:3000](http://127.0.0.1:3000). `OAUTH_PROVISIONING` decides what an unlinked identity gets: `linked-only` (the default) refuses it, so only users linked beforehand (`Provisioner::invite`) sign in; `just-in-time` creates the user on first login. Any other value stops the start. To sign in with a personal Google account, set `OAUTH_PROVISIONING=just-in-time`.

`just-in-time` creates a user only when the provider says it verified the e-mail address. For a provider that never says so, `OAUTH_EMAIL_VERIFICATION=not-required` lifts that: this example keeps no address and matches no account on one, and an application that does must leave it at `required` (the default).

**Warning:** `just-in-time` against a public IdP lets anyone who can sign in there sign up here; with Google's issuer, any Google account. Use it only with an internal IdP (a Keycloak realm, an Entra tenant) whose users are already trusted, or add a policy to `TenantPolicy` first (an allowed e-mail domain, a group, an invitation).

### Running with other providers

Any OIDC provider works. Set `OAUTH_ISSUER`, `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET` and `OAUTH_PROVIDER_NAME` (the name in the routes; register the redirect URI `http://localhost:3000/auth/callback/<name>`). The example calls `OAuthProviderConfig::discover()`, which fetches the discovery document and JWKS, and builds the provider with `build()`.

### Testing without an IdP

`cargo test -p axess-example-oauth` drives the application as a browser does, against an in-process OIDC provider (wiremock, RSA-signed tokens). It checks that the first login creates the user and the second finds it, that the same address from a second issuer is a second user, that a linked-only tenant refuses an unlinked identity, and that both logouts end the session.

`tests/attack` tries to break in: two requests of one browser in every order, a session store and registry that fail one call, and a session over its size limit. Copy it to attack your own handlers.

### Project structure

```
src/
  main.rs          Reads the environment, serves app::build
  lib.rs           Module map
  app.rs           ProviderSettings, build() (the stack and its routes), the handlers
  identities.rs    The (issuer, subject) to user table
  provisioning.rs  Claims to a local user: find, or create under the tenant policy
tests/
  federated_login.rs  The browser-driven tests
  attack/             Two tenants, two requests at once, failing stores
```

### Not covered

- Revoking the refresh token at logout: `revoke_oauth_token()` does it, as
  the [`fapi/`](../fapi/) example shows.
- A database: the stores are in memory, so users and links are lost on
  restart.
- FAPI 2.0 (PAR, DPoP under the profile, form_post): see [`fapi/`](../fapi/).

### Security profile and session limits

The example runs under `SecurityProfile::Strict` (`axess::profile`). The
service is built through `ProfileValues::authn_service_builder`, so its
Argon2id cost, password-reset lifetimes and recency checks are the profile's,
and it refuses to build with a looser setting. The store serves
`ProfileValues::lockout_policy`. Sessions take
`ProfileValues::session_config_builder`: 15 minutes idle and 8 hours from the
login, against the library defaults of 24 hours and 7 days.
`docs/production/strict-profile.md` lists every value.

## Social login without OIDC: `--bin social`

The plain OAuth 2.0 login flow for IdPs without OIDC, through
`axess::social::SocialProvider`, wired for GitHub.

### When to use it

Claims come from a userinfo endpoint trusted through TLS, not from a signed
assertion, so the only defence is TLS to the IdP and trust in the IdP.
**Prefer OIDC whenever the provider supports it.** Use `SocialProvider` only
for providers without it (GitHub user login, Twitter/X, Discord, Reddit,
Spotify, Strava, …). The
[`axess_factors::social`](https://docs.rs/axess-factors/latest/axess_factors/social/)
module docs set out the security model.

This binary ends at the claims: it shows them and signs no one in. For a login
that ends in a session, `src/social_login.rs` implements `OAuthProvider` over a
`SocialProvider`, and `tests/social_login.rs` runs it through the same three
calls as the OIDC login.

### What it shows

- One `SocialProvider` configured with GitHub's authorization, token and
  userinfo URLs.
- PKCE on by default (RFC 7636).
- `SocialProvider::build_auth_url` mints the CSRF state and the PKCE
  verifier, 32 random bytes each, from the provider's RNG.
- An application claim mapper turns GitHub's userinfo into `SocialClaims`.
- Pre-auth state in short-lived cookies; a real application keeps it in
  axess's pre-auth session in `Sessions`.

### Running

1. Create a GitHub OAuth app at <https://github.com/settings/developers>.
2. Set the authorization callback URL to
   `http://localhost:3000/auth/callback/github`.
3. Run:

   ```sh
   GITHUB_CLIENT_ID=your-id \
   GITHUB_CLIENT_SECRET=your-secret \
   cargo run -p axess-example-oauth --bin social
   ```

4. Open <http://localhost:3000/> and click *Login with GitHub*.

### Endpoints

| Route | Purpose |
|---|---|
| `GET /` | Home: the security model and a login link |
| `GET /auth/login/github` | Mints the state and PKCE verifier, redirects to GitHub |
| `GET /auth/callback/github` | Checks the state, exchanges the code, fetches userinfo, shows the claims |

### Adapting to other providers

Swap the URLs and the claim mapper:

| Provider | authorization_endpoint | token_endpoint | userinfo_endpoint | claim shape |
|---|---|---|---|---|
| GitHub | `https://github.com/login/oauth/authorize` | `https://github.com/login/oauth/access_token` | `https://api.github.com/user` | numeric `id`, `login`, `email`, `name` |
| Discord | `https://discord.com/api/oauth2/authorize` | `https://discord.com/api/oauth2/token` | `https://discord.com/api/users/@me` | snowflake `id`, `username`, `email` |
| Twitter/X | `https://twitter.com/i/oauth2/authorize` | `https://api.twitter.com/2/oauth2/token` | `https://api.twitter.com/2/users/me` | `data.id` (UUID), `data.username` |
| Spotify | `https://accounts.spotify.com/authorize` | `https://accounts.spotify.com/api/token` | `https://api.spotify.com/v1/me` | `id`, `display_name` (`email` is unverified, so not mapped) |
| Reddit | `https://www.reddit.com/api/v1/authorize` | `https://www.reddit.com/api/v1/access_token` | `https://oauth.reddit.com/api/v1/me` | `id`, `name` (username) |

Each provider has its own scopes and quirks: some require a `User-Agent`
header, some nest the userinfo object. The application keeps its own table
of the providers it supports.

### See also

- The default binary above, for OIDC providers through
  `OAuthProviderConfig::discover()`. Prefer it whenever the IdP supports it.
- [`examples/fapi/`](../fapi/): the FAPI 2.0 profile (PAR, DPoP, form_post).

## License

MIT OR Apache-2.0
