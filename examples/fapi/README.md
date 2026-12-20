# FAPI 2.0 Example

The FAPI 2.0 Baseline Security Profile with Axess: `private_key_jwt`
client authentication, PAR (Pushed Authorization Requests), DPoP
(sender-constrained tokens), `form_post`, a DPoP-bound refresh,
RP-Initiated Logout and token revocation.

## Roles

This example is the **Relying Party** (RP): the application that delegates
identity to an OpenID Provider (OP), accepts its tokens and runs a session.

- **OP.** Owns user identity, runs the login UI, issues tokens: Keycloak,
  Ory Hydra, Okta, Azure AD, Auth0, a company's central SSO.
- **RP.** The application. Holds the session and calls the OP for identity.
  This is what axess provides.

PAR and DPoP are RP-to-OP protocols, so a real flow needs an OP. Axess is
not one. Its `local-idp` feature mints workload-identity JWTs for
service-to-service flows; it is not a user-facing OP.

The `keycloak/` directory runs an OP locally for the demo. In production,
point `FAPI_ISSUER` at the organisation's OP.

## Quick start (Keycloak in podman)

[`keycloak/`](keycloak/) holds a configured Keycloak realm. Start it, then run the example.

```sh
# from this directory
podman compose -f keycloak/compose.yml up -d
# wait until Keycloak has imported the realm (about 30 seconds):
until [ "$(podman inspect -f '{{.State.Health.Status}}' axess-fapi-keycloak)" = healthy ]; do sleep 2; done

export FAPI_ISSUER=http://localhost:8080/realms/fapi
export FAPI_CLIENT_ID=axess-fapi-client
export FAPI_PROVIDER_NAME=keycloak
# The tenant policy: only these e-mail domains may sign up as local users.
export FAPI_ALLOWED_EMAIL_DOMAINS=bank.example.com
# No FAPI_PRIVATE_KEY_FILE: the client signs with the development key the realm registers.

cargo run -p axess-example-fapi
# open http://localhost:3000
```

Log in as `alice` / `alice`. The success page shows the claims and a DPoP proof. Refresh the tokens there or on `/profile`, then log out.

Open `localhost`, not `127.0.0.1`. The session cookie belongs to one host name, and the realm's redirect URI is `http://localhost:3000/auth/callback`, so a login started on `127.0.0.1` returns without its cookie and fails. The example listens on `127.0.0.1:3000`, which the browser reaches for `localhost` unless another server holds port 3000 on `::1`.

Tear down:

```sh
podman compose -f keycloak/compose.yml down -v
```

The same `compose.yml` works under `docker compose`.

## What the realm pre-configures

Keycloak imports [`keycloak/fapi-realm.json`](keycloak/fapi-realm.json) at startup. It holds:

- Realm `fapi` with brute-force protection enabled, signing with an `ES256` key (Keycloak's default, `RS256`, is outside the FAPI profile's `PS256`, `ES256`, `EdDSA`, and the example refuses an `RS256` ID token)
- Client `axess-fapi-client` with:
  - `private_key_jwt` client authentication (`client-jwt`, `ES256`), the public key of [`keycloak/dev-client-key.pem`](keycloak/dev-client-key.pem) registered as its JWKS under `kid` `axess-fapi-dev`; no client secret
  - PKCE S256 required
  - Pushed Authorization Requests required
  - DPoP-bound access tokens enabled (the compose file starts Keycloak 26.0 with `--features=dpop`; without it Keycloak ignores the proof and issues `Bearer` tokens, which the example refuses)
  - ID tokens signed `ES256`, with `groups` and `roles` mapped into them
  - Standard authorization code flow (no implicit, no direct grants)
  - Redirect URIs locked to `http://localhost:3000/auth/callback` and `127.0.0.1` equivalent
  - Post-logout redirects locked to `http://localhost:3000/` and `127.0.0.1` equivalent
- User `alice` (password `alice`, email `alice@bank.example.com`) in group `finance-team` with realm role `portfolio-viewer` and the realm's default roles, whose `offline_access` lets the login's `offline_access` scope return a refresh token
- An admin console at `http://localhost:8080`, `admin` / `admin`

## Mock mode (no Keycloak)

```sh
FAPI_MOCK=1 cargo run -p axess-example-fapi
```

The mock is an in-process `MockOAuthProvider`. It accepts any code, has no
PAR endpoint and logs a warning while it runs; use it to read the wiring,
never where others can reach it. Without `FAPI_ISSUER` and without
`FAPI_MOCK=1` the example refuses to start, so an unset or misspelled
`FAPI_ISSUER` never falls into the mock.

## Who may sign up

An identity the IdP authenticates is not yet a local user. On first login the example creates one only when the e-mail address is in a domain named by `FAPI_ALLOWED_EMAIL_DOMAINS` (comma separated, required in live mode). Anything else is refused and leaves no user behind. Two concurrent first logins for one identity sign in as the same user. A real application replaces the domain check with its own tenant policy: an allowed issuer, a group, an invitation.

## Client authentication

FAPI 2.0 allows `private_key_jwt` or mTLS, never a client secret, and `build` refuses a FAPI provider that would send one. The example builds its provider with `OAuthProviderConfig::discover_with_private_key_jwt`; every PAR, token and revocation request carries a fresh assertion signed for the issuer.

The key:

- `FAPI_PRIVATE_KEY_FILE=/path/to/key.pem` names the PEM private key. `FAPI_PRIVATE_KEY_ALG` is its algorithm (default `ES256`; FAPI 2.0 allows `PS256`, `ES256` and `EdDSA`), and `FAPI_PRIVATE_KEY_KID` the `kid` the IdP registered it under. Register the public half at the IdP.
- Without `FAPI_PRIVATE_KEY_FILE`, and only for an issuer on `localhost` or `127.0.0.1`, the example signs with [`keycloak/dev-client-key.pem`](keycloak/dev-client-key.pem) (`ES256`, `kid` `axess-fapi-dev`) and logs a warning. Any other issuer is an error. That key is public: never register it at a real IdP.

To use another key with the bundled realm, generate one, put its public JWK in the client's `jwks.string` attribute in `keycloak/fapi-realm.json`, and recreate the container (below):

```sh
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out client-key.pem
```

The tests check that the development key and the realm's registered key are one pair.

## Security profile and session limits

The example runs under `SecurityProfile::Strict` (`axess::profile`). The
service is built through `ProfileValues::authn_service_builder`, so its
Argon2id cost, password-reset lifetimes and recency checks are the profile's,
and it refuses to build with a looser setting. The store serves
`ProfileValues::lockout_policy`. Sessions take
`ProfileValues::session_config_builder`: 15 minutes idle and 8 hours from the
login, against the library defaults of 24 hours and 7 days.
`docs/production/strict-profile.md` lists every value.

## The stack

The routes are served through `AuthStack`: its edge resolves each request's
client address, and the routes sit inside the sessions without a CSRF step
(`session_without_csrf`). The callback is a cross-site `POST` from the
provider (`form_post`), which carries no CSRF token; refresh and logout
accept only the application's own origin.

## Rate limiting and housekeeping

`/auth/login` pushes an authorization request to the IdP and opens a
session, so it is limited to ten requests a minute per client address
(`axess::RateLimiter::by_client_address`, keyed on the address the edge
resolves). Expired sessions and unfinished logins are pruned every five
minutes. The limit counts per process: with several replicas, also limit
`/auth/login` at the TLS terminator or gateway.

## Conformance testing

The OpenID Foundation's hosted conformance suite at <https://www.certification.openid.net/> acts as a scripted OP that runs an RP through the FAPI 2.0 test matrix, adversarial cases included. Point it at this example's `/auth/callback`.

## What the example demonstrates

| Feature | How it's shown |
|---------|---------------|
| **private_key_jwt** | The provider authenticates with a signed client assertion; no client secret exists |
| **PAR** | `begin_oauth_login` pushes the parameters to the PAR endpoint when FAPI is on |
| **DPoP** | The token request carries a proof; after login the page shows a proof for a sample API call, signed by the key the token is bound to |
| **form_post** | The callback accepts `POST` only, so the code never appears in a URL |
| **Refresh** | Exchanges the stored refresh token with a proof from the login's key; the new access token stays bound to it |
| **RP-Initiated Logout** | Logout redirects to the IdP's `end_session_endpoint` with the login's `id_token_hint` |
| **Token Revocation** | Logout revokes the login's refresh token with `revoke_oauth_token()` before redirecting |
| **Two modes** | Environment variables switch between mock and Keycloak |

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Home page with a login link |
| GET | `/auth/login` | Starts the FAPI login (PAR and redirect) |
| POST | `/auth/callback` | IdP callback (form_post mode only) |
| GET | `/profile` | The signed-in user and the key the tokens are bound to |
| POST | `/auth/refresh` | DPoP-bound refresh of the tokens |
| POST | `/auth/logout` | RP-Initiated Logout and token revocation |

## Customising the realm

Edit `keycloak/fapi-realm.json` and recreate the container:

```sh
podman compose -f keycloak/compose.yml down -v
podman compose -f keycloak/compose.yml up -d
```

`-v` wipes the H2 volume so the import runs again; without it the stored realm wins and JSON changes are ignored.

Or change the realm in the admin console (`http://localhost:8080`, `admin` / `admin`) and export it from *Realm Settings > Action > Partial export*.
