# Conformance: the OpenID Foundation RP tests

This chapter records a run of the [OpenID Foundation conformance
suite](https://gitlab.com/openid/conformance-suite) against the `examples/oauth`
binary. The suite acts as the OpenID Provider and judges the relying party:
axess's OpenID Connect login and logout paths. The record is not a
certification and is not published on the OpenID Foundation site; the same
plans can run on the hosted suite for one.

Every verdict below is the suite's own. The runner adds one check: a login
that the example must complete, or must refuse, and that ended the other way
makes the run fail, since the suite's login tests pass on the requests they
receive and do not see whether anybody was signed in.

## Plans run

Five plan runs, each with a static client registration, a plain (unsigned)
request object, the `code` response type and the default response mode:

| Plan | Client authentication | Covers |
|---|---|---|
| `oidcc-client-basic-certification-test-plan` | `client_secret_basic` | OpenID Connect Core: Basic relying party profile (14 modules) |
| `oidcc-client-rp-initiated-logout-rp-basic` | `client_secret_basic` | RP-Initiated Logout 1.0, Basic RP (3 modules) |
| `oidcc-client-back-channel-logout-rp-basic` | `client_secret_basic` | Back-Channel Logout 1.0, Basic RP (8 modules) |
| `oidcc-client-refreshtoken-test-plan` | `client_secret_basic` | Refresh token use and the checks on a refreshed ID token (3 modules) |
| `oidcc-client-test-plan`, the Basic plan's 14 modules | `private_key_jwt` | The Basic profile with the RFC 7523 client assertion in place of the secret |

The Basic certification plan fixes `client_secret_basic`. The
`private_key_jwt` run therefore uses the suite's generic client plan,
`oidcc-client-test-plan`, and runs the 14 modules the Basic plan holds. That
plan instance holds 28 modules for this variant; the other 14 need dynamic
registration or discovery from an identifier (see *Not run*). The run is
therefore not the Basic certification plan under another variant.

For each module the runner starts a fresh `axess-example-oauth` process
against the issuer the suite exposes for it (the suite makes new signing keys
per module). It signs in with a cookie-keeping HTTP client that follows the
redirects by hand, refreshes the token (refresh plan) or ends the session
(logout plans), and waits for the suite to finish the module. No browser is
needed.

## Results

The runner writes this section from `scripts/conformance/results.json`: the
date and tree of the run, and under each plan its run, tree and, for
`private_key_jwt`, the signing key. A fresh run replaces all of it. A fresh
run of all five plans (see *Re-running*) needs the suite's containers, which
the automated release gates do not start, so the maintainer runs it by hand.

<!-- results:start -->
**The verdicts below are from a run of 2026-12-26, against the tree that became axess 0.22.0, built with rustc 1.100.1 (20ddd0171 2026-11-25) and cargo 1.100.1 (3acc79c0c 2026-11-05).** They say nothing of what changed after that tree.

Suite version 5.3.5, image `registry.gitlab.com/openid/conformance-suite@sha256:576ad9d6ea4230a6d58623a03c17c74e2ae1438cceec252f8721daa53a705961`.

### `oidcc-client-basic-certification-test-plan`

Run 2026-12-26 04:46 (UTC), against the tree that became axess 0.22.0, built with rustc 1.100.1 (20ddd0171 2026-11-25) and cargo 1.100.1 (3acc79c0c 2026-11-05). Plan instance on the suite: z4KuWyCmoDF4m. Variant: `{"client_registration": "static_client", "request_type": "plain_http_request"}`. Modules run: 14 (13 passed, 1 skipped).

| Module | Result | Client saw | Suite findings |
|---|---|---|---|
| `oidcc-client-test` | PASSED | login ended with HTTP 200 (signed in) | none |
| `oidcc-client-test-invalid-iss` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-missing-sub` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-invalid-aud` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-missing-iat` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-kid-absent-single-jwks` | PASSED | login ended with HTTP 200 (signed in) | none |
| `oidcc-client-test-kid-absent-multiple-jwks` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-idtoken-sig-rs256` | PASSED | login ended with HTTP 200 (signed in) | none |
| `oidcc-client-test-idtoken-sig-none` | SKIPPED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-invalid-sig-rs256` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-userinfo-invalid-sub` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-nonce-invalid` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-scope-userinfo-claims` | PASSED | login ended with HTTP 200 (signed in) | none |
| `oidcc-client-test-client-secret-basic` | PASSED | login ended with HTTP 200 (signed in) | none |

### `oidcc-client-rp-initiated-logout-rp-basic`

Run 2026-12-26 04:46 (UTC), against the tree that became axess 0.22.0, built with rustc 1.100.1 (20ddd0171 2026-11-25) and cargo 1.100.1 (3acc79c0c 2026-11-05). Plan instance on the suite: E9rXbYZuxBwtk. Variant: `{"client_auth_type": "client_secret_basic", "client_registration": "static_client", "request_type": "plain_http_request", "response_mode": "default"}`. Modules run: 3 (3 passed).

| Module | Result | Client saw | Suite findings |
|---|---|---|---|
| `oidcc-client-test-rp-init-logout` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |
| `oidcc-client-test-rp-init-logout-other-state` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |
| `oidcc-client-test-rp-init-logout-no-state` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |

### `oidcc-client-back-channel-logout-rp-basic`

Run 2026-12-26 04:46 (UTC), against the tree that became axess 0.22.0, built with rustc 1.100.1 (20ddd0171 2026-11-25) and cargo 1.100.1 (3acc79c0c 2026-11-05). Plan instance on the suite: crNdVqx3wmGpg. Variant: `{"client_auth_type": "client_secret_basic", "client_registration": "static_client", "request_type": "plain_http_request", "response_mode": "default"}`. Modules run: 8 (8 passed).

| Module | Result | Client saw | Suite findings |
|---|---|---|---|
| `oidcc-client-test-rp-backchannel-rpinitlogout` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |
| `oidcc-client-test-rp-backchannel-rpinitlogout-alg-none` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |
| `oidcc-client-test-rp-backchannel-rpinitlogout-no-event` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |
| `oidcc-client-test-rp-backchannel-rpinitlogout-with-nonce` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |
| `oidcc-client-test-rp-backchannel-rpinitlogout-wrong-alg` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |
| `oidcc-client-test-rp-backchannel-rpinitlogout-wrong-aud` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |
| `oidcc-client-test-rp-backchannel-rpinitlogout-wrong-event` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |
| `oidcc-client-test-rp-backchannel-rpinitlogout-wrong-iss` | PASSED | login ended with HTTP 200 (signed in); logout ended with HTTP 200 | none |

### `oidcc-client-refreshtoken-test-plan`

Run 2026-12-26 04:47 (UTC), against the tree that became axess 0.22.0, built with rustc 1.100.1 (20ddd0171 2026-11-25) and cargo 1.100.1 (3acc79c0c 2026-11-05). Plan instance on the suite: aJWEaqS6bav7o. Variant: `{"client_auth_type": "client_secret_basic", "client_registration": "static_client", "request_type": "plain_http_request", "response_mode": "default", "response_type": "code"}`. Modules run: 3 (3 passed).

| Module | Result | Client saw | Suite findings |
|---|---|---|---|
| `oidcc-client-test-refresh-token` | PASSED | login ended with HTTP 200 (signed in); refresh ended with HTTP 200 | none |
| `oidcc-client-test-refresh-token-invalid-issuer` | PASSED | login ended with HTTP 200 (signed in); refresh ended with HTTP 502 | none |
| `oidcc-client-test-refresh-token-invalid-sub` | PASSED | login ended with HTTP 200 (signed in); refresh ended with HTTP 502 | none |

### `oidcc-client-test-plan` (client_auth_type `private_key_jwt`)

Run 2026-12-26 04:50 (UTC), against the tree that became axess 0.22.0, built with rustc 1.100.1 (20ddd0171 2026-11-25) and cargo 1.100.1 (3acc79c0c 2026-11-05). Plan instance on the suite: hMaX3nlpmB5TK. Variant: `{"client_auth_type": "private_key_jwt", "client_registration": "static_client", "request_type": "plain_http_request", "response_mode": "default", "response_type": "code"}`. Modules run: 14 (1 failed, 12 passed, 1 skipped).

The plan instance holds 28 modules for this variant; the 14 run are the ones listed.

The client assertions were signed with a P-256 key (ES256).

| Module | Result | Client saw | Suite findings |
|---|---|---|---|
| `oidcc-client-test` | PASSED | login ended with HTTP 200 (signed in) | none |
| `oidcc-client-test-nonce-invalid` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-client-secret-basic` | FAILED | login ended with HTTP 400 (not signed in) | FAILURE: This test expected the client to perform client_secret_basic client authorization, but the incoming http request does not contain an authorization header; INTERRUPTED: Test was interrupted before it could complete. The failure 'ExtractClientCredentialsFromBasicAuthorizationHeader: This test expected the client to perform clien |
| `oidcc-client-test-scope-userinfo-claims` | PASSED | login ended with HTTP 200 (signed in) | none |
| `oidcc-client-test-kid-absent-single-jwks` | PASSED | login ended with HTTP 200 (signed in) | none |
| `oidcc-client-test-kid-absent-multiple-jwks` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-missing-iat` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-invalid-aud` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-idtoken-sig-none` | SKIPPED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-idtoken-sig-rs256` | PASSED | login ended with HTTP 200 (signed in) | none |
| `oidcc-client-test-missing-sub` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-invalid-sig-rs256` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-invalid-iss` | PASSED | login ended with HTTP 400 (not signed in) | none |
| `oidcc-client-test-userinfo-invalid-sub` | PASSED | login ended with HTTP 400 (not signed in) | none |

<!-- results:end -->

## How the example is configured for the run

The run changes no code in `examples/oauth`: it sets the example's
environment variables and calls its routes. Besides the issuer, provider name
and client credentials (`OAUTH_ISSUER`, `OAUTH_PROVIDER_NAME`,
`OAUTH_CLIENT_ID` and, outside the `private_key_jwt` run,
`OAUTH_CLIENT_SECRET`), these matter:

- `OAUTH_ID_TOKEN_ALGS=RS256` pins ID-token and logout-token algorithms to
  the registration's `id_token_signed_response_alg`, the OpenID Connect
  default. The example pins `RS256` when unset too; the run states it. Without
  a pin, logout tokens verify under `JwsPolicy::default()`, which holds ES256,
  and the suite's wrong-algorithm logout test (an ES256 token under a key the
  provider publishes) would be accepted.
- `OAUTH_PRIVATE_KEY_FILE`, for the `private_key_jwt` run only: a P-256 PEM
  key the runner generates (the example's default algorithm, no RSA feature
  needed), with `OAUTH_PRIVATE_KEY_ALG=ES256` and
  `OAUTH_PRIVATE_KEY_KID=axess-conformance-key`. Its public JWK goes to the
  suite as the client's `jwks`. The example builds its provider with
  `OAuthProviderConfig::discover_screened_with_private_key_jwt` and a
  `ClientAssertionSigner`. `OAUTH_CLIENT_SECRET` is unset, so no secret can be
  sent.
- `OAUTH_PROVISIONING=just-in-time` and
  `OAUTH_EMAIL_VERIFICATION=not-required`: the example starts with no users
  and the suite's test user has no verified address, so under the defaults
  every login ends with "No account".
- `POST /auth/refresh`, which the runner calls after login in the refresh
  plan: it exchanges the stored refresh token through `refresh_oauth_token`,
  keeps the rotated token and asks userinfo about the same subject with the
  new access token.
- `OAUTH_BASE_URL` and `OAUTH_LISTEN` move the example off its default port.
- `AXESS_DEV_INSECURE_COOKIES=1`, because the runner talks plain HTTP.

## Deviations from a hosted run

- **Loopback HTTP.** The suite's origin is `http://localhost:9080`. axess
  accepts `http` only for loopback issuers and trusts the public web PKI for
  `https`, so it cannot use the suite's self-signed TLS endpoint. A small
  nginx in front of the suite sets `X-Forwarded-Proto: https`, because the
  suite refuses requests that do not look like HTTPS. The code paths are the
  same; the TLS handshake is not exercised.
- **Static client registration.** axess does not implement dynamic client
  registration, so the dynamic-registration variants and
  `oidcc-client-config-certification-test-plan` (WebFinger discovery,
  registration, key rotation) are out of profile. The issuer is configured,
  not discovered.
- **Code flow only.** The Implicit, Hybrid and form_post plans are not run:
  axess refuses `response_type=id_token` and the hybrid types; the
  authorization code flow with PKCE is its only login flow.

## Skipped and failed modules

- `oidcc-client-test-idtoken-sig-none` is skipped in both runs that hold it:
  the suite skips it when the client refuses an unsigned ID token ("As
  clients are not required to support unsigned (alg: none) id_tokens this is
  okay"). axess never accepts `alg: none`.
- `oidcc-client-test-client-secret-basic` fails under `private_key_jwt`
  because of the variant. The module expects an `Authorization: Basic` header
  on the token request, which a client that authenticates by assertion never
  sends. It runs because it is in the Basic plan's module list, and it passes
  in the `client_secret_basic` run.

## Behaviour the plans check in the example

- The example calls `fetch_userinfo` after accepting the ID token and refuses
  a login whose userinfo names another subject (OIDC Core 5.3.2).
  `oidcc-client-test`, `-userinfo-invalid-sub` and `-scope-userinfo-claims`
  wait for that request.
- `BackChannelLogoutHandler::handle_backchannel_logout` answers with
  `Cache-Control: no-store` on every response (Back-Channel Logout 1.0
  section 2.8).
- Logout tokens verify under the provider's ID-token policy
  (`OAuthProviderBuilder::with_id_token_policy`, or the profile's algorithms
  under `with_fapi`), not under any algorithm the key set could check.
- The example sends a random `state` on RP-initiated logout; its landing page
  is static and does not check it.

## Not run

- `oidcc-client-config-certification-test-plan`, `oidcc-client-dynamic-certification-test-plan`
  (dynamic registration, discovery by WebFinger): refused, see above.
- `oidcc-client-implicit-certification-test-plan`, `oidcc-client-hybrid-certification-test-plan`
  and their `formpost` variants: refused, see above.
- `oidcc-client-front-channel-logout-rp-basic` and the session-management
  plans (`oidcc-client-rp-session-management-rp-basic`): the test client mounts
  no front-channel logout route (axess ships the handler), and axess has no
  session-management iframe.
- The other 14 modules of `oidcc-client-test-plan` for the `private_key_jwt`
  variant: discovery, WebFinger, signing-key rotation, aggregated and
  distributed claims, `userinfo-signed`, `missing-aud`, `invalid-sig-es256`
  and the userinfo bearer modules. Discovery, WebFinger and rotation need the
  dynamic or config plans; the others are outside the Basic profile.
- The `client_secret_post`, `client_secret_jwt` and `none` variants of the Basic
  plan, and the refresh plan under `private_key_jwt`.
- Any run on the hosted suite at `certification.openid.net`.

## Re-running

You need podman (or docker with compose), python3 and a Rust toolchain. From
the repository root:

```sh
scripts/conformance/run-rp.sh
```

It pulls the suite's images by digest (`scripts/conformance/compose.yml`),
starts them as `axess-conformance-*` on `127.0.0.1:9080`, builds
`examples/oauth`, runs the five plans, rewrites the results section above and
`scripts/conformance/results.json`, and removes the containers. It generates
the `private_key_jwt` key itself (with `openssl`) under
`scripts/conformance/out/`, which is not committed. A single run, by key
(`basic`, `rpinit`, `bcl`, `refresh`, `basic-private-key-jwt`) or plan name,
replaces only its own entry:

```sh
scripts/conformance/run-rp.sh --plans refresh
scripts/conformance/run-rp.sh --plans basic-private-key-jwt
```

`python3 -I scripts/conformance/run_rp_tests.py` checks, without the suite or
the network, that the results section is what the runner writes from
`results.json` and that a fresh run's section names only its own date and
tree. CI's Source Rules job and the release preflight run it.

`KEEP_SUITE=1` leaves the suite running so its logs can be read at
`http://localhost:9080/log-detail.html?log=<module id>`.

A plan instance id belongs to the local suite database and disappears with
the containers. The plan names are the stable identifiers, on the hosted suite
too.
