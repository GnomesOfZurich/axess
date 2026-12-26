# Axess Roadmap

> Planned work. What is built is in [README.md](README.md); design notes are in [`docs/`](docs/README.md).

---

## Planned

- **A session from a device grant.** `poll_device_token` answers verified claims, and no call makes a session of them. Calls on the request's authentication service will begin, poll and complete such a login.

- **A session registry in SQL.** The registries shipped are in memory and on Valkey, so a deployment without Valkey signs everybody out when it restarts.

- **Social login without an adapter of your own.** A provider with OAuth 2.0 and no OIDC needs the adapter `examples/oauth` shows. It will be part of the library.

- **An outcome for a password reset.** `complete_password_reset_in_tenant` answers `Ok(false)` for a wrong token and for a refused password. It will tell the two apart.

[What is built and what is not](docs/sessions/device-bound-sessions.md#what-is-built-and-what-is-not) names what device-bound sessions have not been run against.

---

## Awaiting upstream

Each entry waits on a release of a dependency. The weekly `advisory-fix-watch` workflow opens an issue when the release exists, for an accepted advisory (`deny.toml` has the reasons), for each dependent's release that drops `chrono`, and for the `kbkdf` pre-release. No workflow watches the `ES512` and ML-DSA entries.

- **`rsa` 0.9 out of the tree (RUSTSEC-2023-0071).** The fix is `rsa` 0.10.0. Every `rsa` requirement of the workspace is on it, as are `jsonwebtoken` 12 (`rust_crypto` backend) and `crypto-glue` 0.2.3 (under `webauthn-rs`, `fido2`). `openidconnect` 4.1.0 requires `rsa` ^0.9.2, so a build with `oauth`, or with `axess-factors`' `oidc`, carries 0.9, which `openidconnect` uses to verify an identity provider's signatures: public-key operations only, no RSA private-key operation. Resolves when `openidconnect` accepts `rsa` 0.10; the ignores in `deny.toml` and `.cargo/audit.toml` then go.

- **`kbkdf` 0.1.0-rc.1 under `fido2`.** `crypto-glue` 0.2.3 requires `kbkdf` ^0.1.0-rc.1, a NIST SP 800-108 key derivation that `webauthn-rs` never calls, and `kbkdf` has no 0.1.0 release. No advisory covers it. It is the one pre-release `scripts/check-lock-age.sh` admits, named with its reason in `scripts/lib/lock_age.py`; the `fido2` module of `axess-factors` says how an application holds its own lockfile to it. Resolves when `kbkdf` publishes 0.1.0 or `crypto-glue` drops it; both lockfiles then move and the entry in `scripts/lib/lock_age.py` goes.

- **`chrono` out of the tree (RUSTSEC-2026-0543).** chrono is unmaintained and no chrono release fixes the advisory. No public signature of axess names chrono, but `oauth2` and `openidconnect` (`oidc`, `oauth`) depend on it, and their newest releases still do. So it stays in `Cargo.lock`, with `axess-factors`' private conversion of the time openidconnect returns (`oauth`) and axess-clock's agreement test against it. `serde_with` also keeps it in `Cargo.lock`, through weak `chrono_0_4?` features nothing turns on. Resolves when the two drop chrono and `serde_with` no longer holds it: the conversion and the dev-dependency go, `scripts/check-chrono-edges.sh` refuses chrono anywhere, and the ignores in `deny.toml` and `.cargo/audit.toml` go. `cargo audit` reads `Cargo.lock` and `cargo deny` the resolved graph, so the two may stop reporting chrono on different days.

- **`ES512` for JWTs.** `ES512` is ECDSA on P-521. `jsonwebtoken` 12.0.0 has `ES256` and `ES384` but not `ES512`, so no `JwsPolicy` holds it and a token signed with it is refused. The JWT-SVID standard lists it, so the SPIRE chapter lists `ES512` JWT SVIDs as not built; no SPIRE release signs with a P-521 key. Resolves when a `jsonwebtoken` release has `ES512` in both crypto backends: it then joins `JwsPolicy` and the algorithms `JwtSvidResolver` admits, with a test on a P-521 key.

- **ML-DSA for JWTs.** `jsonwebtoken` 12.0.0 neither signs nor verifies ML-DSA, so no JWT, DPoP proof or device-key proof carries a post-quantum signature. `JwtSvidResolver` refuses a JWT SVID from a SPIRE server whose `jwt_key_type`, or failing that `ca_key_type`, is an `ml-dsa-*` type, which SPIRE has from 1.16.1 on and uses only where configured. `AgentJwtSvidResolver`, where the agent validates, is not affected. The JWT-SVID standard admits ML-DSA-44, ML-DSA-65 and ML-DSA-87. Resolves when a `jsonwebtoken` release has ML-DSA in both crypto backends: the algorithms then join `JwsPolicy` and the algorithms `JwtSvidResolver` admits, with a test per parameter set.

---

## Current non-goals

- **SAML 2.0.** A very large effort. Use OIDC through an IdP proxy (Azure AD supports both).

- **Kerberos / SPNEGO.** A reverse-proxy concern. Integrate with a pre-authenticated header mapped to a trusted user ID.

- **JWT-based sessions for humans.** Forced logout needs server state, so sessions are cookies. Bearer JWTs for workload-to-workload calls are in scope, as a separate middleware path, never as sessions.

- **Built-in user management UI.** Rendering belongs in the application.

- **Role taxonomy / permission names.** Application-specific; the Cedar namespace is configurable.

- **Full OAuth Authorization Server.** axess is a client of an authorization server (Keycloak, Ory Hydra), not one itself.

- **`Box<dyn SessionStore>`.** The session store is on every request's path; generics are monomorphised and inlined. Choose the backend at startup with a `match`.

- **CORS configuration.** Belongs in the application's Axum layer.

- **Session anomaly detection.** Application-specific. `AuditContext` provides the data.

- **SCXML flow engine.** Auth flows are linear, and the typed `AuthState` state machine covers them. Mermaid diagrams in the docs show them.

- **Admin sub-crate.** Admin APIs are application-specific. The `IdentityAdmin` trait (`suspend_user`, `activate_user`, `delete_user` and others) provides the primitives.
