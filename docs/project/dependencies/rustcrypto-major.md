# The RustCrypto stack

## What the lockfile holds

| Crate | Versions |
|---|---|
| `p256`, `elliptic-curve`, `crypto-bigint` | 0.14 / 0.14 / 0.7 only |
| `rsa` | 0.9 and 0.10 |
| `kbkdf` | 0.1.0-rc.1 only |
| `ed25519-dalek` | 3 only |
| `hmac`, `sha1`, `sha2` | two each |
| `argon2` | one |
| `rand`, `base64` | three each |

The rsa 0.9 line comes from `openidconnect` alone, which verifies an
identity provider's signatures with it; no private-key operation runs on
it, and it keeps the one advisory ignore of these crates. The 0.10 line and
the curve stack come from `jsonwebtoken`, `openidconnect`, `webauthn-rs`
through `crypto-glue`, and axess's own `p256` and `rsa`. `kbkdf`
0.1.0-rc.1 comes through `crypto-glue` under `fido2`, which no default
feature turns on; `crypto-glue` compiles it and webauthn-rs calls none of
it. *Held back, and what lifts each* in [the dependencies page](README.md#held-back-and-what-lifts-each)
says what removes each.

## What keeps it so

- axess's direct `p256` uses (`oauth/types/dpop_key.rs`,
  `oauth/provider/dpop.rs`, the local IdP's EC keys in
  `local_idp/primitives.rs`) are on 0.14, as `jsonwebtoken`'s `rust_crypto`
  backend is. Every `rsa` requirement of the workspace is on 0.10.0.
- `deny.toml` refuses a second version of any crate
  (`multiple-versions = "deny"`) and sets `deny-multiple-versions` for
  `p256`, `rsa` and `crypto-bigint`, each with its reason, so a further copy
  fails CI. The rsa 0.9 line under `openidconnect` is accepted by an exact
  `skip` of rsa 0.9.10, and no `skip-tree` root covers these three crates;
  `scripts/supply-chain.sh` shows on every run that a copy of `deny.toml`
  without that skip fails on rsa.
- One TLS and crypto provider: `ldap3` is on `tls-rustls-aws-lc-rs`,
  `reqwest` on `rustls-no-provider` in both crates, and `openidconnect` has
  no HTTP client feature, so no build names ring, and
  `deny-production.toml` bans it. The HTTP and LDAP clients run on the
  provider the process installs (`axess::tls::install_default_provider`)
  and refuse to build without one.
- `scripts/check-lock-age.sh` holds both lockfiles to the one `kbkdf`
  pre-release, and the `crypto-glue-kbkdf` watch of
  `scripts/lib/upstream_watch.py` tracks the release that removes it.

## What is left

ID tokens still verify through `openidconnect`'s own JOSE code; the design
for one verification core is [jose-core.md](jose-core.md).

## Entropy outside `axess-rng`

Challenge and state entropy in `webauthn-rs` and `openidconnect` come from
their own OS-backed generators, not from `axess-rng`, so deterministic
simulation tests do not cover them.
