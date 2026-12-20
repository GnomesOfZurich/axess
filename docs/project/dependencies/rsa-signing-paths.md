# RSA signing paths

## The advisory

RUSTSEC-2023-0071 is a timing side channel on the `rsa` crate's private-key
operations, fixed in rsa 0.10.0. Every rsa requirement of the workspace is
0.10.0, and so are those of jsonwebtoken 12 (its `rust_crypto` backend) and
crypto-glue 0.2.3 (through webauthn-rs, `fido2`). openidconnect 4.1.0 still
requires rsa 0.9, with which it verifies an identity provider's signatures:
a public-key operation, which the advisory does not concern. `deny.toml`
ignores the advisory for that line and holds the ignore to openidconnect
(`allow`), so a new dependent of rsa 0.9 fails `cargo deny check
advisories`. cargo-audit cannot scope an ignore, so `.cargo/audit.toml`
covers the whole lockfile. The weekly `advisory-fix-watch` workflow opens an
issue when openidconnect accepts 0.10.0, and the ignore goes then.

## Where a private RSA key signs

An RSA signature is a private-key operation, and library code makes one in
two places:

- the local IdP, when its signing key is an RSA key, which needs the
  `local-idp-rsa` feature;
- `private_key_jwt` client assertions (`ClientAssertionSigner` in
  `axess-factors`, features `oauth` and `outbound-oauth`), when the client's
  key is an RSA key.

Both sign through `jsonwebtoken`'s backend:

- under `jwt-aws-lc`, an RSA signature runs in aws-lc-rs, not in `rsa`;
- under `jwt-rust-crypto` alone, it runs in the `rsa` crate, 0.10.0.

`axess-core` names `rsa` in one module, `local_idp/primitives/rsa_key.rs`,
compiled with `local-idp-rsa` alone, for RSA key generation and PEM or DER
parsing. `local-idp` without it has ES256 and ES384 keys (`generate_es256`,
`generate_es384`, the `from_ec_*` loaders) and compiles no `rsa`: on
`jwt-aws-lc` such a build holds no `rsa` at all, and on `jwt-rust-crypto` it
holds the copy `jsonwebtoken` brings, which signs nothing there.

## What holds it

- The RSA keys of the local IdP are behind `local-idp-rsa`, so the RSA
  constructors are one named feature away. `LocalIdpFixture::new` signs
  ES384, and `LocalIdp` has no default key: the caller hands it one.
- `scripts/check-rsa-sites.sh` fails CI when any production file other than
  that RSA module names `rsa::`, so the advisory ignore cannot cover a new
  call site, and `scripts/supply-chain.sh` fails when a
  `local-idp` build on `jwt-aws-lc` resolves `rsa`.
- A `ClientAssertionSigner` names no `rsa` itself: an RSA client key signs
  through `jsonwebtoken`'s provider, in aws-lc-rs or in rsa 0.10.0.
  `scripts/supply-chain.sh` checks that an `oauth` or `outbound-oauth` build
  resolves `rsa` through no crate of this workspace, and that an
  `outbound-oauth` build on `jwt-aws-lc` resolves no `rsa` at all. An `oauth`
  build holds rsa 0.9 on either backend, through openidconnect (above).

No RSA signature is made in the rsa 0.9 line: whichever backends are
compiled, the providers `jsonwebtoken` ships sign in rsa 0.10.0 or in
aws-lc-rs.
