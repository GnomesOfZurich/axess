# Dependencies

How the workspace keeps its dependency tree small and audited, and the
pages that cover one part each:

| Topic | What holds | Page |
|---|---|---|
| Test-only crates | `axess-testing` and `wiremock` sit on no production edge | below |
| RSA signing | every RSA signature runs in rsa 0.10.0 or aws-lc-rs | [rsa-signing-paths.md](rsa-signing-paths.md) |
| JOSE verification | two verification paths today; the design for one core | [jose-core.md](jose-core.md) |
| The RustCrypto stack | one copy of the curve and big-integer crates; a further copy fails CI | [rustcrypto-major.md](rustcrypto-major.md) |
| Stored session formats | MessagePack written and read; a JSON row is refused and its user signs in again | [stored-format.md](stored-format.md) |
| Validators | hand-written; `regex` is a dev-dependency, the tests' and the fuzz target's oracle | [regex-validators.md](regex-validators.md) |
| Default features | tokio, sqlx, chrono, fred and reqwest take only the features named | below |
| chrono | no axess type or signature names it; three upstream crates still bring it | below |

## Test-only crates

`axess-testing` holds the tracing capture and the OIDC-over-wiremock identity
provider fixture. Adopters take it as a dev-dependency; no published crate
depends on it except under `[dev-dependencies]`. `wiremock`, and the `rsa` that
`axess-testing` generates test keys with, therefore sit on no production edge.

Two checks keep it so: `cargo deny --config deny-production.toml check bans`
(dev edges excluded; `wiremock` allowed only as a dependency of
`axess-testing`) and `scripts/check-test-crate-edges.sh` (walks the resolved
graph from every other workspace member along normal and build edges and
fails on reaching `axess-testing` or `wiremock`).

## Default features

| Dependency | Features |
|---|---|
| `tokio` in `axess-core` | `macros`, `net`, `rt`, `sync`, `time`; `full` for dev only |
| `sqlx` in `axess-core` | `default-features = false`, `runtime-tokio`, `derive` |
| `chrono` in the workspace | `std`, `serde`; no crate enables `clock`, and no public API names chrono (below) |
| `fred` in `axess-core` | `i-std`, `i-scripts`, `subscriber-client`, `blocking-encoding` |
| `reqwest` in `axess-core` and `axess-factors` | `default-features = false`, `rustls-no-provider`; `form` where a token request is sent, `json` under `gcp-wif`; the dev line adds `cookies`, `json` and `query` for the live Keycloak test |

The facade's own features are an adopter's choice only while no dependency
line beneath them names one: a feature named on a dependency line is on
whatever the depending crate's features say. `axess` with
`default-features = false` turns on none of the features its own features
forward to the workspace crates beneath it, and holds none of the optional
dependencies they name, so it compiles no Cedar and no device module.
`scripts/check-facade-features.sh`, in CI's Security Audit job and the
release preflight, reads the facade's tree with no feature chosen and
refuses either.

## chrono

chrono and chrono-tz are declared unmaintained (RUSTSEC-2026-0543,
RUSTSEC-2026-0555). The workspace's own time types are axess-clock's
(`Timestamp`, `SignedDuration`, `Until`, `UtcDate`), on the standard library
alone, and no public signature of any crate names chrono. chrono is a direct
dependency in two places only:

- `axess-factors`, optional and enabled by `oauth` alone:
  openidconnect's ID-token verifier reads the time through a closure that
  returns a chrono value, so the reading is converted where it crosses,
  in private code;
- `axess-clock`, as a dev-dependency: the oracle of
  `tests/chrono_agreement.rs`, which holds the time types to what chrono
  computed, and the third-party time library in
  `tests/other_time_library.rs`, whose cases show how an adopter's code
  converts at its boundary with these types.

It still reaches a build through three upstream crates: `cedar-policy-core`
(authorization, `authz`), `oauth2` and `openidconnect` (`oidc`, `oauth`).
`cedar-policy-core` 4.16.0 drops it, and the workspace stays on 4.15.0
until that release is past the seven-day cooldown; the newest `oauth2` and
`openidconnect` releases still hold it.
With no feature chosen no published crate's tree holds it, the facade's
included: `axess` turns authorization on through its `authz` feature, on by
default, and not on its dependency line, where it would be on whatever the
adopter chose. `scripts/check-chrono-edges.sh`, in CI's Security Audit job
and the release preflight, holds all of this. `deny.toml` and
`.cargo/audit.toml` keep the ignore of RUSTSEC-2026-0543 while chrono is in
`Cargo.lock`; it goes when the three upstream crates drop it and serde_with
leaves it too, whose weak `chrono_0_4?` features keep chrono in the lock
although nothing turns them on. No chrono release fixes the advisory, so the
`cedar-policy-core-chrono`, `oauth2-chrono` and `openidconnect-chrono`
watches report each upstream crate's release that drops it.

## Held back, and what lifts each

One requirement, a dev-dependency, stays on the previous major of its
crate, and two crates in the lock are held below theirs by a crate this
workspace does not publish.

**tower-http 0.6 (dev).** axess-core's tests put tower-http's body limit,
timeout and body maps around a login route. reqwest 0.13 requires
tower-http ^0.6.8, so 0.7 would put a second copy in the lock. It lifts when
reqwest requires 0.7.

**rsa 0.9 under `oauth` and `oidc`.** The fix for RUSTSEC-2023-0071 is rsa
0.10.0, and every rsa requirement of the workspace is on it, as are
jsonwebtoken 12 (the `rust_crypto` backend) and crypto-glue 0.2.3 (through
webauthn-rs, `fido2`). openidconnect, which axess-factors' `oidc` brings and
`oauth` turns on, still requires rsa ^0.9, with which it verifies an identity
provider's signatures, a public-key operation: no RSA private-key operation
runs on the 0.9 line. `deny.toml` and `.cargo/audit.toml` keep the ignore
while 0.9 is in the lock, and it goes when openidconnect accepts rsa 0.10
(the `openidconnect-rsa` watch). `deny.toml` fails once no crate in the lock
matches the advisory.

**A pre-release under `fido2`.** webauthn-rs 0.6.3 brings, through
crypto-glue 0.2.3, kbkdf 0.1.0-rc.1 (a NIST SP 800-108 key derivation
crypto-glue compiles and webauthn-rs never calls). It is the only
pre-release in the lockfiles, and `scripts/check-lock-age.sh` keeps it so:
it refuses any pre-release in either lockfile that `PRE_RELEASES` in
`scripts/lib/lock_age.py` does not name with its reason, so a later
candidate fails by name until `PRE_RELEASES` names it. No published
crate pins it with `=`; the `fido2` module of axess-factors tells an
application how to hold its own lockfile to it. It goes when kbkdf
publishes 0.1.0 (the `crypto-glue-kbkdf` watch).
