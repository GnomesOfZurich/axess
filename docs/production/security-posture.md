# Security posture

What axess chooses, what it leaves to the deployment, and what an auditor
asks about.

## Crypto backends

axess uses [RustCrypto](https://github.com/RustCrypto) for every
primitive it implements itself: AES-256-GCM (the session envelope),
HMAC-SHA256 (cookie signing, fingerprint binding), Argon2id (password
hashing), TOTP and HOTP (RFC 6238 and RFC 4226), and SHA-256 (refresh
token hashing). No feature or `cfg` swaps them for another
implementation.

The one backend an adopter chooses is for **JWT signatures**, because
`jsonwebtoken` takes its provider from a cargo feature. A build that
enables `jwt` must name one of:

```toml
[dependencies]
# aws-lc-rs: the backend for production. Wraps the FIPS-validated aws-lc,
# needs a C toolchain (and NASM on Windows), and does not build on every
# target.
axess = { version = "0.22.0", features = ["jwt", "jwt-aws-lc"] }

# Pure Rust: for a target with no C toolchain, in a build with no TLS
# client (below).
axess = { version = "0.22.0", features = ["jwt", "jwt-rust-crypto"] }
```

Take `jwt-aws-lc` for production: aws-lc-rs is FIPS-capable and is what
axess's TLS uses. `jwt-rust-crypto` is jsonwebtoken's `rust_crypto`
backend, for targets without a C toolchain: ES256 and ES384 through p256
and p384 0.14 on crypto-bigint 0.7, and RSA through rsa 0.10.0, the
release that fixes RUSTSEC-2023-0071.

Naming neither is a compile error. Naming both is allowed, because
another crate in the build may enable the second; axess then installs one
provider rather than let `jsonwebtoken` panic.

The JWT backend decides only what `jsonwebtoken` signs and verifies with:
the bearer tokens, OIDC logout tokens, JARM responses, JWT-SVIDs, DPoP
proofs and device-key proofs axess verifies, and the client assertions,
DPoP proofs and local IdP tokens it signs. The ID token of an OAuth or OIDC
login is not among them: `openidconnect` verifies it on RustCrypto,
whichever backend is named, with rsa 0.9 for the RSA algorithms, p256 and
p384 for ECDSA and ed25519-dalek for EdDSA. rsa 0.9 is the line
RUSTSEC-2023-0071 names, and it reads no RSA key over 4096 bits.

The features that build an HTTP or LDAP client (`oauth` and `fapi`,
`social`, `ldap`, `outbound-oauth`, `aws-sts`, `azure-fic`, `gcp-wif`,
the `delegated-*` features and the umbrellas over them) and
`outbound-mtls` compile aws-lc-rs for TLS whichever backend is named. A
build with any of them needs a C toolchain (and NASM on Windows) and a
target aws-lc supports.

## TLS crypto provider

Every TLS client axess builds runs on rustls with the aws-lc-rs provider,
unless the deployment installs another (below). No build of axess
names [ring](https://github.com/briansmith/ring): reqwest is taken
without a provider of its own, the LDAP factor uses ldap3's aws-lc-rs
TLS, and openidconnect sends through axess's client. `cargo deny --config
deny-production.toml check bans` refuses a production dependency graph
that reaches ring.

The HTTP clients (OIDC discovery and key sets, the OAuth and
social-login token requests, the outbound OAuth client, token exchange,
stored delegation and the cloud STS adapters) and the LDAP factor's TLS
connection run on the provider the process installed, and on no other.
With none installed, an HTTP client is not built
(`ClientBuildError::NoCryptoProvider`) and a TLS connection to the
directory is refused with `LdapError::Config`, before anything is sent.
Install one at start, before building any client:

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
axess::tls::install_default_provider()?;
# assert!(axess::tls::install_cnsa_transition_provider().is_err(), "the first one stays");
# Ok(())
# }
```

It installs the default provider (below) and fails with
`OtherProviderInstalled` when another is already installed; the clients
then run on that one. rustls installs its own aws-lc-rs provider, with
its own groups and order, the first time any crate builds a
configuration while none is installed, so install early. To run on
another provider on purpose, install it through rustls. The mTLS and
SPIRE configurations take their provider as an argument
(`axess::tls::default_provider()`) and ignore the installed one.

### Trust anchors

The HTTP clients verify a server's certificate against the trust anchors
of the egress policy that built them, and against no others:

- `TrustAnchors::platform()`, the default: the roots of the operating
  system's trust store (the keychain on macOS, the certificate store on
  Windows, the system CA bundle on Linux), read through
  rustls-native-certs when a client is built. When `SSL_CERT_FILE` (a PEM
  file) or `SSL_CERT_DIR` (a list of directories) is set, those
  certificates replace the system store on every operating system, so a
  variable set for another tool (a proxy's interception root, say) also
  decides whom axess's clients trust. A store that is empty or cannot
  be read refuses the client's build (`ClientBuildError::Tls`, whose text
  says which); a container image needs its CA bundle installed, or
  `SSL_CERT_FILE` pointed at one.
- `TrustAnchors::bundled()` (`bundled-roots` feature): the Mozilla root
  program's authorities, compiled in from the webpki-roots crate, the same
  on every host and independent of its store.
- `TrustAnchors::from_pem(..)`: the deployment's own set, for identity
  providers under a private certificate authority. A PEM with no
  certificate in it is refused (`TrustAnchorsError::NoCertificate`).

What the platform's store distrusts reaches a client as follows:

- **macOS:** the trust settings of the user, the administrator and the
  system are read, in that precedence, and a root they mark as never to be
  trusted is left out. When the settings of one of them, or of one
  certificate, cannot be read, axess reads the store again, up to three
  times after pauses of 350 ms in all, and then refuses the client, naming
  what failed. A user or administrator with no settings is not a failure.
- **Windows:** the current user's `ROOT` store is read. The list of untrusted
  certificates (the `Disallowed` store) is not, so remove a root you
  distrust from `ROOT`.
- **Linux, and wherever `SSL_CERT_FILE` or `SSL_CERT_DIR` is set:** the
  files hold the trusted roots and record no distrust. A file or directory
  that cannot be read is logged at `warn` (`axess::egress`) while another
  certificate was found.

In 0.21.0, on macOS, the errors of that read were dropped. A
client built while the user's or the administrator's settings could not be
read, as happens under load, trusted a root that only those settings
distrust, for as long as the client lived; one built while the system's could
not be read was refused as if the store were empty.

Every release from 0.2.0, the first, to 0.20.0 took reqwest 0.12 with the
web roots bundled in it, and these clients trusted those. They left the
choice of TLS library to reqwest, though, so what else the application
turned on in reqwest 0.12 changed it: with `default-tls`, which is on by
default there, they ran on the platform's library and its trust store, and
with `rustls-tls-native-roots` they trusted the platform's roots beside the
bundled ones. From 0.13.0 on, a client that presents a certificate of its
own stayed on rustls.

Build clients at start and share them: the read holds the calling thread, on
macOS for a tenth of a second or more, and for seconds while many are made at
once. Discovery and the client ownership probe, which run while requests are
served, build theirs on the blocking pool.

`EgressPolicy::with_trust_anchors` sets them for every client a policy
builds, and `ClientSettings::trust_anchors` for one client.
`ClientSettings::root_certificate` adds one root beside them. The cloud
STS adapters, the token exchange client and the stored delegation session
build their client when they are made, so each has a
`new_with_trust_anchors` constructor; their `with_client_settings` keeps
the anchors. axess builds the rustls configuration from the installed
provider and the anchors and hands it to reqwest whole.

rustls checks the server's certificate itself; the operating system's
verifier is not asked. A handshake therefore makes no request of its
own: no fetch of a missing issuer, no CRL or OCSP query at a URL the
certificate names, which would reach an address the egress screen never
checked. No revocation is checked, and a server must send the
intermediates its certificate needs.

### Key exchange

`axess::tls::default_provider()`, the provider `install_default_provider`
installs, is aws-lc-rs with three key exchange groups, in this order:
X25519MLKEM768 and SecP256r1MLKEM768, the hybrids that pair ML-KEM-768
with a classical exchange, then SECP384R1. A hybrid's session keys stay
secret unless both halves are broken, so traffic recorded today is not
opened later by breaking the classical half alone. The order is axess's
own and does not change with the rustls release or features. The cipher
suites are rustls's aws-lc-rs defaults.

X25519 and P-256 are not offered alone, so a peer that offers only those
fails the handshake. To reach such a peer, install or pass a provider
with the groups it needs, such as rustls's own aws-lc-rs provider.

The hybrid costs bytes and time on every full handshake. In one
in-process measurement (rustls 0.23 on aws-lc-rs, an ECDSA P-256 server
certificate, a 4-core 2.1 GHz Xeon cloud VM) the median handshake took
373 to 377 µs with X25519MLKEM768 against 290 to 314 µs with X25519
alone. With rustls 0.23.49, a client on the default provider sends a
hello record of 1,529 bytes, against 240 with X25519 alone, because
rustls sends a P-384 key share beside X25519MLKEM768's. The server's
first flight is 1,749 bytes against 662.

### The strict provider

`axess::tls::cnsa_transition_provider()` is held to the CNSA 2.0
transition set: key exchange by ML-KEM-1024, then SecP384r1MLKEM1024,
the hybrid that pairs ML-KEM-1024 with P-384, then SECP384R1; the one
cipher suite TLS13_AES_256_GCM_SHA384, so it speaks TLS 1.3 only; and
signatures by ECDSA P-384 with SHA-384 or by ML-DSA-87 alone.
ML-KEM-1024 comes first because the CNSA 2.0 profile of TLS 1.3, an
IETF draft, requires it as the most preferred group and its key share
first. P-384 alone reaches a server that has no ML-KEM.

Handshakes under the strict provider:

- A client's first hello to a server sends a key share for ML-KEM-1024
  and one for another of its groups. After a full handshake, rustls's
  session store remembers the agreed group, and later hellos to that
  server send only that group's share. A client with session resumption
  off, as axess's SPIRE configurations have it, keeps no such memory.
- A server that agrees a group the client sent no share for asks for it
  with a hello retry request, one more round trip.
- A server on the strict provider agrees ML-KEM-1024 or the hybrid when
  the client offers either. With a client that offers neither, such as
  one on the default provider (whose hybrids use ML-KEM-768), it agrees
  SECP384R1.
- A peer with none of the three groups, or without AES-256-GCM over TLS
  1.3, does not complete a handshake.
- The signature limit holds for every certificate in the peer's chain and
  for its handshake signature. ECDSA on another curve or hash, Ed25519 or
  RSA fails. rustls's aws-lc-rs verifiers set no RSA key floor above 2048
  bits, so the strict provider verifies no RSA signature.
- SPIRE issues P-384 SVIDs by default from 1.17 on, and P-256 before. A
  SPIRE deployment that passes the strict provider issues P-384 SVIDs from
  a P-384 authority.

Pass it to the mTLS and SPIRE configurations, and install it for the
HTTP and LDAP clients in place of the default:

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
axess::tls::install_cnsa_transition_provider()?;
# assert!(axess::tls::install_default_provider().is_err(), "the first one stays");
# Ok(())
# }
```

A process keeps the first provider installed in it. The call fails with
`OtherProviderInstalled` when the process already runs on another one,
so the application can stop rather than run its HTTP and LDAP clients on
a provider it did not choose.

## Algorithms and post-quantum readiness

| Where | Default | A deployment can | Chosen by |
|---|---|---|---|
| JWTs verified: bearer tokens, logout and JARM tokens and JWT SVIDs through `jsonwebtoken`; ID tokens through `openidconnect`, on RustCrypto whatever the backend, RSA keys of at most 4096 bits | `JwsPolicy::default()`: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`; RSA keys of at least 2048 bits | name `JwsPolicy::cnsa_transition()` (`ES384`, `PS384`, `PS512`, `RS384`, `RS512`; RSA at least 3072 bits) or a set of its own; `EdDSA` only by name; `HS256`, `HS384` and `HS512` for ID tokens alone, keyed by the client secret, under `OAuthProviderBuilder::with_client_secret_id_tokens` | the issuer signs; the policy admits; an ID token also needs an algorithm the IdP advertises |
| The FAPI 2.0 profile | `JwsPolicy::fapi2()`: `PS256`, `ES256`, `EdDSA`; RSA at least 2048 bits, client assertions included | narrow it, or raise the RSA floor | FAPI 2.0 |
| DPoP proofs signed | `ES384` where the IdP lists it, else `ES256`; `ES256` under FAPI | pin one with `with_dpop_algorithm` | the IdP's `dpop_signing_alg_values_supported` |
| DPoP proofs verified | `ES256` | accept `ES384` as well, or alone (`DpopAlgorithms`) | the resource server |
| Device-key proofs | `ES384` or `ES256`; a browser is offered both, `ES384` first | nothing | the app's key; for a browser, the algorithms it supports |
| Passkeys | webauthn-rs offers `ES384`, `RS256` and `ES256`, in that order of preference | nothing | the authenticator takes the first it supports |
| TLS key exchange | X25519MLKEM768, SecP256r1MLKEM768, SECP384R1 | install or pass `cnsa_transition_provider()`: ML-KEM-1024, SecP384r1MLKEM1024, SECP384R1 | the client offers its groups; the server picks one both hold |
| SPIRE SVIDs | what the SPIRE server and agent issue: P-384 unless configured, before SPIRE 1.17 P-256 | issue P-384: `ca_key_type = "ec-p384"` on the server, `workload_x509_svid_key_type = "ec-p384"` on the agent | the SPIRE deployment |
| Session envelope, cookies, hashes | AES-256-GCM, HMAC-SHA256, SHA-256, Argon2id | nothing | axess |

A quantum computer that runs Shor's algorithm breaks RSA, ECDSA, ECDH and
Ed25519; it does not break AES-256 or SHA-2. Against the first half:

- **Key exchange.** The default TLS provider puts the ML-KEM hybrids
  first (see *Key exchange* above); the strict provider puts
  ML-KEM-1024 first, then its hybrid with P-384, then P-384.
- **Signatures.** Tokens and proofs are RSA, ECDSA or, where a policy
  names it, EdDSA. `jsonwebtoken`, the JOSE library axess signs and
  verifies with, and `openidconnect`, which verifies ID tokens, have no
  ML-DSA, so no JWT, DPoP proof or device-key proof is signed or verified
  with it. The strict TLS provider verifies
  ML-DSA-87 certificates beside ECDSA P-384.
- **Not built.** ML-DSA for JWTs and `ES512` (ECDSA on P-521) wait on
  `jsonwebtoken` ([roadmap](../../ROADMAP.md), *Awaiting upstream*).

## FIPS targeting

**axess offers no FIPS-validated build.** A FIPS 140-3 deployment needs
three things, and axess fails the first:

1. **Every cryptographic operation runs through a validated module.**
   axess's own primitives are RustCrypto, which is not validated, and
   they are not switchable. `jwt-aws-lc` covers only the signatures
   `jsonwebtoken` makes and verifies. ID-token verification
   (`openidconnect` on RustCrypto: rsa 0.9, p256, p384, ed25519-dalek),
   the session envelope, password hashing, refresh-token hashing and
   HMAC fingerprint binding do not move with it.
2. **The build links no non-validated crypto.** `cargo tree`, searched
   for non-aws-lc crypto crates (rustls, ring, the RustCrypto crates),
   shows what the deployment pulls in.
3. **The validation certificate covers the production platform.** NIST
   certifies per platform and binary; a Linux x86-64 certificate does not
   cover macOS ARM.

Closing the gap needs the remaining primitives to become selectable, a
design change rather than a feature flag. Raise it as an adopter
requirement if needed.

## PII classification

PII sits in several stores. The classes matter for GDPR, SOC 2 and the
retention sweep ([Device identity](../identity/device.md),
`device_retention_days`):

| Class | What | Where | Retention |
|---|---|---|---|
| Primary | Identifier (email, username), password hash, TOTP secret, FIDO2 credentials, the IP seen at authentication, device fingerprint | Identity store, device store | The deployment's choice, within regulatory bounds |
| Secondary | The audit-event log, which reaches the primary through `user_id`, `tenant_id`, `device_id` and `client_ip` | Audit store | [Audit pipeline](audit-pipeline.md). The usual GDPR pattern keeps it longer than primary PII but scrubs or hashes the IPs once the hot window closes |
| Pseudonymous | The session's key (a SHA-256 digest of the session id; the id itself is stored nowhere), refresh-token hash, device id (a UUID that names no user) | Session store, device store | Longer than primary PII, with no GDPR implication |

Pseudonymous values become PII once joined to the primary set. The join
needs the identity store, so that store's access control keeps the
classification true.

The GDPR erasure verb is `IdentityAdmin::delete_user`. axess runs no
cascade; the implementation does the work. The trait's contract: delete or irreversibly
anonymise the user row, every factor config under `AuthnScope::User`,
the refresh tokens, the persisted sessions, the password history, and
any application rows whose retention basis was the consent now
withdrawn. After `Ok(())`, `get_user`, `find_user` and `account_status`
must report the user gone, and any in-flight session must fail its next
`is_valid` check.

The method has no default body, so a backend without erasure does not
compile. Audit events that reference the user may be kept, with the
identifying columns pseudonymised by the implementation: a keyed hash of
the identifier, for example, keeps events correlatable without naming
the user.

## Compliance touch-points

axess does not make a deployment compliant on its own; it provides
controls each frame requires:

| Frame | What axess provides | What stays with the deployment |
|---|---|---|
| GDPR (EU data protection) | The erasure verb above, audit retention configuration, IP scrubbing in the cold-tier archive, `DeviceStore::sweep` against the deployment's `SweepConfig` thresholds | Data subject notices, the privacy policy, the legal basis for processing |
| SOC 2 (operational controls) | The audit catalogue, the lockout policy against credential stuffing, session and refresh-token security, the operational metrics | Policy and procedure documentation |
| PCI-DSS (card data) | Strong authentication for administrative access, audit retention of at least one year, session data encrypted at rest | The cardholder data environment. Axess covers the authentication boundary into it, not the environment |
| HIPAA (US healthcare) | Strong authentication for access to protected health information, audit retention of at least six years, session data encrypted at rest, the `Secure` cookie flag | The HIPAA-covered systems, on the same boundary split, and TLS for data in transit |

Under SOC 2, note that every *authentication* decision produces an
`AuthEvent`, but *authorisation* decisions go to a `tracing` target. An
evidence pipeline that reads only `AuthEvent` rows misses them; wire the
target separately.

The mechanisms: [Session lifecycle and crypto
envelope](../sessions/lifecycle.md) for encryption at rest, [Audit
pipeline](audit-pipeline.md) for retention, [Refresh tokens and session
continuity](../authentication/refresh-tokens.md) for refresh tokens,
[Multi-tenancy](../identity/tenancy.md) for the lockout policy.

## Test doubles in a release build

The `testing` feature compiles deterministic clocks and random sources,
mock stores and constructors that skip the constant-key refusal. Cargo
feature unification lets any one dependent switch it on for the whole
build. So every crate that defines it (`axess`, `axess-core`,
`axess-factors`, `axess-identity`, `axess-rng`, `axess-clock`) refuses to
compile when `testing` is on and debug assertions are off, with an error
naming the feature. A build that needs them on purpose (a benchmark, a
test run in release mode) enables `allow-testing-in-release`, which
`axess` and `axess-core` forward to the crates beneath them.

An example enables that opt-out only under its dev-dependencies: in its
dependencies it would reach every release build of the workspace through
feature unification. The four examples built on the testing stores
(`minimal`, `oauth`, `fapi`, `fido2`) are debug demos and refuse a
release build by name, as does `checks/book`, which tests the code of
this book on the same stores.

The checks:

- `scripts/check-testing-gates.sh` refuses a crate that defines the
  feature without the gate.
- `scripts/check-release-build.sh` builds the rest of the workspace in
  release with no testing feature and checks that each mock example,
  `checks/book` and `checks/device-keys-browser` refuse.
- `scripts/supply-chain.sh` reads each published crate's and example's
  normal dependency tree (`cargo tree -e features,normal`) and fails when
  it carries `testing` or `testing-oauth` (or `memory`, in the default
  tree of `axess` and `axess-core`), or when wiremock resolves. The four
  mock examples are exempt by name (`EXAMPLES_WITH_MOCKS` in
  `scripts/lib/mock_examples.sh`).
- `axess/tests/testing_unreachable.rs` checks that a program naming
  `axess::testing` without the feature does not compile.

## Failing closed

Two stores sit behind the login path. What happens when each is down is
configured, not accidental.

**The lockout counter.** A guess is counted before its credential is
checked. `reserve_attempt` increments the counter in one atomic step on
the primary, or refuses without changing it once the count has reached
`max_attempts`; `release_attempt` gives the guess back when the
credential verifies. This stops parallel guesses from all reading a
count below the limit. A correct login that overlaps more simultaneous
logins than `max_attempts` can be refused while their reservations are
held.

Both calls are writes, so with reads on a replica and writes on the
primary, a primary outage leaves logins working and the counter down.
Before the reservation, `LockoutPolicy::throttle` refuses a guess inside
the delay its key (account and client address) has earned, as
`FactorOutcome::Throttled`; its store reads follow the same setting.
`LockoutPolicy::on_counter_unavailable` decides the outage behaviour:

- `CounterUnavailable::Lock` (the default) treats the attempt as locked
  and keeps brute force bounded;
- `CounterUnavailable::Allow` keeps logins working with lockout off
  until the counter returns.

Alert on `FactorMetrics::factor_counter_store_outage` either way: under
`Lock` it explains the support calls; under `Allow` it is the only
signal that a control is off.

**The audit store** fails closed with no switch. An error from
`IdentityAuthnLog::record_event` makes the flow return `AuthnError::Store`
and the login fails, so evidence offered for SOC 2 or PCI-DSS has no
silent holes. **Logins fail while the audit store does:** write locally
and ship asynchronously, and page on `AuditMetrics::audit_store_outage`.
[Audit pipeline](audit-pipeline.md#reliability-and-who-owns-it) has the
detail.

Every path that rejects a login writes an event before it returns,
including when the tenant or identifier does not exist. If only known
users caused an audit write, an attacker who could degrade the audit
store would see `Err` for real accounts and an ordinary rejection
otherwise, and learn which identifiers are registered. Both paths write,
so both fail alike. A credential-stuffing run against unregistered
addresses therefore also leaves rows: `LoginAttempt` / `Failure` with an
`error` of `unknown_tenant` or `unknown_identifier`, unattributed or
attributed to the tenant only.

## Known limits

The sealed rows axess writes (factor secrets, delegated-grant envelopes,
bound session blobs, encrypted event payloads) bind their ciphertext to
the row's identity: the tenant, user and kind of a factor secret, the
grant of a delegated envelope, the envelope fields of an event. A blob
moved under another row fails to open.

The associated data carries no row version. Someone who can write the
store can put back an older ciphertext of the same row (a TOTP secret
from before a rotation, for example), and it opens as the current one.
That writer can already change every unencrypted field of the row, so
this does not widen what a store writer can do, but the sealing does not
narrow it either: treat a store writer as able to roll a row back to any
earlier state.

Closing it would need a monotonic row revision bound into the associated
data with compare-and-set writes, and a denylist of replaced TOTP
secrets. Neither is built. For rollback protection, use the store: an
append-only or versioned table, write access held by the service alone,
and the store's own audit of writes.

## The repository's SECURITY.md

The disclosure policy and the production integration checklist, from
[`SECURITY.md`](https://github.com/GnomesOfZurich/axess/blob/main/SECURITY.md):

{{#include ../../SECURITY.md}}

## Further reading

- [Operations runbook](operations.md): the launch checklist (key
  rotation, multiple instances, graceful shutdown).
- [Audit events](audit-events.md) and [Audit pipeline](audit-pipeline.md):
  the audit mechanisms the compliance frames depend on.
- [Migration guide](migrating.md): upgrade paths, including
  security-relevant breaking changes.
