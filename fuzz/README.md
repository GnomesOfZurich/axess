# axess-fuzz

Coverage-guided fuzz harness for axess. Targets the highest-risk
parsing / decoding paths: a crash here is a denial-of-service vector on
the session-load or token-verify hot path.

## Targets

Each target calls the library's own public functions and holds them to an
independent statement of what they must do; none keeps a copy of a decoder.

| Target                       | Surface under test                                        |
|------------------------------|-----------------------------------------------------------|
| `session_data_msgpack`       | `rmp_serde::from_slice::<SessionData>(...)`; SQL/Valkey decode path (panic-only). |
| `jwt_payload_split`          | The real logout-token, ID-token and bearer-token payload decoders, against the contract (size cap, three segments, base64url JSON). |
| `pkce_verifier_predicate`    | The real `axess_factors::pkce::is_valid_verifier`, against RFC 7636 section 4.1 written out. |
| `key_proof_parse`            | `axess_factors::key_proof::parse_key_proof` against an independent statement of what parses, and every proof that parses through the three verifications: none stands under a key nobody signed with. |
| `device_proof_cookie`        | The reader of the device-key proof cookie: arbitrary text proves nothing, a genuine value proves its key exactly until it ends, and with one byte changed it proves nothing. |
| `device_key_offer`           | The check of a device-key registration offer: arbitrary text is no offer, a genuine one holds exactly until it expires, and with one byte changed it does not. |
| `device_identifier_header`   | The reader of `Sec-Secure-Session-Id` against an independent statement: a quoted or bare string whose content is a tenant id, a dot and a device id. |
| `refresh_skipped_header`     | The reader of `Secure-Session-Skipped`, `SkipReason::read`, against a walk over its characters: the reason of the first item that names the registration, and none past a backslash or an unclosed string. |
| `client_ip_forwarded`        | `TrustedProxies::resolve` against a right-to-left reference walk of `X-Forwarded-For`. |
| `egress_reserved_embedded_v4`| `ReservedRange::of` and `EgressPolicy::check_url`: an IPv6 form that embeds a reserved IPv4 address is reserved too. |
| `service_secret_replay_any_scheme` | The signed-request middleware end to end: no replay under any signature scheme, no mutated tag accepted. |
| `throttle_math_props`        | `Throttle::delay_after`, `retry_after` and `subject`: no panic, monotone, never fails open, keyed per /64 outside the ranges that carry an IPv4 client, and one subject per client of a NAT64 gateway. |
| `cookie_config_prefix`       | `SessionConfig` builder: any `__Host-` or `__Secure-` spelling meets its prefix rules or is refused. |
| `cedar_uid_round_trip`       | The `require_authz!` gate end to end: arbitrary bytes as a path value are refused with 403 when they are not UTF-8, and otherwise reach the entity provider as the id of the template's type, byte for byte. |
| `timestamp_rfc3339`          | `axess_clock::Timestamp::parse_rfc3339` and `Timestamp::parse_rfc3339_strict`: no text panics either reader, a reading either reads, or one built from the input, is written in both forms and read back as itself, every text the strict reader takes reads as the same reading through the other, and the strict reader takes the written forms of every reading in the years 0 to 9999. |
| `validation_predicates`      | The hand-written format helpers of `axess_core::validation` (`is_valid_email`, `is_valid_language_code`, `is_valid_url_format`, `is_valid_name`) against the regular expressions they were written as, run by `regex` here alone: the same answer on every input except the two the module states. |
| `request_host`               | `axess_core::request_target::RequestHost` against `url`: one host, port and origin for an authority both read, the same again from its written form, and no host for a request that names two. |
| `ip_networks`                | `IpPolicy` and `TrustedProxies::from_cidrs` against each entry's network on 128-bit numbers: who is inside, an entry that does not read admits nobody, and an IPv4 address and its mapped form are answered alike. |
| `named_cookie`               | `session::cookies::extract_named_cookie` and `PresentedDevice::parse_all`: one value or none, whatever the order and whatever stands around it, and the first entry of each device. |
| `log_safe_text`              | `axess_factors::log_text::log_safe`: no character that ends, reorders or hides text, within the bound, and otherwise the text itself. |
| `htu_compare`                | The comparison of a proof's `htu` with the request's URL, against a normal form written with regular expressions: symmetric, and a URL in another spelling is still itself. |
| `ldap_escapes`               | The escaping of a sign-in name into a distinguished name and a search filter, against readers of RFC 4514 and RFC 4515: one value comes out, and it is the name. |
| `identifier_text`            | The readers of user, tenant and device ids, session keys, SPIFFE ids, trust domains, issuer labels, days, step-ups and audit events: what is read has one written form that reads as itself, and a refused text stays refused beside a space, a quote or a zero byte. |
| `spire_messages`             | The gRPC frames and protobuf messages of the SPIFFE Workload API: the same however the stream was cut, unknown fields change nothing, and a built answer reads as its values. |
| `sts_answers`                | The readers of the XML AWS STS answers with: credentials written again read again, and a refusal cut anywhere names the whole one's code or none. |
| `sealed_rows`                | What the stores hold sealed (session rows, device bindings, OTP secrets, delegated credentials, an application's blobs): it opens in its own row as it went in, and with a byte changed or in another row it does not. |
| `bearer_token`               | `axess_factors::bearer::validate_bearer_token`: the token the issuer signed names its subject, and no header made from the input names anyone else. |
| `dpop_proof`                 | `axess_factors::oauth::verify_dpop_proof`, over proofs signed on the spot with claims of the input's: taken exactly when RFC 9449 section 4.3 holds, once, and with one character changed never. |
| `session_and_csrf_cookies`   | The session cookie and the CSRF token end to end: with one byte changed the one is nobody's session, and the other never reaches the handler; a form that carries the token among other fields reaches it whole. |
| `login_redirect`             | `AuthGate::redirect_to` end to end: always the login page the application named, with one parameter more, which a browser follows to the address asked for and never to another host. |
| `traceparent_header`         | The `traceparent` reader end to end, against the W3C grammar: a trace id is taken over only from a header that fits it, at an edge that trusts it. |
| `policy_text`                | `PolicyStore::from_text` against Cedar's parser and validator: the same policies are taken, and a refusal names a place that is in the text. |
| `peer_certificate`           | `axess_factors::mtls::peek_spiffe`: the identity it answers is a whole URI name of the certificate, and its parts put together are the identity. |
| `spire_peer`                 | The SPIRE peer verifiers over certificates signed on the spot, one extension the input's: a peer is admitted only under a name, basic constraints and a key usage in the encoding of DER that make it that one workload and no authority, as a server and as a client alike. |

Every target is expected to pass: a run that fails has found a defect in
the library or in the target's statement of it, and fails its job.

## Running locally

`cargo-fuzz` requires a nightly compiler. CI uses the dated nightly
`nightly-toolchain.toml` names; from the repo root:

```bash
NIGHTLY="$(sed -n 's/^channel *= *"\(.*\)"$/\1/p' nightly-toolchain.toml)"
rustup toolchain install "$NIGHTLY"
cargo install cargo-fuzz@0.13.2 --locked
```

Then:

```bash
cd fuzz
cargo +"$NIGHTLY" fuzz run session_data_msgpack -- -max_total_time=60
cargo +"$NIGHTLY" fuzz run jwt_payload_split    -- -max_total_time=60
cargo +"$NIGHTLY" fuzz run pkce_verifier_predicate -- -max_total_time=60
cargo +"$NIGHTLY" fuzz run client_ip_forwarded -- -max_total_time=60
```

The other targets run the same way, by name.

`-max_total_time` is libFuzzer's seconds-budget flag; drop it to fuzz
indefinitely. Crashing inputs are written to `fuzz/artifacts/<target>/`.

## Seeds

`seeds/<target>/` holds the committed inputs of a target, small and few,
taken from the test data and from the standards. The fuzzer reads them
beside the corpus and writes what it finds to the corpus alone, which git
ignores:

```bash
mkdir -p corpus/spire_messages
cargo +"$NIGHTLY" fuzz run spire_messages corpus/spire_messages seeds/spire_messages -- -max_total_time=60
```

A seed is worth committing when the fuzzer would need long to reach what it
reaches: a message with every field, a checksum, a certificate. A target
without a directory starts from nothing.

## Reproducing a crash

```bash
cd fuzz
cargo +"$NIGHTLY" fuzz run <target> artifacts/<target>/<crash-id>
```

## Adding a new target

1. Drop a new file in `fuzz/fuzz_targets/<name>.rs`.
2. Append a `[[bin]]` entry to `fuzz/Cargo.toml`.
3. Add its name to the matrix of the `fuzz` job in
   `.github/workflows/hardening.yml`; the `Fuzz Smoke` job fails until it
   is there.
4. Add its row to the table above and, where an input it needs is hard to
   find by chance, seeds in `seeds/<name>/`.
5. Re-run `cargo +"$NIGHTLY" fuzz build` to verify.

Keep targets cheap to evaluate (microseconds, not milliseconds); the
fuzzer needs to execute millions of inputs to be useful.

A parser that is private to its crate is reached without making it public:
a file of its own is compiled into the target with `#[path]`
(`htu_compare`, `ldap_escapes`), and one that needs the rest of its crate
has an entry point under `axess_core::testing`.

## CI

The `Fuzz Smoke` job in `.github/workflows/ci.yml` builds every target
and runs each one the fuzz crate lists (`cargo fuzz list`) for 30 seconds
on every PR. The `Hardening` workflow (`.github/workflows/hardening.yml`)
runs each for 120 seconds on every pull request and nightly, and uploads
crash inputs; its matrix is written by hand, and the smoke job fails when
it does not name exactly the targets the crate lists.

## Cargo.lock

`fuzz/Cargo.lock` is committed. The crate is a workspace of its own
(`[workspace]` is present but empty), so cargo keeps a lock file for it
apart from the workspace's. With it committed, a fuzz build of one commit
is the same build wherever and whenever it is made.

It is held to the workspace's lock file, so the targets run against the
dependency versions the workspace ships with: `scripts/check-fuzz-lock.sh`
fails when a package both files name is at a version the workspace's does
not hold, and the `Lockfile Drift` job also runs `cargo metadata --locked`
on the fuzz manifest. (Left to the resolver, the fuzz build runs on newer
dependencies than the workspace, and a committed lock file held by nothing
drifts from the workspace's.)

After the workspace's `Cargo.lock` changes, or a version bump, from the
repository root with the cargo of the channel `rust-toolchain.toml` names:

```bash
cp Cargo.lock fuzz/Cargo.lock
(cd fuzz && cargo metadata --format-version 1 > /dev/null)
./scripts/check-lock-age.sh
```

The copy carries the workspace's versions over; cargo then drops what the
fuzz crate does not use and resolves what only it uses (`libfuzzer-sys`,
`arbitrary` and their dependencies) under the same publish-age rule as the
workspace's lock: `.cargo/config.toml` sets `registry.global-min-publish-age`,
which cargo 1.100 and later read inside `fuzz/` too. The lock-age check then
reads both lock files and refuses a version younger than that rule.
