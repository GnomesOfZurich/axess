#!/usr/bin/env bash
# axess: build locally every feature set CI builds, before CI does.
#
# Every other gate here runs `--all-features`, which turns on every `cfg`
# and so can never see a reference to a feature-gated item that is itself
# ungated: an ungated test that names `crate::middleware::request_id::AssignedRequestId`
# compiles under `--all-features` and fails CI's `--features
# postgres,testing` job with E0433. Without this script the first report of
# such a reference comes from CI after a push.
#
# The sets below mirror `.github/workflows/ci.yml` and are not invented
# here. Two shapes, because CI runs two:
#
#   - the `features` matrix, over the profiles of axess-core and the
#     facade: `cargo check --lib`, then every target (`--all-targets`: the
#     unit tests, where `#[cfg(test)]` widens a gate, the integration
#     tests, examples and benches). `--lib` stays beside it because a test
#     target pulls the dev-dependencies, whose features can mask the
#     absence of one in the library; every target, because a test gated on
#     a store alone that reaches a fixture of `testing`, or a dependency
#     only a target under one profile does not use, shows nowhere else.
#   - every target once more with `postgres,testing`, the set the test
#     job's integration tests are written for.
#
# Beside them, the `factor_isolation` job checks axess-factors with each
# factor feature alone, and for the client assertion on each backend alone
# runs its unit tests too, because the workspace's test run has both
# backends on and so never runs either RSA signature alone. With both
# backends, the test binary that installs a provider before axess does runs
# here as well, and so does the local IdP's refusal of RSA in a build
# without `local-idp-rsa`: the workspace's test run has every feature on,
# so it runs neither.
#
# Keep them in step. A profile added to ci.yml and not to this list is a
# profile that goes back to being checked only after a push.
#
# A warning in first-party code fails a profile as an error does (CI sets
# `RUSTFLAGS=-D warnings` on these jobs): an item gated wider than its users
# is dead code in the profiles between the two gates, and only these
# profiles compile it.
#
# Clippy runs once more, with `-D warnings`, over the examples whose
# features leave `mtls` off (CI's `clippy` job, beside its every-feature
# run). Clippy reads what `cargo check` does not: a type parameter that only
# an `mtls` path uses is unused in a build without it, and the
# every-feature run never compiles that build.
#
# Each profile and each factor set runs its crates' doctests too
# (`cargo test --doc`), and scripts/doctest-crates.sh the other library
# crates' under each of their features: a doc example is compiled only by a
# test run, and the workspace's test run has every feature on.
#
# Each profile, each factor set and each crate set builds the documentation
# of its crates too, warnings denied (`cargo rustdoc -- -D warnings`), and
# scripts/doctest-crates.sh that of the other library crates under each of
# their features. A doc link to an item of another feature resolves in
# scripts/check-doc-links.sh and on docs.rs, which have every feature on,
# and is broken in the build of an adopter who turns that feature off.
#
# Usage: ./scripts/check-feature-matrix.sh [profile ...]
#   With profile names (e.g. `delegated-only`), only those lib profiles
#   and clippy sets run, every target and the doctests of each lib profile
#   included, and the factor sets, the other crates and the
#   postgres,testing targets are skipped.
set -uo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1

# name | flags, mirroring the `features` matrix in ci.yml
LIB_SETS=(
  "no-default-features|--no-default-features"
  "default-features|"
  "memory-only|--no-default-features --features memory"
  "sqlite-only|--no-default-features --features sqlite"
  # The system's SQLite library in place of the bundled source: the only
  # profile that compiles the stores without `sqlite` on (dev-dependencies
  # and `--all-features` both switch the bundled source on).
  "sqlite-unbundled-only|--no-default-features --features sqlite-unbundled"
  "postgres-only|--no-default-features --features postgres"
  "mysql-only|--no-default-features --features mysql"
  "valkey-only|--no-default-features --features valkey"
  # `delegated` without a store: session crypto compiles for the encrypted
  # credential store alone, without the bound formats the stores use.
  "delegated-only|--no-default-features --features delegated,jwt-rust-crypto"
  # `spire` alone: the Workload API client with neither rustls nor a JOSE
  # library beside it. What it hands to each is gated on that feature too
  # (`outbound-mtls`, `jwt`), and only this profile compiles it without them.
  "spire-only|--no-default-features --features spire"
  # Device keys alone, with the crypto backend every JWT user names: the
  # enforcement in the session layer and the key service without a store
  # backend, a factor or OAuth beside them.
  "device-keys-only|--no-default-features --features device-keys,jwt-rust-crypto"
  # The local IdP without its RSA keys, which is how `local-idp` builds:
  # nothing outside the `local-idp-rsa` module may name an RSA constructor
  # or the `rsa` crate.
  "local-idp-only|--no-default-features --features local-idp,jwt-aws-lc"
  # The W3C Trace Context layer alone: the audit context reads the trace id
  # from it under this feature, and from nothing without it.
  "trace-context-only|--no-default-features --features trace-context"
)

# axess-factors with one factor or protocol feature alone. Each feature names
# the dependencies its module uses (`totp` does not build without
# `axess-clock` when only `hotp` pulls it in); the default set hides that. The
# `jwt` family needs a crypto backend beside it. `testing` comes in beside
# each feature whose module it widens with a test double, so the doubles and
# their documentation build without the other features too. Keep in step
# with the `factor_isolation` job in ci.yml.
FACTOR_SETS=(
  "totp"
  "hotp"
  "password"
  "email_otp"
  "recovery_code"
  "fido2"
  "ldap"
  "mtls"
  "http-body"
  "social"
  "jwt,jwt-rust-crypto"
  "oidc,jwt-rust-crypto"
  "bearer,jwt-rust-crypto"
  "oauth,jwt-rust-crypto"
  "outbound-oauth,jwt-rust-crypto"
  "key-proof,jwt-rust-crypto"
  "jwt-svid,jwt-rust-crypto"
  "egress"
  "password,testing"
  "fido2,testing"
  "ldap,testing"
  "oauth,testing,jwt-rust-crypto"
  "key-proof,testing,jwt-rust-crypto"
  # The client assertion's RSA signature on the aws-lc backend alone.
  "outbound-oauth,jwt-aws-lc"
)

# Sets a user can name for one crate that the profiles above do not hold,
# each of which failed once: every target of the crate under them, with a
# first-party warning failing the set. `testing` without `authz` (a test of
# the Cedar bridge, a macro test's import), axess-identity without `serde`
# (a round trip in its unit tests), `delegated-exchange` without a store (a
# constant only the stored grant's tests read), `sqlx` alone (the id
# derives need the dependency), OAuth with `testing` but without `device`
# (an import only the device tests use), LDAP with `testing` but without
# `fido2` (imports only the FIDO2 withdrawal test uses), and `memory` and
# `sqlite` without `testing` (the `session_layer` bench, which requires those
# two, took its key from the `testing` module). Keep in step with the
# `crate_feature_sets` job in ci.yml.
CRATE_SETS=(
  "axess-identity|--no-default-features"
  "axess-identity|--no-default-features --features testing"
  "axess-core|--no-default-features --features testing"
  "axess-core|--no-default-features --features oauth,testing,jwt-rust-crypto"
  "axess-core|--no-default-features --features delegated-exchange,jwt-rust-crypto"
  "axess-core|--no-default-features --features sqlx"
  "axess-core|--no-default-features --features ldap,testing"
  "axess-core|--no-default-features --features memory,sqlite"
  "axess|--no-default-features --features testing"
)

# The client assertion with both backends compiled, where the provider in
# place signs: the test binary that installs one before axess does.
PROVIDER_SETS=(
  "outbound-oauth,jwt-aws-lc,jwt-rust-crypto"
)

# name | packages: clippy over every target of these packages, with
# `-D warnings`, under the features they unify to. Keep in step with the
# `clippy` job in ci.yml.
CLIPPY_SETS=(
  # axess-core without `mtls`, as an adopter's application builds it.
  "clippy-without-mtls|-p axess-example-oauth -p axess-example-fido2 -p axess-example-minimal"
)

failed=0

# Profiles named on the command line, or every profile.
wanted() {
  local name="$1"
  [ "${#PICK[@]}" -eq 0 ] && return 0
  local p
  for p in "${PICK[@]}"; do [ "$p" = "$name" ] && return 0; done
  return 1
}
PICK=("$@")

run() {
  local label="$1"; shift
  printf '  %-38s ' "$label"
  # `--message-format` is cargo's own, so it goes before a `--`: past it the
  # arguments are the compiler's.
  local cargo_args=() tool_args=() past=0 arg
  for arg in "$@"; do
    [ "$arg" = "--" ] && past=1
    if [ "$past" -eq 0 ]; then cargo_args+=("$arg"); else tool_args+=("$arg"); fi
  done
  local status=0
  out=$("${cargo_args[@]}" --message-format=short ${tool_args[@]+"${tool_args[@]}"} 2>&1) || status=1
  # A first-party warning in short format: `path.rs:line:col: warning: ...`
  # (dependencies' lints are capped by cargo and never print).
  if [ "$status" -eq 0 ] && ! grep -qE '^[^ ]+\.rs:[0-9]+:[0-9]+: warning' <<<"$out"; then
    echo "ok"
  else
    echo "FAILED"
    printf '%s\n' "$out" | grep -E "^[a-z].*(error|warning)|^error" | grep -v 'generated [0-9]* warning' | sed 's/^/      /' | sed -n 1,10p
    failed=1
  fi
}

for entry in "${LIB_SETS[@]}"; do
  name="${entry%%|*}"
  flags="${entry#*|}"
  wanted "$name" || continue
  # shellcheck disable=SC2086
  for pkg in axess-core axess; do
    run "$pkg --lib ($name)" cargo check -p "$pkg" --lib $flags
    run "$pkg --all-targets ($name)" cargo check -p "$pkg" --all-targets $flags
    run "$pkg doctests ($name)" cargo test -p "$pkg" --doc $flags
    run "$pkg rustdoc ($name)" cargo rustdoc -p "$pkg" --lib $flags -- -D warnings
  done
done

for entry in "${CLIPPY_SETS[@]}"; do
  name="${entry%%|*}"
  packages="${entry#*|}"
  wanted "$name" || continue
  # shellcheck disable=SC2086
  run "clippy --all-targets ($name)" cargo clippy $packages --all-targets -- -D warnings
done

# Each factor feature alone. Run with no profile names only: they are not
# core profiles.
if [ "${#PICK[@]}" -eq 0 ]; then
  for features in "${FACTOR_SETS[@]}"; do
    run "axess-factors --lib ($features alone)" \
      cargo check -p axess-factors --lib --no-default-features --features "$features"
    run "axess-factors --all-targets ($features alone)" \
      cargo check -p axess-factors --all-targets --no-default-features --features "$features"
    run "axess-factors doctests ($features alone)" \
      cargo test -p axess-factors --doc --no-default-features --features "$features"
    run "axess-factors rustdoc ($features alone)" \
      cargo rustdoc -p axess-factors --lib --no-default-features --features "$features" -- -D warnings
  done
  # The doctests and documentation of the other library crates, under each
  # of their features.
  run "doctests and rustdoc of the other library crates" ./scripts/doctest-crates.sh
  for entry in "${CRATE_SETS[@]}"; do
    crate="${entry%%|*}"
    flags="${entry#*|}"
    # shellcheck disable=SC2086
    run "$crate --all-targets ($flags)" cargo check -p "$crate" --all-targets $flags
    # shellcheck disable=SC2086
    run "$crate rustdoc ($flags)" cargo rustdoc -p "$crate" --lib $flags -- -D warnings
  done
fi

# The client assertion's tests on each backend alone: the workspace's test
# run has both backends on, so each backend's RSA signature alone runs only
# here and in CI's factor_isolation job.
if [ "${#PICK[@]}" -eq 0 ]; then
  for features in "${FACTOR_SETS[@]}"; do
    case "$features" in outbound-oauth*) ;; *) continue ;; esac
    run "axess-factors client_assertion tests ($features)" \
      cargo test -p axess-factors --lib --no-default-features --features "$features" client_assertion
  done
  for features in "${PROVIDER_SETS[@]}"; do
    run "axess-factors installed provider ($features)" \
      cargo test -p axess-factors --no-default-features --features "$features" \
        --test client_assertion_installed_provider
  done
  # The local IdP without `local-idp-rsa` refuses every RSA algorithm.
  run "axess-core local IdP RSA refused (local-idp)" \
    cargo test -p axess-core --lib --no-default-features --features local-idp,jwt-aws-lc \
      testing::local_idp::rsa_refused
fi

# Every target with the set the test job's integration tests are written
# for. `check` rather than `test --no-run`: same errors, no codegen or
# linking.
if [ "${#PICK[@]}" -eq 0 ]; then
  run "axess-core --all-targets (postgres,testing)" \
    cargo check -p axess-core --all-targets --features postgres,testing
fi

if [ "$failed" -ne 0 ]; then
  echo
  echo "ERROR: a feature set CI builds does not compile or document here, or clippy refuses it."
  echo "       Usually an item behind a \`#[cfg(feature = ..)]\` named from"
  echo "       code or a doc link that is not itself gated. Gate the use, or"
  echo "       move it."
  exit 1
fi

if [ "${#PICK[@]}" -eq 0 ]; then
  echo "check-feature-matrix: ${#LIB_SETS[@]} lib profiles and ${#FACTOR_SETS[@]} factor sets, every target, the doctests and the documentation of each, the doctests and documentation of the other library crates, every target and the documentation under ${#CRATE_SETS[@]} crate sets, and clippy over every target of the clippy sets (${#CLIPPY_SETS[@]}), all green."
else
  echo "check-feature-matrix: ${PICK[*]}: green."
fi
