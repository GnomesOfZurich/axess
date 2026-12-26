#!/usr/bin/env bash
# axess: walk every order in which a browser's requests can cross.
#
# axess-core/tests/session_orders walks the session layer, the store and the
# registry through every order of two and three requests. `cargo test` runs
# the short walks. The wide ones, in the module `wide_walks`, are ignored
# there: they take minutes each in an unoptimised build. This runs all of
# them, optimised and with the debug assertions on, in a target directory of
# its own, because the optimisation level rebuilds every dependency.
#
# .github/workflows/session-orders.yml runs it weekly, and the release
# preflight does. Run it after a change of the session layer's
# finish, of the login's claim or of the registry's part in either.
#
# The run is judged by scripts/check-test-log.sh: a run in which no wide walk
# passed is a refusal, not a pass over an empty run.
#
# Usage: ./scripts/walk-session-orders.sh [cargo test harness arguments]
#   e.g. ./scripts/walk-session-orders.sh --test-threads 3
set -euo pipefail
AXESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$AXESS_DIR/target}/session-orders"
export CARGO_PROFILE_DEV_OPT_LEVEL=2

# The compiler the results come from, at their head: rust-toolchain.toml
# names the stable channel, which moves, so a failure that a new release
# causes reads as one.
echo "Toolchain: $(rustc --version 2>&1); $(cargo --version 2>&1)"

log="$(mktemp -t axess-session-orders.XXXXXX)"
trap 'rm -f "$log"' EXIT
set +e
cargo test --manifest-path "$AXESS_DIR/Cargo.toml" -p axess-core --all-features \
  --test session_orders -- --include-ignored "$@" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
set -e
"$AXESS_DIR/scripts/check-test-log.sh" "$status" "$log" wide_walks
