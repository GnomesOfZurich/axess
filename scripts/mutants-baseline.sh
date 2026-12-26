#!/usr/bin/env bash
# axess: the unmutated baseline of the full mutation sweep, as each mutant
# is tested.
#
# Runs the tests of the default members with every feature under
# cargo-nextest's `mutants` profile (.config/nextest.toml), under the memory
# watch of scripts/mutants-memory-watch.sh (scripts/lib/mutants_memory.sh).
# A test that fails only under nextest, or that the watch kills, fails here
# by name rather than as a caught mutant in every shard. The baseline job of mutants.yml runs it,
# after building the tests.
#
# Usage: scripts/mutants-baseline.sh

set -euo pipefail

MEMORY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/mutants_memory.sh
. "$MEMORY_DIR/lib/mutants_memory.sh"

[ "$#" -eq 0 ] || { sed -n '2,13p' "$0" >&2; exit 64; }
memory_watch_start
status=0
cargo nextest run --all-features --profile mutants || status=$?
memory_watch_stop
exit "$status"
