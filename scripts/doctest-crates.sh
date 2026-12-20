#!/usr/bin/env bash
# axess: the doctests and documentation of the library crates outside the
# feature matrix's profiles, under each of their features.
#
# A doc example is compiled only by a test run, and the workspace's test run
# has every feature on, so an example that names an item of a feature it is
# not gated on breaks only in a build without that feature. A doc link to an
# item of a feature it is not gated on resolves in scripts/check-doc-links.sh
# and on docs.rs, which have every feature on, and is broken in the same
# builds. This runs the doctests of each crate below without its default
# features, with them, and with each feature alone, and builds its
# documentation under the same sets with warnings denied (`cargo rustdoc --
# -D warnings`; axess-factors' under its factor sets only). axess-core and
# the facade run both under each profile of scripts/check-feature-matrix.sh,
# and axess-factors under each factor set; the matrix runs this script too,
# and CI runs it in one row of its feature isolation job.
#
# Usage: ./scripts/doctest-crates.sh [cargo argument ...]
#   Each argument is passed to every cargo test and cargo rustdoc (the
#   matrix passes --message-format=short). Exits 1 if any run fails, after
#   running all.

set -uo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1

# crate|features, each feature run alone.
CRATES=(
  "axess-cache|"
  "axess-clock|testing serde"
  "axess-events|serde rkyv full"
  "axess-identity|serde rkyv testing sqlx full"
  "axess-rng|testing numeric"
  "axess-strings|serde rkyv full"
  "axess-testing|"
  "axess-factors|"
)

failed=0
runs=0
docs=0

# One set of a crate: its doctests, then its documentation with warnings
# denied. axess-factors documents under the matrix's factor sets instead.
crate_set() {
  local pkg="$1" label="$2"
  shift 2
  echo "== $pkg: $label"
  runs=$((runs + 1))
  cargo test -p "$pkg" --doc "$@" ${CARGO_ARGS[@]+"${CARGO_ARGS[@]}"} \
    || { echo "FAILED: $pkg doctests with $label"; failed=1; }
  [ "$pkg" = axess-factors ] && return
  docs=$((docs + 1))
  cargo rustdoc -p "$pkg" --lib "$@" ${CARGO_ARGS[@]+"${CARGO_ARGS[@]}"} -- -D warnings \
    || { echo "FAILED: $pkg rustdoc with $label"; failed=1; }
}

CARGO_ARGS=("$@")
for entry in "${CRATES[@]}"; do
  pkg="${entry%%|*}"
  read -r -a features <<<"${entry#*|}"
  crate_set "$pkg" "no default features" --no-default-features
  crate_set "$pkg" "default features"
  for feature in ${features[@]+"${features[@]}"}; do
    crate_set "$pkg" "$feature alone" --no-default-features --features "$feature"
  done
done

if [ "$failed" -ne 0 ]; then
  echo "ERROR: a doc example does not compile, or fails, or a doc link does not resolve, in a"
  echo "       build without a feature it needs. Gate the example on that feature (a cfg_attr"
  echo "       on the doc line that opens it), or write it to need none; write the link in a"
  echo "       cfg_attr doc line for the feature, with plain code for the build without it."
  exit 1
fi
echo "doctest-crates: $runs doctest runs of ${#CRATES[@]} crates and $docs documentation builds, all green."
