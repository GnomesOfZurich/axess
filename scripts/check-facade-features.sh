#!/usr/bin/env bash
# axess: the facade with no feature chosen turns on nothing its features do.
#
# An application that takes `axess` with `default-features = false` chooses
# from the facade's own features: `authz`, `device`, `memory`, `fido2` and
# the rest, each of which turns on features of the workspace crates beneath
# it (`authz = ["axess-core/authz", "dep:cedar-policy"]`). A feature named on
# a dependency line is on whatever the depending crate's own features say,
# so when a line of the facade, or of a workspace crate it depends on, names
# one of those features, the choice is gone. 0.20.0's facade named `authz`
# and `device` on its axess-core line, and its macro crate named `device` on
# its own, so Cedar and the device module compiled into a build that turned
# both off. No compilation gate sees that: the build compiles with Cedar or
# without it.
#
# This reads the facade's tree with no feature chosen, along normal edges
# only (a dev-dependency turns on nothing in an adopter's build), and
# refuses:
#
#   - a feature `<crate>/<feature>` (or `<crate>?/<feature>`) that a feature
#     of the facade names, on in that tree;
#   - an optional dependency `dep:<crate>` that a feature of the facade
#     names, in that tree by any path. `cedar-policy` is one, so a tree that
#     passes compiles no Cedar.
#
# The features the facade's own dependency lines name are on in every
# build, so each must be in the tree. If one is not, the tree was not read
# as this check expects, and it fails rather than pass on nothing.
#
# The rule is in scripts/lib/facade_features.py, and its crafted cases are
# scripts/check-facade-features-tests.sh.
#
# Usage: ./scripts/check-facade-features.sh [--metadata FILE --tree FILE]
#   --metadata FILE  the JSON `cargo metadata --format-version 1 --no-deps`
#                    prints, in place of running it
#   --tree FILE      the text `cargo tree -p axess -e normal,features
#                    --no-default-features --prefix none` prints, in place
#                    of running it
#   The two go together, as the crafted cases give them.

set -euo pipefail

AXESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$AXESS_DIR/scripts/lib"
USAGE="usage: $0 [--metadata FILE --tree FILE]"

METADATA=""
TREE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --metadata) METADATA="${2:-}"; shift; shift || true ;;
    --tree) TREE="${2:-}"; shift; shift || true ;;
    *) echo "$USAGE" >&2; exit 2 ;;
  esac
done

if [ -n "$METADATA" ] || [ -n "$TREE" ]; then
  if [ ! -f "$METADATA" ] || [ ! -f "$TREE" ]; then
    echo "$USAGE" >&2
    exit 2
  fi
else
  cd "$AXESS_DIR"
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-facade-features.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
  METADATA="$WORK/metadata.json"
  TREE="$WORK/tree.txt"
  cargo metadata --format-version 1 --no-deps --locked > "$METADATA" 2>"$WORK/stderr" || {
    echo "ERROR: cargo metadata could not read the workspace:" >&2; cat "$WORK/stderr" >&2; exit 1; }
  cargo tree -p axess -e normal,features --no-default-features --prefix none --locked > "$TREE" 2>"$WORK/stderr" || {
    echo "ERROR: cargo tree failed for axess:" >&2; cat "$WORK/stderr" >&2; exit 1; }
fi

python3 -I -B -c "
import sys

sys.path.insert(0, sys.argv[1])
import facade_features

sys.exit(facade_features.rule(sys.argv[2], sys.argv[3]))
" "$LIB" "$METADATA" "$TREE"
