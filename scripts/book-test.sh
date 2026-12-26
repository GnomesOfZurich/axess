#!/usr/bin/env bash
# axess: compile and run the Rust blocks of the book.
#
# The blocks are the doctests of `checks/book`, whose modules take the
# chapters as their documentation: each block is compiled against the
# facade with the features the book documents, as an application would
# compile it, and run unless it is marked `no_run`. `mdbook test` is not
# used: it hands rustdoc a search path and no crate names, so
# `use axess::..` does not resolve in a block, and every block was marked
# `ignore` for it.
#
# The getting-started chapter includes examples/minimal region by region,
# so that crate is built here as well: its compiling is that chapter's code
# compiling.
#
# The CI "Book" job, the Docs workflow and the release preflight run this,
# so the three compile the book the same way. Which blocks may stay
# uncompiled is scripts/check-uncompiled-examples.sh's to say.
#
# Usage: ./scripts/book-test.sh [FILTER]
#   FILTER  run the blocks whose chapter's module path holds it, for
#           instance `identity::tenancy`

set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

[ $# -le 1 ] || { echo "usage: $0 [FILTER]" >&2; exit 2; }

cargo build --quiet -p axess-example-minimal

log="$(mktemp "${TMPDIR:-/tmp}/book-test.XXXXXX")"
trap 'rm -f -- "$log"' EXIT
cargo test -p axess-check-book --doc -- "$@" 2>&1 | tee "$log"

# The count says how many blocks of the book were compiled, so a pass over
# none of them cannot read as coverage.
compiled="$(grep -cE '^test .*docs/.*\.\.\. ok$' "$log" || true)"
if [ "$compiled" -eq 0 ]; then
  echo "ERROR: no Rust block of the book was compiled." >&2
  exit 1
fi
echo "OK: examples/minimal builds; $compiled Rust block(s) of the book compiled."
