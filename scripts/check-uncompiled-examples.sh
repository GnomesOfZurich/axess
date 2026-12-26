#!/usr/bin/env bash
# axess: every Rust block nothing compiles says why.
#
# A block marked `ignore` is prose that looks like code: it can name a
# function that was renamed, or never compile at all, with every gate green.
# The blocks of the book are doctests of `checks/book`, those of a doc
# comment are doctests of its crate, and this holds the rest to a reason:
#
#   - an `ignore` block without a reason on the line before its fence
#     (`<!-- not compiled: .. -->`, which no reader sees) is refused, unless
#     scripts/uncompiled-examples-baseline.txt counts it;
#   - the baseline is what was there when the check was written, a count for
#     each file. A file over its count fails, and so does one under it: lower
#     the count, or remove the line at zero, so that it only goes down;
#   - a chapter with a Rust block that checks/book/src/lib.rs does not include
#     is refused, since nothing would compile it.
#
# Read are the Markdown files under docs/, those beside the code in a `src/`
# (the documentation an item takes with `include_str!`), and the doc comments
# and attributes of every Rust file git lists. Not read are the pages under docs/production/migrating/:
# they show the code of releases that this tree is not, before and after.
# scripts/lib/uncompiled_examples.py says what a block is.
#
# Usage: ./scripts/check-uncompiled-examples.sh [--root DIR]
#   --root DIR  check the files under DIR instead of this repository's
#               (scripts/check-uncompiled-examples-tests.sh)

set -euo pipefail

AXESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$AXESS_DIR/scripts/lib"

if [ "${1:-}" = "--root" ]; then
  [ -d "${2:-}" ] || { echo "usage: $0 [--root DIR]" >&2; exit 2; }
  cd "$2"
  files() { find . -type f \( -name '*.rs' -o -name '*.md' \) | sed 's|^\./||' | sort; }
else
  [ $# -eq 0 ] || { echo "usage: $0 [--root DIR]" >&2; exit 2; }
  cd "$AXESS_DIR"
  files() { git ls-files --cached --others --exclude-standard --deduplicate '*.rs' '*.md'; }
fi

listed="$(files)"
python3 -I -B -c '
import os, re, sys

sys.path.insert(0, sys.argv[1])
from uncompiled_examples import skipped

BASELINE = "scripts/uncompiled-examples-baseline.txt"
BOOK = "checks/book/src/lib.rs"
bad = []

counted = {}
if os.path.exists(BASELINE):
    for number, line in enumerate(open(BASELINE, encoding="utf-8"), 1):
        line = line.split("#")[0].strip()
        if not line:
            continue
        m = re.fullmatch(r"(\S+) ([1-9]\d*)", line)
        if not m or m.group(1) in counted:
            bad.append(f"{BASELINE}:{number}: not `<file> <count>`, or a file named twice")
            continue
        counted[m.group(1)] = int(m.group(2))

book = open(BOOK, encoding="utf-8").read() if os.path.exists(BOOK) else ""
included = set(re.findall(r"include_str!\(\"(?:\.\./)+(docs/[^\"]+)\"\)", book))

read = blocks = reasoned = left = 0
for path in sys.stdin.read().split("\n"):
    page = path.startswith("docs/") and path.endswith(".md")
    beside = "/src/" in path and path.endswith(".md")
    if not (page or beside or path.endswith(".rs")) or path.startswith("docs/production/migrating/"):
        continue
    if not os.path.exists(path):
        continue
    read += 1
    found, total = skipped(path, open(path, encoding="utf-8").read())
    blocks += total
    if page and total and path not in included:
        bad.append(f"{path}: has a Rust block and is not included in {BOOK}")
    bare = [line for line, reason in found if reason is None]
    reasoned += len(found) - len(bare)
    left += len(bare)
    allowed = counted.pop(path, 0)
    if len(bare) > allowed:
        lines = ", ".join(map(str, bare))
        bad.append(f"{path}: {len(bare)} Rust block(s) marked ignore without a reason "
                   f"(allowed {allowed}), at line(s) {lines}")
    elif len(bare) < allowed:
        bad.append(f"{path}: {len(bare)} Rust block(s) marked ignore without a reason, and "
                   f"{BASELINE} counts {allowed}: lower it" + ("" if bare else " (remove the line)"))
for path in counted:
    bad.append(f"{BASELINE}: names {path}, which is not read")

if not blocks:
    bad.append("no Rust block read; nothing was checked")
if bad:
    print("\n".join(bad), file=sys.stderr)
    print("Let the block compile (hidden `# ` lines hold what the reader does not need, `no_run` "
          "what needs a server), or write `<!-- not compiled: why -->` on the line before its "
          "fence; see the header of scripts/check-uncompiled-examples.sh.", file=sys.stderr)
    sys.exit(1)
print(f"ok: {blocks} Rust block(s) in {read} file(s); {reasoned} not compiled for a reason they "
      f"give, {left} without one, which the baseline counts")
' "$LIB" <<<"$listed"
