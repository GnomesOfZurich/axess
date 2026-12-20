#!/usr/bin/env bash
# axess: crafted cases for scripts/check-release-branch.sh.
#
# The check runs in a git repository under a temporary root whose branches
# stand under refs/remotes/origin/, as the release workflow's fetch leaves
# them: main, two patch lines, a feature branch, release/next, and branches
# named like a patch line that are not of the release/X.Y.x form. Each case
# puts HEAD on a commit, as the checkout of the tag does, and asserts the
# exit status, a fragment of the output and the on_main line the check
# wrote to $GITHUB_OUTPUT (none, for a refusal before main is judged). A
# refusal speaks in its ::error:: line alone, so a case that wants one also
# wants nothing on the error stream.
#
# Usage: ./scripts/check-release-branch-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="${CHECK:-$SCRIPT_DIR/check-release-branch.sh}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-release-branch-tests.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GITHUB_OUTPUT

passed=0
failed=0

# The repository. main: M0, then M1. Patch lines cut from M0:
# release/1.0.x with L1, release/1.1.x with L2. Branches cut from M0 with a
# commit of their own each: feature/x (F1), release/next (X1), and
# release/1.0 (N1), release/1.0.x-rc (N2), release/v1.0.x (N3), which are
# named like a patch line but are not one. Tags: v1.1.0 on M1, v1.0.0 on
# M0, v1.0.1 on L1, v1.0.2 annotated on L1, and one on each other commit.
REPO="$WORK/repo"
git init -q -b main "$REPO"
cd "$REPO" || exit 1
git config user.name cases
git config user.email cases@example.org
git config commit.gpgsign false
git config tag.gpgsign false
commit() { # commit MESSAGE: a commit on the current branch with a file of its own
  printf '%s\n' "$1" > "$1.txt"
  git add "$1.txt"
  git commit -q -m "$1"
  git rev-parse HEAD
}
# from BASE MESSAGE: a commit whose parent is BASE, on no local branch.
from() {
  git commit-tree "$1^{tree}" -p "$1" -m "$2"
}
M0="$(commit m0)"
M1="$(commit m1)"
L1="$(from "$M0" l1)"
L2="$(from "$M0" l2)"
F1="$(from "$M0" f1)"
X1="$(from "$M0" x1)"
N1="$(from "$M0" n1)"
N2="$(from "$M0" n2)"
N3="$(from "$M0" n3)"
git update-ref refs/remotes/origin/main "$M1"
git update-ref refs/remotes/origin/release/1.0.x "$L1"
git update-ref refs/remotes/origin/release/1.1.x "$L2"
git update-ref refs/remotes/origin/feature/x "$F1"
git update-ref refs/remotes/origin/release/next "$X1"
git update-ref refs/remotes/origin/release/1.0 "$N1"
git update-ref refs/remotes/origin/release/1.0.x-rc "$N2"
git update-ref refs/remotes/origin/release/v1.0.x "$N3"
git tag v1.1.0 "$M1"
git tag v1.0.0 "$M0"
git tag v1.0.1 "$L1"
git tag -a v1.0.2 -m "an annotated tag" "$L1"
git tag v2.0.0-f "$F1"
git tag v2.0.0-x "$X1"
git tag v2.0.0-n1 "$N1"
git tag v2.0.0-n2 "$N2"
git tag v2.0.0-n3 "$N3"

# at COMMIT: HEAD on COMMIT, detached, as the checkout of a tag leaves it.
at() {
  git update-ref --no-deref HEAD "$1"
}

# case_ NAME EXPECTED_EXIT FRAGMENT ON_MAIN ARGS...: run the check with ARGS
# and $GITHUB_OUTPUT a fresh file. ON_MAIN is the value the check must
# write as on_main, or "" when it must write no line at all. A case that
# wants exit 1 also counts whether the error stream stayed empty.
case_() {
  local name="$1" want="$2" fragment="$3" on_main="$4" line out status written
  shift 4
  : > "$WORK/output"
  out="$(GITHUB_OUTPUT="$WORK/output" "$CHECK" "$@" 2>"$WORK/stderr")"
  status=$?
  judge "$name" "$want" "$fragment" "$status" "$out"
  written="$(cat "$WORK/output")"
  line="no line"
  [ -z "$on_main" ] || line="on_main=$on_main"
  if [ "$written" = "${on_main:+on_main=$on_main}" ]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted $line in GITHUB_OUTPUT, got:" >&2
    printf '%s\n' "${written:-(nothing)}" | sed 's/^/    /' >&2
  fi
  [ "$want" -eq 1 ] || return 0
  if [ -s "$WORK/stderr" ]; then
    failed=$((failed + 1))
    echo "FAIL: $name: wanted nothing on the error stream, got:" >&2
    sed 's/^/    /' "$WORK/stderr" >&2
  else
    passed=$((passed + 1))
  fi
}

# ── Admitted ──────────────────────────────────────────────────────
at "$M1"
case_ "a tag on main is admitted" 0 "OK: v1.1.0 ($M1) is on main." true v1.1.0
at "$L1"
case_ "a tag on a release/X.Y.x line alone is admitted, not on main" 0 "OK: v1.0.1 ($L1) is on release/1.0.x." false v1.0.1
at "$M0"
case_ "a tag on main and on lines is admitted, on main, with every branch named" 0 \
  "OK: v1.0.0 ($M0) is on main, release/1.0.x, release/1.1.x." true v1.0.0
at "$L1"
case_ "an annotated tag is judged by the commit it names" 0 "OK: v1.0.2 ($L1) is on release/1.0.x." false v1.0.2

# ── Refused ───────────────────────────────────────────────────────
at "$F1"
case_ "a tag on a feature branch alone is refused" 1 \
  "::error::refused: v2.0.0-f ($F1) is on neither main nor a release/X.Y.x branch." false v2.0.0-f
at "$X1"
case_ "a tag on release/next alone is refused" 1 "::error::refused: v2.0.0-x ($X1) is on neither main" false v2.0.0-x
at "$N1"
case_ "a tag on release/1.0, with no .x, is refused" 1 "::error::refused: v2.0.0-n1 ($N1) is on neither main" false v2.0.0-n1
at "$N2"
case_ "a tag on release/1.0.x-rc, with a suffix, is refused" 1 "::error::refused: v2.0.0-n2 ($N2) is on neither main" false v2.0.0-n2
at "$N3"
case_ "a tag on release/v1.0.x, with a v, is refused" 1 "::error::refused: v2.0.0-n3 ($N3) is on neither main" false v2.0.0-n3
at "$M1"
case_ "a checkout that is not the tag's commit is refused before any branch is read" 1 \
  "::error::refused: the checkout is $M1, not the commit of v1.0.1 ($L1)." "" v1.0.1
case_ "a checkout of another commit is refused for an annotated tag too" 1 \
  "::error::refused: the checkout is $M1, not the commit of v1.0.2 ($L1)." "" v1.0.2
case_ "a tag the checkout does not hold is refused" 1 "::error::refused: the checkout holds no tag v9.9.9." "" v9.9.9
git tag v2.0.0-tree "$M1^{tree}"
git tag v2.0.0-blob "$(git rev-parse "$M1:m1.txt")"
case_ "a tag on a tree is refused as naming no commit" 1 \
  "::error::refused: the tag v2.0.0-tree names no commit." "" v2.0.0-tree
case_ "a tag on a blob is refused as naming no commit" 1 \
  "::error::refused: the tag v2.0.0-blob names no commit." "" v2.0.0-blob
# ── Names that shadow a branch ────────────────────────────────────
# git reads a short name as a tag before a remote-tracking branch, so a tag
# or a local branch named origin/main or origin/release/1.0.x would stand
# for the branch if the check read the short name. Each is planted by its
# full name.
git update-ref refs/tags/origin/main "$F1"
at "$F1"
case_ "a tag named origin/main on another commit does not put that commit on main" 1 \
  "::error::refused: v2.0.0-f ($F1) is on neither main" false v2.0.0-f
at "$M1"
case_ "and a tag on main is still admitted" 0 "OK: v1.1.0 ($M1) is on main." true v1.1.0
git update-ref -d refs/tags/origin/main
git update-ref refs/heads/origin/main "$F1"
at "$F1"
case_ "a local branch named origin/main does not put its commit on main" 1 \
  "::error::refused: v2.0.0-f ($F1) is on neither main" false v2.0.0-f
git update-ref -d refs/heads/origin/main
git update-ref refs/tags/origin/release/1.0.x "$F1"
at "$L1"
case_ "a tag named like a patch line does not hide the line" 0 "OK: v1.0.1 ($L1) is on release/1.0.x." false v1.0.1
at "$F1"
case_ "nor puts its own commit on the line" 1 "::error::refused: v2.0.0-f ($F1) is on neither main" false v2.0.0-f
git update-ref -d refs/tags/origin/release/1.0.x

# ── Not a tag name ────────────────────────────────────────────────
# The argument is a tag's name, so revision syntax that would read another
# commit through it is refused before any ref is read.
at "$M0"
case_ "a tag name with ~1 is a usage error, not the commit before the tag" 2 \
  "v1.0.1~1 is not a tag name" "" "v1.0.1~1"
case_ "a tag name with ^ is a usage error, not the parent of the tag" 2 \
  "v1.0.1^ is not a tag name" "" "v1.0.1^"

case_ "no tag is a usage error" 2 "usage:" ""
case_ "two tags are a usage error" 2 "usage:" "" v1.0.1 v1.0.2

echo "check-release-branch crafted cases: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
