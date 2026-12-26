#!/usr/bin/env bash
# axess: crafted cases for `judge`, the judgement the crafted-case scripts
# share (scripts/lib/case_harness.sh).
#
# Each case hands judge a crafted result, with its error stream written
# where judge reads it, and checks the verdict: whether judge counted the
# case passed or failed. Nothing builds.
#
# Usage: ./scripts/case-harness-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-case-harness.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"

passed=0
failed=0

# verdict NAME WANTED WANTED_EXIT FRAGMENT EXIT OUTPUT ERRORS [UNWANTED]:
# judge counts the crafted result "pass" or "fail", as WANTED says. ERRORS
# is what the check wrote to its error stream.
verdict() {
  local name="$1" wanted="$2" got
  got="$(
    passed=0
    failed=0
    printf '%s' "$7" >"$WORK/stderr"
    judge "$name" "$3" "$4" "$5" "$6" "${8:-}" 2>/dev/null
    if [ "$passed" -eq 1 ] && [ "$failed" -eq 0 ]; then echo pass; else echo fail; fi
  )"
  if [ "$got" = "$wanted" ]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $name: judge counted the case '$got', not '$wanted'" >&2
  fi
}

OUT="first line
count_a=196
width_a=8
last line"

# A fragment of one line may stand anywhere in a line.
verdict "a fragment of one line passes inside a longer line" pass 0 "count_a" 0 "$OUT" ""
verdict "a fragment of one line that stands nowhere fails" fail 0 "count_b" 0 "$OUT" ""
verdict "the wanted exit is required" fail 1 "count_a" 0 "$OUT" ""
# A fragment of several lines passes only when each line is a whole line.
verdict "a fragment of several lines passes when each is a whole line" pass 0 "count_a=196
width_a=8" 0 "$OUT" ""
verdict "a fragment of several lines passes in another order than the output's" pass 0 "width_a=8
count_a=196" 0 "$OUT" ""
verdict "a fragment of several lines fails when one line stands nowhere" fail 0 "count_a=196
width_a=7" 0 "$OUT" ""
verdict "a fragment of several lines fails when one line is only part of a line" fail 0 "count_a=19
width_a=8" 0 "$OUT" ""
# The error stream.
verdict "a fragment on the error stream passes a case that wants a failure" pass 1 "refused" 1 "" "error: refused"
verdict "a case that wants success fails when the check wrote to its error stream" fail 0 "count_a" 0 "$OUT" "warning: odd"
verdict "a case that wants success passes when its fragment is on the error stream" pass 0 "warning: off" 0 "" "warning: off"
verdict "a fragment of several lines may take lines from both streams" pass 1 "count_a=196
error: refused" 1 "$OUT" "error: refused"
# The unwanted fragment.
verdict "an unwanted fragment that stands fails the case" fail 0 "count_a" 0 "$OUT" "" "width_a"
verdict "an unwanted fragment that stands nowhere passes the case" pass 0 "count_a" 0 "$OUT" "" "width_b"
verdict "an unwanted fragment of several lines fails the case when each is a whole line" fail 0 "count_a" 0 "$OUT" "" "first line
last line"
verdict "an unwanted fragment of several lines passes when one line stands nowhere" pass 0 "count_a" 0 "$OUT" "" "first line
width_a=7"

echo "case-harness crafted cases: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
