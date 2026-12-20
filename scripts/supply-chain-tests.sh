#!/usr/bin/env bash
# axess: crafted cases for the cargo-deny checks, the geiger step and the
# age of the advisory databases in scripts/supply-chain.sh.
#
# The cargo-deny checks (scripts/lib/deny_checks.sh, which the script and
# CI's Security Audit job source too): the version floor, read from the
# output of `cargo deny --version`, and the advisory ids read from an ignore
# list, in its plain form (cargo-audit's) and in its scoped form
# (cargo-deny's `{ id = ..., allow = [...] }`). A cargo-deny below the floor
# cannot read deny.toml, so the floor is refused by name; an id the reader
# missed in one form would let the two lists part unseen. And the control
# readings of the scoped ignores: the two copies of deny.toml they write
# (a dependent left out of each list, a crate that depends on nothing added
# to each), and what is made of cargo-deny's answers on each copy, so a
# reading that would pass a cargo-deny ignoring the lists is a failed case.
# The control reading of the bans rule: the copy of deny.toml without the
# exact skip of rsa 0.9.10, and what is made of cargo-deny's answer on it,
# so a reading that would pass a duplicate the skips do not name, or one
# that failed on another crate, is a failed case.
#
# The geiger step: how a step reports (scripts/lib/supply_chain_steps.sh,
# which the script sources too), what is read from geiger's report, and the
# target directory geiger builds into. A step whose tool was missing, failed
# or counted nothing is never OK: it fails, or under the informational rule
# says it failed and why the gate goes on; geiger runs in a target directory
# made for the call, never the one the environment names, and removed after.
#
# The age of the advisory databases (scripts/check-advisory-db-fresh.sh):
# a clone cargo audit or cargo deny read is refused when its last fetch is
# more than a day old, when it was never fetched, when its checkout is
# behind its fetch, or when it cannot be found or told apart; a pass names
# the commit each tool read. The age is the fetch's, never the newest
# commit's. scripts/supply-chain.sh runs the check as a step after the
# cargo audit and cargo deny steps.
#
# Usage: ./scripts/supply-chain-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"

# The predicates the script and the workflow source.
# shellcheck source=lib/deny_checks.sh
. "$SCRIPT_DIR/lib/deny_checks.sh"
if ! declare -f deny_version_ok >/dev/null || ! declare -f advisory_ids >/dev/null \
   || ! declare -f ignore_lists_agree >/dev/null || ! declare -f scope_controls >/dev/null \
   || ! declare -f scoped_readings_hold >/dev/null || ! declare -f skip_control >/dev/null \
   || ! declare -f skip_reading_holds >/dev/null; then
  echo "FAIL: scripts/lib/deny_checks.sh does not define deny_version_ok, advisory_ids, ignore_lists_agree, scope_controls, scoped_readings_hold, skip_control and skip_reading_holds" >&2
  exit 1
fi
if ! grep -q '^\. "\$ROOT/scripts/lib/deny_checks.sh"$' "$SCRIPT_DIR/supply-chain.sh"; then
  echo "FAIL: scripts/supply-chain.sh does not source scripts/lib/deny_checks.sh" >&2
  exit 1
fi
# The lines of scripts/supply-chain.sh that run cargo-deny on the copies
# and hand its answers to scoped_readings_hold, which the cases below hold.
for line in '  if ! names=$(scope_controls deny.toml "$dir"); then rm -rf "$dir"; return 1; fi' \
  '  unnamed_out=$(cargo deny --color never --config "$dir/unnamed.toml" check advisories 2>&1)' \
  '  stale_out=$(cargo deny --color never --config "$dir/stale.toml" check advisories --deny advisory-ignore-allowed-dependent-missing 2>&1)' \
  '  scoped_readings_hold "$names" "$unnamed_status" "$unnamed_out" "$stale_status" "$stale_out"' \
  'step "cargo deny holds each advisory ignore to the crates it names (control readings)" scoped_ignores_hold' \
  '  if ! skip_control deny.toml "$dir/unskipped.toml"; then rm -rf "$dir"; return 1; fi' \
  '  out=$(cargo deny --color never --config "$dir/unskipped.toml" check bans 2>&1)' \
  '  skip_reading_holds "$status" "$out"' \
  'step "cargo deny refuses a duplicate no entry names (control reading)" bans_rule_holds'; do
  if ! grep -qxF -- "$line" "$SCRIPT_DIR/supply-chain.sh"; then
    echo "FAIL: scripts/supply-chain.sh no longer holds the control readings' line: $line" >&2
    exit 1
  fi
done
if ! grep -qF '. scripts/lib/deny_checks.sh && ignore_lists_agree deny.toml .cargo/audit.toml' "$REPO_DIR/.github/workflows/ci.yml"; then
  echo "FAIL: CI's Security Audit job does not compare the ignore lists through scripts/lib/deny_checks.sh" >&2
  exit 1
fi

passed=0
failed=0
case_() { # case NAME WANT(0 holds, 1 not) RC
  local name="$1" want="$2" rc="$3"
  if [ "$rc" -eq "$want" ]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted $want, got $rc" >&2
  fi
}
version_case() { # version_case NAME WANT OUTPUT
  local rc
  deny_version_ok "$3"; rc=$?
  case_ "$1" "$2" "$rc"
}

version_case "the pinned release meets the floor" 0 "cargo-deny 0.22.3"
version_case "the first release that reads a scoped ignore meets the floor" 0 "cargo-deny 0.21.0"
version_case "a minor number past 99 meets the floor" 0 "cargo-deny 0.100.0"
version_case "a later major release meets the floor" 0 "cargo-deny 1.0.0"
version_case "the release before the floor is refused" 1 "cargo-deny 0.20.2"
version_case "a release that read no CVSS 4.0 is refused" 1 "cargo-deny 0.18.6"
version_case "a patch number at the floor's minor is not read as the minor" 1 "cargo-deny 0.3.21"
version_case "a missing subcommand is refused" 1 "error: no such command: \`deny\`"
version_case "no output is refused" 1 ""

WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-supply-chain.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
ids_case() { # ids_case NAME WANT(ids, one per line) FILE-CONTENT
  local got
  printf '%s\n' "$3" > "$WORK/list.toml"
  got="$(advisory_ids "$WORK/list.toml")"
  if [ "$got" = "$2" ]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $1: wanted [$2], got [$got]" >&2
  fi
}

ids_case "a plain entry is read" "RUSTSEC-2023-0071" '    "RUSTSEC-2023-0071",'
ids_case "a scoped entry is read" "RUSTSEC-2026-0543" \
  '    { id = "RUSTSEC-2026-0543", allow = ["axess-clock", "oauth2"] },'
ids_case "both forms in one list are read and sorted" "RUSTSEC-2023-0071
RUSTSEC-2026-0543" 'ignore = [
    { id = "RUSTSEC-2026-0543", allow = ["oauth2"] },
    "RUSTSEC-2023-0071",
]'
ids_case "an id named in a comment is not an entry" "" '    # rsa 0.9: Marvin Attack (RUSTSEC-2023-0071), see "RUSTSEC-2023-0071"'
ids_case "an entry commented out is not an entry" "" '    # "RUSTSEC-2023-0071",'
ids_case "an id as another key's value is not an entry" "" '    { crate = "RUSTSEC-2023-0071" },'

printf '%s\n' 'ignore = [' '    { id = "RUSTSEC-2023-0071", allow = ["openidconnect"] },' \
  '    "RUSTSEC-2026-0543",' ']' > "$WORK/deny.toml"
printf '%s\n' 'ignore = [' '    "RUSTSEC-2026-0543",' '    "RUSTSEC-2023-0071",' ']' > "$WORK/audit.toml"
ignore_lists_agree "$WORK/deny.toml" "$WORK/audit.toml" >/dev/null
case_ "a scoped list and a plain list with the same ids agree" 0 $?
printf '%s\n' 'ignore = [' '    "RUSTSEC-2026-0543",' ']' > "$WORK/audit.toml"
ignore_lists_agree "$WORK/deny.toml" "$WORK/audit.toml" >/dev/null
case_ "a scoped id missing from the plain list parts them" 1 $?

# ── The control readings of the scoped ignores ───────────────────────────────

# The copies scope_controls writes of the repository's deny.toml: each
# scoped list, and no other line, changes in each copy.
mkdir "$WORK/scope"
names="$(scope_controls "$REPO_DIR/deny.toml" "$WORK/scope")"
case_ "the repository's deny.toml has scoped ignores to control" 0 $?
lists="$(advisory_ids "$REPO_DIR/deny.toml" | grep -c .)"
equal() { # equal NAME GOT WANTED
  if [ "$2" = "$3" ]; then
    case_ "$1" 0 0
  else
    case_ "$1" 0 1
    echo "  got [$2], wanted [$3]" >&2
  fi
}
equal "the name each scoped ignore loses is printed" "$(grep -c . <<<"$names")" "$lists"
equal "the unnamed copy changes one line for each list and no other" \
  "$(diff "$REPO_DIR/deny.toml" "$WORK/scope/unnamed.toml" | grep -c '^>')" "$lists"
equal "the unnamed copy names the control crate first in each list" \
  "$(grep -cE "^${SCOPED_ENTRY}\"${SCOPE_CONTROL_CRATE}\"" "$WORK/scope/unnamed.toml")" "$lists"
equal "the stale copy changes one line for each list and no other" \
  "$(diff "$REPO_DIR/deny.toml" "$WORK/scope/stale.toml" | grep -c '^>')" "$lists"
equal "the stale copy adds the control crate to each list" \
  "$(grep -cE "^${SCOPED_ENTRY}\"${SCOPE_CONTROL_CRATE}\", \"" "$WORK/scope/stale.toml")" "$lists"

scope_case() { # scope_case NAME WANT FILE-CONTENT
  rm -f "$WORK/scope/"*.toml
  printf '%s\n' "$3" > "$WORK/scope-in.toml"
  scope_controls "$WORK/scope-in.toml" "$WORK/scope" >/dev/null 2>&1
  case_ "$1" "$2" $?
}
scope_case "a list of one name is replaced, never emptied" 0 \
  '    { id = "RUSTSEC-2023-0071", allow = ["openidconnect"] },'
grep -qxF '    { id = "RUSTSEC-2023-0071", allow = ["axess-strings"] },' "$WORK/scope/unnamed.toml"
case_ "the unnamed copy of a list of one name allows the control crate alone" 0 $?
scope_case "an ignore with no allow list beside a scoped one is refused" 1 'ignore = [
    { id = "RUSTSEC-2023-0071", allow = ["openidconnect"] },
    "RUSTSEC-2026-0543",
]'
scope_case "a file with no ignore is refused" 1 'ignore = []'
scope_case "a list that names the control crate is refused" 1 \
  '    { id = "RUSTSEC-2026-0543", allow = ["axess-strings", "oauth2"] },'
equal "a refused file leaves no copy behind" "$(find "$WORK/scope" -name '*.toml' | grep -c .)" 0

# What scoped_readings_hold makes of cargo-deny's answers on the two
# copies, in the form cargo-deny 0.22.3 writes them
# (src/advisories/diags.rs), for a deny.toml whose lists lose openidconnect
# and axess-clock.
NAMES='openidconnect
axess-clock'
DISALLOWED_OIDC="warning[advisory-ignore-disallowed-dependent]: direct dependent 'openidconnect = 4.1.0' was not explicitly allowed"
DISALLOWED_CLOCK="warning[advisory-ignore-disallowed-dependent]: direct dependent 'axess-clock = 0.21.0' was not explicitly allowed"
NOT_FOUND="error[advisory-ignore-allowed-dependent-missing]: direct dependency not found"
hold_case() { # hold_case NAME WANT UNNAMED-STATUS UNNAMED-OUT STALE-STATUS STALE-OUT
  scoped_readings_hold "$NAMES" "$3" "$4" "$5" "$6" >/dev/null 2>&1
  case_ "$1" "$2" $?
}
hold_case "both copies refused for each list holds" 0 \
  1 "$DISALLOWED_OIDC
$DISALLOWED_CLOCK" 1 "$NOT_FOUND
$NOT_FOUND"
hold_case "an unnamed copy that passes fails the readings" 1 \
  0 "" 1 "$NOT_FOUND
$NOT_FOUND"
hold_case "an unnamed copy whose dependents are only warned of, with a passing status, fails the readings" 1 \
  0 "$DISALLOWED_OIDC
$DISALLOWED_CLOCK" 1 "$NOT_FOUND
$NOT_FOUND"
hold_case "a stale copy whose names are only warned of, with a passing status, fails the readings" 1 \
  1 "$DISALLOWED_OIDC
$DISALLOWED_CLOCK" 0 "${NOT_FOUND/error/warning}
${NOT_FOUND/error/warning}"
hold_case "an unnamed copy refused for one crate only fails the readings" 1 \
  1 "$DISALLOWED_OIDC" 1 "$NOT_FOUND
$NOT_FOUND"
hold_case "a stale copy that passes fails the readings" 1 \
  1 "$DISALLOWED_OIDC
$DISALLOWED_CLOCK" 0 ""
hold_case "a stale copy refused for one list only fails the readings" 1 \
  1 "$DISALLOWED_OIDC
$DISALLOWED_CLOCK" 1 "$NOT_FOUND"
hold_case "a dependent named under another version string still counts by name" 0 \
  1 "${DISALLOWED_OIDC/4.1.0/4.2.0}
$DISALLOWED_CLOCK" 1 "$NOT_FOUND
$NOT_FOUND"

# ── The control reading of the bans rule ─────────────────────────────────────

# The copy skip_control writes of the repository's deny.toml: the exact skip
# of SKIP_CONTROL_SPEC, and no other line, is gone.
skip_control "$REPO_DIR/deny.toml" "$WORK/unskipped.toml"
case_ "the repository's deny.toml has the skip the bans reading drops" 0 $?
equal "the bans copy drops one line and changes no other" \
  "$(diff "$REPO_DIR/deny.toml" "$WORK/unskipped.toml" | grep -c '^[<>]')" 1
equal "the line it drops is the exact skip of $SKIP_CONTROL_SPEC" \
  "$(diff "$REPO_DIR/deny.toml" "$WORK/unskipped.toml" | grep -c "^< *{ crate = \"$SKIP_CONTROL_SPEC\",")" 1
skip_case() { # skip_case NAME WANT FILE-CONTENT
  rm -f "$WORK/unskipped.toml"
  printf '%s\n' "$3" > "$WORK/skip-in.toml"
  skip_control "$WORK/skip-in.toml" "$WORK/unskipped.toml" >/dev/null 2>&1
  case_ "$1" "$2" $?
}
skip_case "a file with the skip writes the copy" 0 'skip = [
    { crate = "rsa@0.9.10", reason = "openidconnect" },
    { crate = "rand@0.8.8", reason = "oauth2" },
]'
grep -qxF '    { crate = "rand@0.8.8", reason = "oauth2" },' "$WORK/unskipped.toml"
case_ "the copy keeps the other skips" 0 $?
skip_case "a file without the skip is refused" 1 'skip = [
    { crate = "rand@0.8.8", reason = "oauth2" },
]'
equal "a refused file leaves no bans copy behind" "$([ -e "$WORK/unskipped.toml" ] && echo yes || echo no)" no
skip_case "a skip of the crate at another version is not the skip" 1 \
  '    { crate = "rsa@0.9.9", reason = "openidconnect" },'
skip_case "a skip commented out is not the skip" 1 \
  '    # { crate = "rsa@0.9.10", reason = "openidconnect" },'
skip_case "a skip-tree root of the same spec is not the skip" 1 'skip-tree = [
    { crate = "rsa@0.9.10", reason = "openidconnect" },
]'
skip_case "the skip named twice is refused" 1 'skip = [
    { crate = "rsa@0.9.10", reason = "openidconnect" },
    { crate = "rsa@0.9.10", reason = "again" },
]'

# What skip_reading_holds makes of cargo-deny's answer on the copy, in the
# form cargo-deny 0.22.3 writes a duplicate (src/bans/diags.rs, Duplicates).
DUP_RSA="error[duplicate]: found 2 duplicate entries for crate 'rsa'"
DUP_RAND="error[duplicate]: found 2 duplicate entries for crate 'rand'"
reading_case() { # reading_case NAME WANT STATUS OUTPUT
  skip_reading_holds "$3" "$4" >/dev/null 2>&1
  case_ "$1" "$2" $?
}
reading_case "a failed check that names rsa alone holds" 0 1 "$DUP_RSA"
reading_case "a check that passes fails the reading" 1 0 ""
reading_case "a duplicate of rsa only warned of fails the reading" 1 0 "${DUP_RSA/error/warning}"
reading_case "a failed check on another crate fails the reading" 1 1 "$DUP_RAND"
reading_case "a failed check on rsa and another crate fails the reading" 1 1 "$DUP_RSA
$DUP_RAND"
reading_case "a failure that names no duplicate fails the reading" 1 1 "error[banned]: crate 'rsa = 0.9.10' is explicitly banned"
reading_case "a crate whose name ends in rsa is not rsa" 1 1 "error[duplicate]: found 2 duplicate entries for crate 'fake-rsa'"
reading_case "three versions of rsa still name rsa" 0 1 "error[duplicate]: found 3 duplicate entries for crate 'rsa'"

# ── The geiger step ──────────────────────────────────────────────────────────

# shellcheck source=lib/supply_chain_steps.sh
. "$SCRIPT_DIR/lib/supply_chain_steps.sh"
if ! declare -f step >/dev/null || ! declare -f informational >/dev/null \
   || ! declare -f geiger_crate >/dev/null || ! declare -f geiger_count >/dev/null; then
  echo "FAIL: scripts/lib/supply_chain_steps.sh does not define step, informational, geiger_crate and geiger_count" >&2
  exit 1
fi
for line in '. "$ROOT/scripts/lib/supply_chain_steps.sh"' \
  'geiger_run() { (cd "$1" && CARGO_TARGET_DIR="$2" cargo geiger --output-format Ratio); }' \
  'geiger() { geiger_count "${GEIGER_CRATES[@]}"; }' \
  'step "cargo geiger (unsafe usage)" informational geiger geiger "$GEIGER_REASON"'; do
  if ! grep -qxF -- "$line" "$SCRIPT_DIR/supply-chain.sh"; then
    echo "FAIL: scripts/supply-chain.sh lacks the line: $line" >&2
    exit 1
  fi
done

# expect NAME WANT_STATUS STATUS OUTPUT FRAGMENT [UNWANTED]: count one case.
expect() {
  local name="$1" want="$2" status="$3" out="$4" fragment="$5" unwanted="${6:-}"
  if [ "$status" -eq "$want" ] && grep -qF -- "$fragment" <<<"$out" \
     && { [ -z "$unwanted" ] || ! grep -qF -- "$unwanted" <<<"$out"; }; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted status $want with '$fragment'${unwanted:+ and without '$unwanted'}, got $status:" >&2
    printf '%s\n' "$out" | sed 's/^/    /' >&2
  fi
}

ROW='    0/0=0.00%    0/0=0.00%    1/2=50.00%    0/0=0.00%    3/4=75.00%  '
DEP_ROW='    9/9=100.00%  0/0=0.00%    0/0=0.00%    0/0=0.00%    0/0=0.00%  '
STALE='    Checking axess-strings v0.20.0 (/repo/axess-strings)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.23s
error: Io(Os { code: 2, kind: NotFound, message: "No such file or directory" }, "/repo/axess-core/tests/gone.rs")'

out=$(geiger_crate axess-strings "$DEP_ROW
$ROW" 0); expect "a counted crate prints its own row, the last" 0 $? "$out" "axess-strings: $ROW" "$DEP_ROW"
out=$(geiger_crate axess-strings "$STALE" 1); expect "geiger stopped on stale dep-info counts nothing and fails" 1 $? "$out" "axess-strings: cargo geiger counted nothing (exit 1): error: Io(Os { code: 2"
out=$(geiger_crate axess-strings "" 0); expect "an empty report fails even with exit 0" 1 $? "$out" "counted nothing (exit 0): no error line, and the report holds no row of ratios"
out=$(geiger_crate axess-strings "$ROW
error: could not parse src/odd.rs" 1); expect "an error after counting fails and names it" 1 $? "$out" "cargo geiger exited 1 after counting: error: could not parse src/odd.rs"
out=$(geiger_crate axess-core "$ROW
error: Found 209 warnings" 1); expect "geiger's summary of warnings after the row is a count, with the number" 0 $? "$out" "axess-core: counted, with 209 geiger warning(s)" "::error::"
out=$(geiger_crate axess-core "$ROW
error: Found 1 warning" 1); expect "one warning is a count too" 0 $? "$out" "counted, with 1 geiger warning(s)"
out=$(geiger_crate axess-core "error: Found 3 warnings" 1); expect "a summary of warnings with no row counts nothing" 1 $? "$out" "axess-core: cargo geiger counted nothing (exit 1): error: Found 3 warnings"
out=$(geiger_crate axess-core "$ROW
error: Found 3 warnings and a parse error" 1); expect "a line that is not the summary alone is an error" 1 $? "$out" "exited 1 after counting: error: Found 3 warnings and a parse error"

# run_step [STRICT] HAVE FUNCTION_STATUS: one geiger step with a stub tool
# check and a stub count; prints the step's lines, then FAILED=<count>.
run_step() (
  STRICT="$1"
  stub_have="$2"
  stub_status="$3"
  have() { [ "$stub_have" = yes ]; }
  stub() { echo "stub count ran"; return "$stub_status"; }
  FAILED=()
  export STRICT
  step "cargo geiger (unsafe usage)" informational geiger stub "the reason given"
  echo "FAILED=${#FAILED[@]}"
)

out=$(run_step 0 yes 0); expect "a count that ran is OK" 0 $? "$out" "OK: cargo geiger (unsafe usage)"
out=$(run_step 0 yes 1); expect "a failed count is a failed informational step, never OK" 0 $? "$out" "FAILED (informational, the gate goes on): cargo geiger (unsafe usage)" "OK: cargo geiger"
out=$(run_step 0 yes 1); expect "the informational failure says why the gate goes on" 0 $? "$out" "Informational: the reason given. STRICT=1 makes it fatal."
out=$(run_step 0 yes 1); expect "an informational failure leaves the gate's failures alone" 0 $? "$out" "FAILED=0"
out=$(run_step 1 yes 1); expect "under STRICT=1 a failed count fails the gate" 0 $? "$out" "FAILED=1" "OK: cargo geiger"
out=$(run_step 0 no 0); expect "a missing tool is a named skip and a failed informational step, never OK" 0 $? "$out" "SKIPPED: cargo-geiger is not installed" "OK: cargo geiger"
out=$(run_step 0 no 0); expect "a missing tool runs no count" 0 $? "$out" "FAILED (informational, the gate goes on)" "stub count ran"
out=$(run_step 1 no 0); expect "under STRICT=1 a missing tool fails the gate" 0 $? "$out" "FAILED=1"

# The target directory geiger_count hands geiger_run, whose line in the
# script (checked above) passes it to cargo as CARGO_TARGET_DIR. A stub
# geiger_run records the directory it was given and whether it was an empty
# directory, builds into it, then prints a report.
geiger_run() (
  dir="$2"
  state=missing
  [ -d "$dir" ] && state=present
  [ -d "$dir" ] && [ -z "$(ls -A "$dir")" ] && state=empty
  echo "$dir $state" >> "$STUB_LOG"
  touch "$dir/built-by-$1"
  printf '%s\n' "$STUB_ROW"
)
mkdir -p "$WORK/repo" "$WORK/tmp"
out=$(cd "$WORK/repo" && STUB_LOG="$WORK/log" STUB_ROW="$ROW" \
  CARGO_TARGET_DIR="$WORK/shared-target" TMPDIR="$WORK/tmp" geiger_count crate-a crate-b)
status=$?
expect "geiger_count counts every crate" 0 "$status" "$out" "crate-b: $ROW"
target=$(awk 'NR == 1 { print $1 }' "$WORK/log")
# holds TEST...: 0 when the test holds, 1 when it does not.
holds() { if "$@"; then echo 0; else echo 1; fi; }
own=1
[ "$target" != "$WORK/shared-target" ] && [ "${target#"$WORK/tmp/axess-geiger."}" != "$target" ] && own=0
expect "geiger builds in a directory of its own, not the environment's target" 0 "$own" "$target" "$WORK/tmp/axess-geiger."
expect "the directory is new and empty when geiger starts" 0 0 "$(sed -n 1p "$WORK/log")" "$target empty"
expect "every crate of the call shares it" 0 0 "$(sed -n 2p "$WORK/log")" "$target present"
expect "the directory is removed when the count ends" 0 "$(holds test ! -e "$target")" "$target" "$target"
expect "the environment's target is left untouched" 0 "$(holds test ! -e "$WORK/shared-target")" "$WORK/shared-target" "$WORK/shared-target"
: > "$WORK/log"
out=$(cd "$WORK/repo" && STUB_LOG="$WORK/log" STUB_ROW="" \
  TMPDIR="$WORK/tmp" geiger_count crate-a crate-b)
expect "a crate geiger did not count fails the call" 1 $? "$out" "crate-a: cargo geiger counted nothing"
expect "a call with a crate not counted prints no total" 1 1 "$out" "crate-a: cargo geiger counted nothing" "geiger counted 2 crate(s)"

# Every crate counted, some with geiger's warnings: the call passes and
# prints the total, and the step built on it prints OK.
geiger_run() (
  printf '%s\n' "$STUB_ROW"
  case "$1" in
    crate-a) echo "error: Found 2 warnings"; exit 1 ;;
    crate-b) exit 0 ;;
    crate-c) echo "error: Found 11 warnings"; exit 1 ;;
  esac
)
out=$(STUB_ROW="$ROW" TMPDIR="$WORK/tmp" geiger_count crate-a crate-b crate-c)
expect "every crate counted passes and totals geiger's warnings" 0 $? "$out" "geiger counted 3 crate(s); geiger warnings over them: 13"
counted_step() (
  have() { true; }
  counted() { geiger_count crate-a crate-b crate-c; }
  FAILED=()
  step "cargo geiger (unsafe usage)" informational geiger counted "the reason given"
  echo "FAILED=${#FAILED[@]}"
)
out=$(STUB_ROW="$ROW" TMPDIR="$WORK/tmp" counted_step)
expect "the step prints OK after the total when every crate counted" 0 $? "$out" "OK: cargo geiger (unsafe usage)" "FAILED (informational"

# ── The age of the advisory databases ────────────────────────────────────────

# scripts/check-advisory-db-fresh.sh runs in place, pointed by its options
# at a repository and a home made for the case, against clones made here:
# each a git repository with one commit and a FETCH_HEAD whose age the case
# sets.
FRESH_CHECK="$SCRIPT_DIR/check-advisory-db-fresh.sh"
[ -f "$FRESH_CHECK" ] || { echo "FAIL: scripts/check-advisory-db-fresh.sh does not exist" >&2; exit 1; }
DB_URL=https://github.com/RustSec/advisory-db
OLD_COMMIT_DATE=2020-01-02T03:04:05+00:00
OLD_COMMIT_SHOWN=2020-01-02T03:04:05Z

# scripts/supply-chain.sh runs the check as a step of its own, after the
# cargo audit and cargo deny steps that fetch the databases it reads.
FRESH_STEP='step "advisory databases fetched within a day, with the commit each tool read" "$ROOT/scripts/check-advisory-db-fresh.sh"'
wired=$(awk -v fresh="$FRESH_STEP" '
  /^step "cargo audit" / { audit = NR }
  /^step "cargo deny check advisories" / { deny = NR }
  $0 == fresh { print ((audit && deny) ? "after cargo audit and cargo deny" : "before cargo audit or cargo deny") }
' "$SCRIPT_DIR/supply-chain.sh")
expect "scripts/supply-chain.sh runs the age check as a step after cargo audit and cargo deny" 0 0 "$wired" "after cargo audit and cargo deny" "before"

# make_db DIR FETCH_AGE_SECONDS [behind]: a clone at DIR fetched that long
# ago, its reflog dated with its commits; `behind` leaves its checkout one
# commit before the fetched one.
make_db() {
  local dir="$1" age="$2" fetched
  mkdir -p "$dir"
  git -C "$dir" -c init.defaultBranch=main init -q
  GIT_COMMITTER_DATE="$OLD_COMMIT_DATE" GIT_AUTHOR_DATE="$OLD_COMMIT_DATE" \
    git -C "$dir" -c user.name=x -c user.email=x@example.com commit -q --allow-empty -m one
  fetched="$(git -C "$dir" rev-parse HEAD)"
  if [ "${3:-}" = behind ]; then
    GIT_COMMITTER_DATE="$OLD_COMMIT_DATE" GIT_AUTHOR_DATE="$OLD_COMMIT_DATE" \
      git -C "$dir" -c user.name=x -c user.email=x@example.com commit -q --allow-empty -m two
    fetched="$(git -C "$dir" rev-parse HEAD)"
    GIT_COMMITTER_DATE="$OLD_COMMIT_DATE" git -C "$dir" -c user.name=x -c user.email=x@example.com update-ref HEAD HEAD~1
  fi
  printf '%s\t\tbranch '"'"'main'"'"' of %s\n' "$fetched" "$DB_URL" > "$dir/.git/FETCH_HEAD"
  python3 -c 'import os, sys, time; t = time.time() - int(sys.argv[2]); os.utime(sys.argv[1], (t, t))' "$dir/.git/FETCH_HEAD" "$age"
}

# clone_log DIR AGE_SECONDS: no FETCH_HEAD, and HEAD's reflog replaced by
# one entry that long ago, as a clone never fetched since leaves it.
clone_log() {
  rm -f "$1/.git/FETCH_HEAD"
  rm -r "$1/.git/logs"
  GIT_COMMITTER_DATE="@$(($(date +%s) - $2)) +0000" git -C "$1" -c user.name=x -c user.email=x@example.com \
    update-ref --create-reflog -m "clone: from $DB_URL" HEAD "$(git -C "$1" rev-parse HEAD)"
}

# fresh_case NAME: a new case directory with a repository whose deny.toml
# names `~/.cargo/advisory-db`, the path a deny.toml may set, and a home;
# prints its path.
fresh_case() {
  local dir="$WORK/fresh-$1"
  mkdir -p "$dir/repo" "$dir/home/.cargo"
  printf '[graph]\nall-features = true\n\n[advisories]\ndb-path = "~/.cargo/advisory-db"\n' > "$dir/repo/deny.toml"
  echo "$dir"
}

# run_fresh DIR: the check on the case's repository and home, CARGO_HOME
# unset, so cargo's home is the default under that home.
run_fresh() { (unset CARGO_HOME; bash "$SCRIPT_DIR/check-advisory-db-fresh.sh" --root "$1/repo" --home "$1/home" 2>&1); }

C=$(fresh_case both-fresh)
make_db "$C/home/.cargo/advisory-db" 3600
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" 7200
out=$(run_fresh "$C"); status=$?
expect "two clones fetched within the day pass" 0 "$status" "$out" "cargo audit read the advisory database at $C/home/.cargo/advisory-db: commit $(git -C "$C/home/.cargo/advisory-db" rev-parse HEAD) of $OLD_COMMIT_SHOWN, brought up to date 1 hours ago." "REFUSED"
expect "the commit cargo deny read is named" 0 "$status" "$out" "cargo deny read the advisory database at $C/home/.cargo/advisory-db/advisory-db-3157b0e258782691: commit $(git -C "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" rev-parse HEAD)"
expect "a newest commit years old passes when the fetch is recent" 0 "$status" "$out" "of $OLD_COMMIT_SHOWN, brought up to date 2 hours ago."

# This repository's deny.toml sets no db-path, so cargo deny keeps its
# clone under advisory-dbs in cargo's home, apart from cargo audit's.
C=$(fresh_case default-path)
printf '[graph]\nall-features = true\n\n[advisories]\n' > "$C/repo/deny.toml"
make_db "$C/home/.cargo/advisory-db" 3600
make_db "$C/home/.cargo/advisory-dbs/advisory-db-3157b0e258782691" 3600
out=$(run_fresh "$C"); status=$?
expect "with no db-path, cargo deny's clone under advisory-dbs is read" 0 "$status" "$out" "cargo deny read the advisory database at $C/home/.cargo/advisory-dbs/advisory-db-3157b0e258782691: commit" "REFUSED"

C=$(fresh_case audit-stale)
make_db "$C/home/.cargo/advisory-db" $((25 * 3600))
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" 60
out=$(run_fresh "$C")
expect "cargo audit's clone fetched over a day ago is refused, with the commit it read" 1 $? "$out" "REFUSED: cargo audit read the advisory database at $C/home/.cargo/advisory-db at commit $(git -C "$C/home/.cargo/advisory-db" rev-parse HEAD) of $OLD_COMMIT_SHOWN, last brought up to date 25 hours ago, more than a day."

C=$(fresh_case deny-stale)
make_db "$C/home/.cargo/advisory-db" 60
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" $((25 * 3600))
out=$(run_fresh "$C")
expect "cargo deny's clone fetched over a day ago is refused" 1 $? "$out" "REFUSED: cargo deny read the advisory database at $C/home/.cargo/advisory-db/advisory-db-3157b0e258782691 at commit"
expect "a refusal of one clone still names the other" 1 1 "$out" "cargo audit read the advisory database at $C/home/.cargo/advisory-db: commit"

C=$(fresh_case within-day)
make_db "$C/home/.cargo/advisory-db" $((23 * 3600))
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" $((23 * 3600))
out=$(run_fresh "$C")
expect "a fetch 23 hours ago passes" 0 $? "$out" "brought up to date 23 hours ago." "REFUSED"

C=$(fresh_case clone-unfetched)
make_db "$C/home/.cargo/advisory-db" 60
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" 60
clone_log "$C/home/.cargo/advisory-db" 3600
out=$(run_fresh "$C")
expect "a clone made an hour ago and never fetched passes by its reflog" 0 $? "$out" "cargo audit read the advisory database at $C/home/.cargo/advisory-db: commit $(git -C "$C/home/.cargo/advisory-db" rev-parse HEAD) of $OLD_COMMIT_SHOWN, brought up to date 1 hours ago." "REFUSED"

C=$(fresh_case clone-unfetched-stale)
make_db "$C/home/.cargo/advisory-db" 60
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" 60
clone_log "$C/home/.cargo/advisory-db" $((30 * 3600))
out=$(run_fresh "$C")
expect "a clone made over a day ago and never fetched is refused" 1 $? "$out" "REFUSED: cargo audit read the advisory database at $C/home/.cargo/advisory-db at commit $(git -C "$C/home/.cargo/advisory-db" rev-parse HEAD) of $OLD_COMMIT_SHOWN, last brought up to date 30 hours ago"

C=$(fresh_case no-record)
make_db "$C/home/.cargo/advisory-db" 60
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" 60
rm "$C/home/.cargo/advisory-db/.git/FETCH_HEAD"
rm -r "$C/home/.cargo/advisory-db/.git/logs"
out=$(run_fresh "$C")
expect "a clone with no FETCH_HEAD and no reflog is refused" 1 $? "$out" "REFUSED: cargo audit: the advisory database at $C/home/.cargo/advisory-db, commit $(git -C "$C/home/.cargo/advisory-db" rev-parse HEAD) of $OLD_COMMIT_SHOWN, holds no record of when it was cloned or fetched (no FETCH_HEAD and no reflog of HEAD)."

C=$(fresh_case old-fetch-new-reflog)
make_db "$C/home/.cargo/advisory-db" $((25 * 3600))
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" 60
git -C "$C/home/.cargo/advisory-db" -c user.name=x -c user.email=x@example.com update-ref -m "reset: moving to HEAD" HEAD "$(git -C "$C/home/.cargo/advisory-db" rev-parse HEAD)"
out=$(run_fresh "$C")
expect "a recent move of HEAD does not stand in for a fetch over a day old" 1 $? "$out" "REFUSED: cargo audit read the advisory database at $C/home/.cargo/advisory-db at commit"

C=$(fresh_case behind)
make_db "$C/home/.cargo/advisory-db" 60 behind
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" 60
out=$(run_fresh "$C")
expect "a checkout behind its recent fetch is refused" 1 $? "$out" "but its checkout is at commit $(git -C "$C/home/.cargo/advisory-db" rev-parse HEAD) of $OLD_COMMIT_SHOWN, so cargo audit read another database than it fetched."

C=$(fresh_case no-audit-clone)
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" 60
out=$(run_fresh "$C")
expect "a missing cargo audit clone is refused" 1 $? "$out" "REFUSED: cargo audit: no advisory database at $C/home/.cargo/advisory-db."

C=$(fresh_case deny-dir-not-a-clone)
make_db "$C/home/.cargo/advisory-db" 60
mkdir -p "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691"
out=$(run_fresh "$C")
expect "a directory inside cargo audit's clone is not read as cargo deny's" 1 $? "$out" "REFUSED: cargo deny: no advisory database at $C/home/.cargo/advisory-db/advisory-db-3157b0e258782691."

C=$(fresh_case two-deny-clones)
make_db "$C/home/.cargo/advisory-db" 60
make_db "$C/home/.cargo/advisory-db/advisory-db-3157b0e258782691" 60
make_db "$C/home/.cargo/advisory-db/advisory-db-0000000000000000" 60
out=$(run_fresh "$C")
expect "two cargo deny clones are refused as ambiguous" 1 $? "$out" "REFUSED: cargo deny: 2 advisory databases under $C/home/.cargo/advisory-db"

C=$(fresh_case no-deny-clone)
make_db "$C/home/.cargo/advisory-db" 60
out=$(run_fresh "$C")
expect "no cargo deny clone is refused" 1 $? "$out" "REFUSED: cargo deny: no advisory database under $C/home/.cargo/advisory-db (deny.toml's db-path)."

C=$(fresh_case cargo-home)
make_db "$C/cargo/advisory-db" 60
make_db "$C/cargo/advisory-dbs/advisory-db-3157b0e258782691" 60
printf '[advisories]\nignore = []\n' > "$C/repo/deny.toml"
out=$(bash "$SCRIPT_DIR/check-advisory-db-fresh.sh" --root "$C/repo" --home "$C/home" --cargo-home "$C/cargo" 2>&1)
expect "cargo's home places cargo audit's clone, and cargo deny's when db-path is unset" 0 $? "$out" "cargo deny read the advisory database at $C/cargo/advisory-dbs/advisory-db-3157b0e258782691: commit" "REFUSED"

C=$(fresh_case relative-db-path)
make_db "$C/home/.cargo/advisory-db" 60
make_db "$C/repo/dbs/advisory-db-3157b0e258782691" 60
printf '[advisories]\ndb-path = "dbs"\n' > "$C/repo/deny.toml"
out=$(run_fresh "$C")
expect "a relative db-path is read from the repository root" 0 $? "$out" "cargo deny read the advisory database at $(cd "$C/repo" && pwd)/dbs/advisory-db-3157b0e258782691: commit" "REFUSED"

C=$(fresh_case no-deny-toml)
rm "$C/repo/deny.toml"
out=$(run_fresh "$C")
expect "a repository with no deny.toml is refused" 2 $? "$out" "REFUSED: no deny.toml at the repository root $(cd "$C/repo" && pwd)"
out=$(bash "$SCRIPT_DIR/check-advisory-db-fresh.sh" --deny-toml x 2>&1)
expect "an unknown option is a usage error" 2 $? "$out" "scripts/check-advisory-db-fresh.sh [--root DIR] [--home DIR] [--cargo-home DIR]"
out=$(bash "$SCRIPT_DIR/check-advisory-db-fresh.sh" --home 2>&1)
expect "an option with no value is a usage error" 2 $? "$out" "scripts/check-advisory-db-fresh.sh [--root DIR]"

echo "supply-chain tests: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
