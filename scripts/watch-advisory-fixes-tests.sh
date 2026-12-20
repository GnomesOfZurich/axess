#!/usr/bin/env bash
# axess: crafted cases for scripts/watch-advisory-fixes.sh.
#
# Each case records the two answers the watch reads from crates.io (the
# dependent's newest stable version, and that version's dependencies) under
# a temporary directory, runs the watch against it with `--answers` and
# asserts the exit status and a fragment of the output. The contract: a
# requirement that stays below the fixed release is `hit=false`, one that
# admits it is `hit=true`, and an answer or a requirement the watch cannot
# read is a failure by name, never a silent "no change". A watch with no
# fixed release is `hit=true` only once the dependency is gone, and
# `hit=false` while any requirement on it is left.
#
# Nothing here reaches the network, so what the cases prove is the reading
# of an answer, not that crates.io gives answers of that shape.
#
# Usage: ./scripts/watch-advisory-fixes-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-advisory-watch.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

passed=0
failed=0

# record DEPENDENT VERSION DEPENDENCIES_JSON: the two answers for one crate.
record() {
  mkdir -p "$WORK/answers/crates/$1/$2"
  printf '{"crate":{"max_stable_version":"%s"}}\n' "$2" >"$WORK/answers/crates/$1.json"
  printf '{"dependencies":%s}\n' "$3" >"$WORK/answers/crates/$1/$2/dependencies.json"
}

# dep CRATE REQ [KIND [FEATURE]]: one entry of a dependencies answer.
dep() {
  printf '{"crate_id":"%s","req":"%s","kind":"%s","optional":true,"features":[%s]}' \
    "$1" "$2" "${3:-normal}" "${4:+\"$4\"}"
}

# case_ NAME WATCH EXPECTED_EXIT FRAGMENT
case_() {
  local name="$1" watch="$2" want="$3" fragment="$4" out status
  out="$("$SCRIPT_DIR/watch-advisory-fixes.sh" "$watch" --answers "$WORK/answers" --output "$WORK/discarded" 2>&1)"
  status=$?
  if [ "$status" -eq "$want" ] && grep -qF -- "$fragment" <<<"$out"; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted exit $want with '$fragment', got exit $status:" >&2
    printf '%s\n' "$out" | sed 's/^/    /' >&2
  fi
  rm -rf "$WORK/answers"
}

OTHER="$(dep serde '^1.0')"

# ── The watches as they stand, and as they end ────────────────────
record openidconnect 4.1.0 "[$OTHER,$(dep rsa '^0.9.2')]"
case_ "openidconnect on rsa 0.9 is still waiting" openidconnect-rsa 0 "hit=false"
record openidconnect 4.1.0 "[$OTHER,$(dep rsa '^0.9.2')]"
case_ "the summary says what is required and what it stays below" openidconnect-rsa 0 \
  'summary=RUSTSEC-2023-0071: openidconnect 4.1.0 requires rsa `^0.9.2`, which stays below 0.10.0.'
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0')]"
case_ "openidconnect on rsa 0.10 is a hit" openidconnect-rsa 0 "hit=true"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0')]"
case_ "a hit says what the fix gives" openidconnect-rsa 0 \
  'requires rsa `^0.10.0`, which admits 0.10.0: an `oauth` build no longer carries rsa 0.9.'
record openidconnect 4.2.0 "[$OTHER]"
case_ "a dependency that is gone is a hit" openidconnect-rsa 0 \
  "summary=RUSTSEC-2023-0071: openidconnect 4.2.0 no longer depends on rsa."
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '0.10')]"
case_ "a bare requirement is a caret" openidconnect-rsa 0 "hit=true"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0' normal sha2)]"
case_ "the features a requirement asks for are not read" openidconnect-rsa 0 "hit=true"

# crypto-glue's `^0.1.0-rc.1` admits kbkdf 0.1.0, which is not published:
# the watch waits on kbkdf's own newest release.
record crypto-glue 0.2.3 "[$OTHER,$(dep kbkdf '^0.1.0-rc.1')]"
record kbkdf 0.0.1 "[$OTHER]"
case_ "a requirement that admits a release not yet published is still waiting" crypto-glue-kbkdf 0 \
  'summary=the kbkdf pre-release: crypto-glue 0.2.3 requires kbkdf `^0.1.0-rc.1`, which admits 0.1.0, and the newest kbkdf release is 0.0.1.'
record crypto-glue 0.2.3 "[$OTHER,$(dep kbkdf '^0.1.0-rc.1')]"
record kbkdf 0.1.0 "[$OTHER]"
case_ "the release published ends the wait" crypto-glue-kbkdf 0 "hit=true"
record crypto-glue 0.2.4 "[$OTHER,$(dep kbkdf '=0.1.0-rc.1')]"
case_ "an exact candidate stays below the release, whatever is published" crypto-glue-kbkdf 0 "which stays below 0.1.0."
record crypto-glue 0.2.4 "[$OTHER]"
case_ "crypto-glue without kbkdf is a hit" crypto-glue-kbkdf 0 "crypto-glue 0.2.4 no longer depends on kbkdf."
record crypto-glue 0.2.3 "[$OTHER,$(dep kbkdf '^0.1.0-rc.1')]"
mkdir -p "$WORK/answers/crates"; echo '{"crate":{}}' >"$WORK/answers/crates/kbkdf.json"
case_ "a kbkdf answer without a stable version fails" crypto-glue-kbkdf 1 "no stable kbkdf version in the answer"
record crypto-glue 0.2.3 "[$OTHER,$(dep kbkdf '^0.1.0-rc.1')]"
case_ "a missing kbkdf answer fails" crypto-glue-kbkdf 1 "no answer for crates/kbkdf"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0')]"
case_ "a watch whose release is published reads no answer for it" openidconnect-rsa 0 "hit=true"

record openidconnect 4.1.0 "[$OTHER,$(dep p256 '^0.14'),$(dep rsa '^0.9.2')]"
case_ "each watch reads its own dependency" openidconnect-rsa 0 "hit=false"
record openidconnect 5.0.0 "[$OTHER,$(dep rsa '^0.11.1')]"
case_ "a release line past the fixed one is a hit" openidconnect-rsa 0 "hit=true"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '>=0.9.2, <0.10.0')]"
case_ "a range that ends at the fixed release does not admit it" openidconnect-rsa 0 "hit=false"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '>=0.9.2, <0.11.0')]"
case_ "a range that holds the fixed release is a hit" openidconnect-rsa 0 "hit=true"
record openidconnect 5.0.0 "[$OTHER,$(dep rsa '>=0.10')]"
case_ "a range with no end is a hit" openidconnect-rsa 0 "hit=true"

# ── A watch for a dependency to be dropped ────────────────────────
# chrono has no fixed release: each watch waits for its dependent to drop it.
record cedar-policy-core 4.15.0 "[$OTHER,$(dep chrono '^0.4.40')]"
case_ "a dependent still on chrono is waiting" cedar-policy-core-chrono 0 "hit=false"
record cedar-policy-core 4.15.0 "[$OTHER,$(dep chrono '^0.4.40')]"
case_ "the summary of a dropped watch says no release fixes the advisory" cedar-policy-core-chrono 0 \
  'summary=RUSTSEC-2026-0543: cedar-policy-core 4.15.0 requires chrono `^0.4.40`, and no release of chrono fixes the advisory.'
record cedar-policy-core 4.16.0 "[$OTHER]"
case_ "a dependent without chrono is a hit" cedar-policy-core-chrono 0 "hit=true"
record cedar-policy-core 4.16.0 "[$OTHER]"
case_ "a dropped watch's hit says what it lets axess do" cedar-policy-core-chrono 0 \
  "summary=RUSTSEC-2026-0543: cedar-policy-core 4.16.0 no longer depends on chrono: cedar-policy-core leaves the advisory's \`allow\` list once the workspace takes that release."
record oauth2 5.1.0 "[$OTHER,$(dep chrono '>=0.5')]"
case_ "a requirement past every release so far still waits" oauth2-chrono 0 "hit=false"
record oauth2 5.0.0 "[$OTHER,$(dep chrono '^0.4.31')]"
case_ "oauth2 on chrono is waiting" oauth2-chrono 0 "requires chrono \`^0.4.31\`, and no release of chrono fixes the advisory."
record oauth2 5.1.0 "[$OTHER,$(dep chrono '^0.4.31' dev)]"
case_ "a chrono dev-dependency does not hold a dropped watch" oauth2-chrono 0 "oauth2 5.1.0 no longer depends on chrono"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0'),$(dep chrono '^0.4')]"
case_ "the chrono watch of openidconnect reads chrono, not rsa" openidconnect-chrono 0 "hit=false"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0')]"
case_ "openidconnect without chrono is a hit" openidconnect-chrono 0 "openidconnect 4.2.0 no longer depends on chrono"
record cedar-policy-core 4.15.0 "[$OTHER,$(dep chrono 'latest')]"
case_ "a dropped watch refuses a requirement it cannot read" cedar-policy-core-chrono 1 "cannot read requirement part 'latest'"

# ── How a requirement is read ─────────────────────────────────────
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '~0.9.6')]"
case_ "a tilde stays in its minor" openidconnect-rsa 0 "hit=false"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '=0.9.10')]"
case_ "an exact version is that version" openidconnect-rsa 0 "hit=false"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '0.9.*')]"
case_ "a wildcard stays in what it names" openidconnect-rsa 0 "hit=false"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '*')]"
case_ "a bare wildcard admits everything" openidconnect-rsa 0 "hit=true"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '>0.9')]"
case_ "above a minor starts at the next" openidconnect-rsa 0 "hit=true"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '<=0.9')]"
case_ "up to a minor ends with it" openidconnect-rsa 0 "hit=false"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0-rc.18')]"
case_ "a pre-release requirement admits its release" openidconnect-rsa 0 "hit=true"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '=0.10.0-rc.19')]"
case_ "an exact pre-release admits no release" openidconnect-rsa 0 "hit=false"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '<=0.10.0-rc.19')]"
case_ "up to a pre-release stops before its release" openidconnect-rsa 0 "hit=false"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '>0.10.0-rc.19')]"
case_ "above a pre-release admits its release" openidconnect-rsa 0 "hit=true"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '>=0.9.0, <0.10.0-rc.5')]"
case_ "below a pre-release stops before its release" openidconnect-rsa 0 "hit=false"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10-rc.1')]"
case_ "a pre-release on a partial version cannot be read" openidconnect-rsa 1 "cannot read requirement part '^0.10-rc.1'"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.9.2' dev),$(dep rsa '^0.10.0' build)]"
case_ "only a normal dependency counts" openidconnect-rsa 0 "no longer depends on rsa"
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.9.2'),$(dep rsa '^0.10.0')]"
case_ "two requirements wait while one stays below" openidconnect-rsa 0 \
  'requires rsa `^0.10.0` and `^0.9.2`, which stays below 0.10.0.'

# ── A run that could not see is a red run ─────────────────────────
mkdir -p "$WORK/answers"
case_ "a missing answer fails" openidconnect-rsa 1 "no answer for crates/openidconnect"
mkdir -p "$WORK/answers/crates"; echo '<html>' >"$WORK/answers/crates/openidconnect.json"
case_ "an answer that is not JSON fails" openidconnect-rsa 1 "no answer for crates/openidconnect"
mkdir -p "$WORK/answers/crates"; echo '{"crate":{}}' >"$WORK/answers/crates/openidconnect.json"
case_ "an answer without a stable version fails" openidconnect-rsa 1 "no stable openidconnect version in the answer"
record openidconnect 4.1.0 "[]"
case_ "an empty dependency list fails" openidconnect-rsa 1 "empty dependency list in the answer for openidconnect 4.1.0"
record openidconnect 4.1.0 "[$OTHER,$(dep rsa 'latest')]"
case_ "a requirement that cannot be read fails" openidconnect-rsa 1 "cannot read requirement part 'latest'"
record openidconnect 4.1.0 "[$OTHER,$(dep rsa '>=0.10, <0.9')]"
case_ "a requirement that admits nothing fails" openidconnect-rsa 1 "admits no version"
mkdir -p "$WORK/answers/crates"; echo '[]' >"$WORK/answers/crates/openidconnect.json"
case_ "an answer that is a JSON list fails" openidconnect-rsa 1 "no answer for crates/openidconnect: the body is not a JSON object"
mkdir -p "$WORK/answers/crates"; echo '{"crate":"openidconnect"}' >"$WORK/answers/crates/openidconnect.json"
case_ "a crate that is no object fails" openidconnect-rsa 1 "no stable openidconnect version in the answer"
mkdir -p "$WORK/answers/crates"; echo '{"crate":{"max_stable_version":4}}' >"$WORK/answers/crates/openidconnect.json"
case_ "a version that is no string fails" openidconnect-rsa 1 "no stable openidconnect version in the answer"
record openidconnect 4.1.0 '{"rsa":"^0.9.2"}'
case_ "dependencies that are no list fail" openidconnect-rsa 1 "empty dependency list in the answer for openidconnect 4.1.0"
record openidconnect 4.1.0 "[$OTHER,\"rsa\"]"
case_ "a dependency that is no object fails" openidconnect-rsa 1 "a dependency of openidconnect 4.1.0 in the answer is not a JSON object"
record openidconnect 4.1.0 "[$OTHER,{\"crate_id\":\"rsa\",\"kind\":\"normal\"}]"
case_ "a dependency without a requirement fails" openidconnect-rsa 1 "a rsa dependency of openidconnect 4.1.0 in the answer has no requirement"
record openidconnect 4.1.0 "[$OTHER,$(dep rsa '^0.9.2')]"
case_ "an unknown watch prints the usage" rsa 2 "usage: watch-advisory-fixes.sh openidconnect-rsa|crypto-glue-kbkdf|cedar-policy-core-chrono|oauth2-chrono|openidconnect-chrono|--all"

# ── Every watch at once ───────────────────────────────────────────
# all_ NAME EXPECTED_EXIT FRAGMENT HITS: run --all over the recorded answers
# and assert the `hits` output whole.
all_() {
  local name="$1" want="$2" fragment="$3" hits="$4" out status
  rm -f "$WORK/output"
  out="$("$SCRIPT_DIR/watch-advisory-fixes.sh" --all --answers "$WORK/answers" --output "$WORK/output" 2>&1)"
  status=$?
  if [ "$status" -eq "$want" ] && grep -qF -- "$fragment" <<<"$out" \
     && [ "$(cat "$WORK/output")" = "hits=$hits" ]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted exit $want with '$fragment' and hits=$hits, got exit $status and $(cat "$WORK/output" 2>&1):" >&2
    printf '%s\n' "$out" | sed 's/^/    /' >&2
  fi
  rm -rf "$WORK/answers"
}
# record_all: every dependent, still waiting.
record_all() {
  record openidconnect 4.1.0 "[$OTHER,$(dep rsa '^0.9.2'),$(dep chrono '^0.4')]"
  record crypto-glue 0.2.3 "[$OTHER,$(dep rsa '^0.10.0'),$(dep kbkdf '^0.1.0-rc.1')]"
  record kbkdf 0.0.1 "[$OTHER]"
  record cedar-policy-core 4.15.0 "[$OTHER,$(dep chrono '^0.4.40')]"
  record oauth2 5.0.0 "[$OTHER,$(dep chrono '^0.4.31')]"
}
OIDC_ALL_HIT='{"watch":"openidconnect-rsa","kind":"advisory","summary":"RUSTSEC-2023-0071: openidconnect 4.2.0 requires rsa `^0.10.0`, which admits 0.10.0: an `oauth` build no longer carries rsa 0.9."}'
KBKDF_ALL_HIT='{"watch":"crypto-glue-kbkdf","kind":"pre-release","summary":"the kbkdf pre-release: crypto-glue 0.2.3 requires kbkdf `^0.1.0-rc.1`, which admits 0.1.0: a `fido2` build moves from the kbkdf release candidate to the release."}'
CEDAR_ALL_HIT='{"watch":"cedar-policy-core-chrono","kind":"dropped","summary":"RUSTSEC-2026-0543: cedar-policy-core 4.16.0 no longer depends on chrono: cedar-policy-core leaves the advisory'"'"'s `allow` list once the workspace takes that release."}'
record_all
all_ "every watch waiting writes no hit" 0 "openidconnect-rsa: waiting: RUSTSEC-2023-0071" "[]"
record_all
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0'),$(dep chrono '^0.4')]"
all_ "a hit is written with its watch, its kind and its summary" 0 "openidconnect-rsa: hit:" "[$OIDC_ALL_HIT]"
record_all
record cedar-policy-core 4.16.0 "[$OTHER]"
all_ "a dropped dependency is a hit of its own kind" 0 "cedar-policy-core-chrono: hit:" "[$CEDAR_ALL_HIT]"
record_all
record cedar-policy-core 4.16.0 "[$OTHER]"
all_ "a dropped watch still waiting is written as waiting" 0 "oauth2-chrono: waiting: RUSTSEC-2026-0543: oauth2 5.0.0 requires chrono" "[$CEDAR_ALL_HIT]"
record_all
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0'),$(dep chrono '^0.4')]"
record kbkdf 0.1.0 "[$OTHER]"
all_ "two hits are two entries, in the order of the watches" 0 "crypto-glue-kbkdf: hit:" "[$OIDC_ALL_HIT,$KBKDF_ALL_HIT]"
# A failure of one watch that nothing foresaw: the answer for one dependent
# is JSON of another shape. The hit of another watch is still written.
record_all
record kbkdf 0.1.0 "[$OTHER]"
echo '[]' >"$WORK/answers/crates/openidconnect.json"
all_ "an answer of another shape fails its watch and the hits are still written" 1 \
  "watch-advisory-fixes: openidconnect-rsa: no answer for crates/openidconnect: the body is not a JSON object" \
  "[$KBKDF_ALL_HIT]"
record_all
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0'),$(dep chrono '^0.4')]"
printf '{"dependencies":[%s,{"crate_id":"kbkdf","kind":"normal","req":["^0.1.0-rc.1"]}]}\n' "$OTHER" >"$WORK/answers/crates/crypto-glue/0.2.3/dependencies.json"
all_ "a requirement that is no string fails its watch and the hits are still written" 1 \
  "watch-advisory-fixes: crypto-glue-kbkdf: a kbkdf dependency of crypto-glue 0.2.3 in the answer has no requirement" \
  "[$OIDC_ALL_HIT]"
record_all
record kbkdf 0.1.0 "[$OTHER]"
rm -f "$WORK/answers/crates/openidconnect.json"
all_ "a watch that cannot read fails the run and the hits are still written" 1 \
  "watch-advisory-fixes: openidconnect-rsa: no answer for crates/openidconnect" \
  "[$KBKDF_ALL_HIT]"
record_all
record kbkdf 0.1.0 "[$OTHER]"
all_ "the kbkdf release is a hit of its own, of a pre-release and not an advisory" 0 "crypto-glue-kbkdf: hit:" \
  "[$KBKDF_ALL_HIT]"

# ── What a step of the workflow reads ─────────────────────────────
record openidconnect 4.2.0 "[$OTHER,$(dep rsa '^0.10.0')]"
rm -f "$WORK/output"
"$SCRIPT_DIR/watch-advisory-fixes.sh" openidconnect-rsa --answers "$WORK/answers" --output "$WORK/output" >/dev/null 2>&1
if [ "$(sed -n 1p "$WORK/output")" = "hit=true" ] && grep -q '^summary=RUSTSEC-2023-0071: ' "$WORK/output" \
   && [ "$(wc -l <"$WORK/output" | tr -d ' ')" = "2" ]; then
  passed=$((passed + 1))
else
  failed=$((failed + 1))
  echo "FAIL: the step outputs are hit and a one-line summary:" >&2
  sed 's/^/    /' "$WORK/output" >&2
fi

# ── The step that opens the issues ────────────────────────────────
# Read out of the workflow and run as the runner runs a step that names no
# shell (`bash -e`), with a recorded `gh` first on the path: $GH_ISSUES is
# what `gh issue list` finds, and each call is appended to $GH_LOG. A small
# Python program hands the step to bash, with the variables the runner and
# the step's `env:` give it.
WORKFLOW="$SCRIPT_DIR/../.github/workflows/advisory-fix-watch.yml"
python3 -I -B - "$SCRIPT_DIR/lib" "$WORKFLOW" "$WORK" <<'PY' || { echo "FAIL: the issue step could not be read from $WORKFLOW" >&2; exit 1; }
import os, sys
sys.path.insert(0, sys.argv[1])
import workflow_yaml as yaml
doc = yaml.read(open(sys.argv[2], encoding="utf-8").read())
steps = [s for s in doc.get("jobs").get("issue").get("steps").items if s.get("run") is not None]
if len(steps) != 1 or steps[0].get("shell") is not None:
    sys.exit("expected one run step, naming no shell, in the issue job")
open(os.path.join(sys.argv[3], "issue-step.sh"), "w").write(steps[0].get("run").value)
PY
mkdir -p "$WORK/bin"
cat >"$WORK/bin/gh" <<'GH'
#!/usr/bin/env bash
printf 'gh' >>"$GH_LOG"; printf ' [%s]' "$@" >>"$GH_LOG"; printf '\n' >>"$GH_LOG"
case "$1 $2" in
  "issue list") printf '%s\n' "$GH_ISSUES" ;;
  "issue create") echo "https://github.example/issues/9" ;;
  *) echo "recorded gh: no answer for $1 $2" >&2; exit 2 ;;
esac
GH
chmod +x "$WORK/bin/gh"
export GH_LOG="$WORK/gh.log"
RSA_HIT='{"watch":"openidconnect-rsa","kind":"advisory","summary":"RUSTSEC-2023-0071: openidconnect 4.2.0 requires rsa `^0.10.0`, which admits 0.10.0."}'
RSA_TITLE='An accepted advisory can be fixed: openidconnect-rsa'
# A pre-release the lockfiles hold has no advisory: its issue is titled as
# what it is, and asks for the lock update and the PRE_RELEASES entry.
KBKDF_HIT='{"watch":"crypto-glue-kbkdf","kind":"pre-release","summary":"the kbkdf pre-release: crypto-glue 0.2.3 requires kbkdf `^0.1.0-rc.1`, which admits 0.1.0: a `fido2` build moves from the kbkdf release candidate to the release."}'
KBKDF_TITLE='A pre-release the lockfiles hold can move to its release: crypto-glue-kbkdf'
# A dependent that drops an unmaintained advisory's crate: its issue asks
# for the bump and the `allow` entry, and keeps the ignore.
CEDAR_HIT='{"watch":"cedar-policy-core-chrono","kind":"dropped","summary":"RUSTSEC-2026-0543: cedar-policy-core 4.16.0 no longer depends on chrono."}'
CEDAR_TITLE='A dependent no longer holds an accepted advisory'"'"'s crate: cedar-policy-core-chrono'

# issue_ NAME HITS ISSUES EXPECTED_CREATES FRAGMENT [UNWANTED [EXPECTED_EXIT]]:
# run the step for HITS while `gh issue list` finds ISSUES; it ends with
# EXPECTED_EXIT (0 if not given), opens EXPECTED_CREATES issues, and its
# output or its calls hold FRAGMENT and not UNWANTED.
issue_() {
  local name="$1" unwanted="${6:-}" want="${7:-0}" creates status seen
  : >"$GH_LOG"
  HITS="$2" GH_ISSUES="$3" python3 -I -B - "$WORK" >"$WORK/issue-out" 2>&1 <<'PY'
import os, subprocess, sys
work = sys.argv[1]
env = dict(os.environ, PATH=os.path.join(work, "bin") + os.pathsep + os.environ["PATH"],
           GITHUB_REPOSITORY="owner/repository", GH_TOKEN="not-a-token")
sys.exit(subprocess.run(["bash", "-e", os.path.join(work, "issue-step.sh")], env=env).returncode)
PY
  status=$?
  creates=$(grep -c '^gh \[issue\] \[create\]' "$GH_LOG")
  # Read into a variable and searched from a here-string: `cat ... | grep -q`
  # under pipefail fails whenever grep finds the fragment in the first file
  # and exits while cat is still writing the second.
  seen="$(cat "$WORK/issue-out" "$GH_LOG")"
  if [ "$status" -eq "$want" ] && [ "$creates" -eq "$4" ] && grep -qF -- "$5" <<<"$seen" \
     && { [ -z "$unwanted" ] || ! grep -qF -- "$unwanted" <<<"$seen"; }; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted exit $want, $4 issue(s) opened and '$5'${unwanted:+ without '$unwanted'}, got exit $status and $creates:" >&2
    cat "$WORK/issue-out" "$GH_LOG" | sed 's/^/    /' >&2
  fi
}
issue_ "a hit with no issue opens one, titled by its watch" "[$RSA_HIT]" '[]' 1 \
  "gh [issue] [create] [--repo] [owner/repository] [--title] [$RSA_TITLE] [--body] [RUSTSEC-2023-0071: openidconnect 4.2.0 requires rsa \`^0.10.0\`, which admits 0.10.0."
issue_ "the issues of every state are searched, by the title" "[$RSA_HIT]" '[]' 1 \
  "gh [issue] [list] [--repo] [owner/repository] [--state] [all] [--search] [\"$RSA_TITLE\" in:title] [--json] [number,state,title]"
issue_ "an open issue is left as it is" "[$RSA_HIT]" "[{\"number\":7,\"state\":\"OPEN\",\"title\":\"$RSA_TITLE\"}]" 0 \
  "Tracking issue #7 is already open for openidconnect-rsa."
issue_ "a closed issue is not opened again, and the run says so" "[$RSA_HIT]" "[{\"number\":7,\"state\":\"CLOSED\",\"title\":\"$RSA_TITLE\"}]" 0 \
  "::warning::openidconnect-rsa is still a hit and its tracking issue #7 is closed. Reopen it, or remove the watch from scripts/lib/upstream_watch.py; no new issue is opened."
issue_ "an open issue counts before a closed one" "[$RSA_HIT]" \
  "[{\"number\":5,\"state\":\"CLOSED\",\"title\":\"$RSA_TITLE\"},{\"number\":8,\"state\":\"OPEN\",\"title\":\"$RSA_TITLE\"}]" 0 \
  "Tracking issue #8 is already open for openidconnect-rsa."
issue_ "an issue whose title only holds the words is another issue" "[$RSA_HIT]" \
  "[{\"number\":3,\"state\":\"CLOSED\",\"title\":\"Re: $RSA_TITLE (notes)\"}]" 1 "[--title] [$RSA_TITLE]"
issue_ "each hit is judged by its own title" "[$RSA_HIT,$KBKDF_HIT]" "[{\"number\":7,\"state\":\"CLOSED\",\"title\":\"$RSA_TITLE\"}]" 1 \
  "[--title] [$KBKDF_TITLE]"
issue_ "an advisory's issue asks for its ignore to go" "[$RSA_HIT]" '[]' 1 \
  "the ignore lists in .cargo/audit.toml and deny.toml" "PRE_RELEASES"

issue_ "a pre-release's hit opens an issue titled as a pre-release, not an advisory" "[$KBKDF_HIT]" '[]' 1 \
  "[--title] [$KBKDF_TITLE]" "An accepted advisory can be fixed"
issue_ "a pre-release's issue asks for its PRE_RELEASES entry to go, not an ignore" "[$KBKDF_HIT]" '[]' 1 \
  "PRE_RELEASES in scripts/lib/lock_age.py and every text that names" "the ignore lists in .cargo/audit.toml"
issue_ "a pre-release's issue is searched by its own title" "[$KBKDF_HIT]" \
  "[{\"number\":4,\"state\":\"OPEN\",\"title\":\"$KBKDF_TITLE\"}]" 0 "Tracking issue #4 is already open for crypto-glue-kbkdf."
issue_ "a dropped dependency's hit opens an issue titled as such, not as a fixed advisory" "[$CEDAR_HIT]" '[]' 1 \
  "[--title] [$CEDAR_TITLE]" "An accepted advisory can be fixed"
issue_ "a dropped dependency's issue asks for the allow entry to go and keeps the ignore" "[$CEDAR_HIT]" '[]' 1 \
  "the advisory's \`allow\` list in deny.toml (cargo deny refuses a" "PRE_RELEASES"
issue_ "a dropped dependency's issue is searched by its own title" "[$CEDAR_HIT]" \
  "[{\"number\":6,\"state\":\"OPEN\",\"title\":\"$CEDAR_TITLE\"}]" 0 "Tracking issue #6 is already open for cedar-policy-core-chrono."
issue_ "a hit of a kind the step does not know fails it, and opens nothing" \
  '[{"watch":"crypto-glue-kbkdf","kind":"other","summary":"s"}]' '[]' 0 \
  "::error::a hit of a kind this step does not know: crypto-glue-kbkdf (other)" "" 1
issue_ "a hit of an unknown kind beside a known one opens nothing" \
  "[$RSA_HIT,{\"watch\":\"crypto-glue-kbkdf\",\"kind\":\"other\",\"summary\":\"s\"}]" '[]' 0 \
  "::error::a hit of a kind this step does not know: crypto-glue-kbkdf (other)" "" 1

echo "watch-advisory-fixes tests: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
