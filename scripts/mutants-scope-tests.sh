#!/usr/bin/env bash
# axess: crafted cases for the step of .github/workflows/mutants.yml that
# chooses the sweep's scope: the whole workspace, or the lines a pull
# request changes against its base branch.
#
# The step's script is read out of the workflow (scripts/lib/workflow_yaml.py)
# and run as the runner runs a step that names no shell (`bash -e`), in a
# clone of a bare repository that stands for origin, with the event, the
# input and the base branch set as the step's env: sets them. A small
# Python program hands it to bash, as scripts/release-publish-tests.sh does
# for the publish step. Each case asserts the exit status, a fragment of
# the output, the mode the step wrote to $GITHUB_OUTPUT and the arguments it
# left for the plan. Nothing builds.
#
# Usage: ./scripts/mutants-scope-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKFLOW="$SCRIPT_DIR/../.github/workflows/mutants.yml"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-mutants-scope.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

passed=0
failed=0

python3 -I -B - "$SCRIPT_DIR/lib" "$WORKFLOW" "$WORK" <<'PY' || { echo "FAIL: the scope step could not be read from $WORKFLOW" >&2; exit 1; }
import os, sys
sys.path.insert(0, sys.argv[1])
import workflow_yaml as yaml
doc = yaml.read(open(sys.argv[2], encoding="utf-8").read())
steps = [s for s in doc.get("jobs").get("plan").get("steps").items
         if s.get("name") is not None and s.get("name").value == "Determine sweep scope"]
if len(steps) != 1:
    sys.exit("expected one step named 'Determine sweep scope' in the plan job")
if steps[0].get("shell") is not None:
    sys.exit("the scope step names a shell; the cases run it as bash -e")
env = steps[0].get("env")
names = sorted(key.value for key, _ in env.pairs) if env is not None else []
if names != ["BASE_REF", "EVENT", "FULL_SWEEP"]:
    sys.exit("the scope step's env: names %s, not BASE_REF, EVENT and FULL_SWEEP" % names)
open(os.path.join(sys.argv[3], "scope.sh"), "w").write(steps[0].get("run").value)
PY

# origin's main holds m0; the pull request's head adds a line on top of it.
git init -q --bare -b main "$WORK/origin.git"
git init -q -b main "$WORK/checkout"
cd "$WORK/checkout" || exit 1
git config user.name cases
git config user.email cases@example.org
git config commit.gpgsign false
printf 'm0\n' >file.txt
git add file.txt
git commit -q -m m0
git remote add origin "$WORK/origin.git"
git push -q origin refs/heads/main:refs/heads/main
printf 'the change\n' >>file.txt
git commit -q -am change

# case_ NAME EVENT FULL_SWEEP BASE_REF EXPECTED_EXIT FRAGMENT MODE ARGS: run
# the step for the event. MODE is the line it must write to
# $GITHUB_OUTPUT, "" for none; ARGS what plan/args must hold, "-" for no file.
case_() {
  local name="$1" want="$5" fragment="$6" mode="$7" args="$8" out status got
  rm -rf plan
  : >"$WORK/output"
  # The runner logs both streams, and the step's fetch reports on the error
  # stream, so the two are read as one.
  : >"$WORK/stderr"
  out="$(EVENT="$2" FULL_SWEEP="$3" BASE_REF="$4" GITHUB_OUTPUT="$WORK/output" \
    python3 -I -B - "$WORK" 2>&1 <<'PY'
import os, subprocess, sys
work = sys.argv[1]
# A step that names no shell is run by the runner as `bash -e {0}`.
sys.exit(subprocess.run(["bash", "-e", os.path.join(work, "scope.sh")],
                        cwd=os.path.join(work, "checkout")).returncode)
PY
)"
  status=$?
  judge "$name" "$want" "$fragment" "$status" "$out"
  if [ "$(cat "$WORK/output")" = "$mode" ]; then passed=$((passed + 1)); else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted '${mode:-no line}' in GITHUB_OUTPUT, got:" >&2
    sed 's/^/    /' "$WORK/output" >&2
  fi
  got=-
  [ ! -f plan/args ] || got="$(cat plan/args)"
  if [ "$got" = "$args" ]; then passed=$((passed + 1)); else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted plan/args '$args', got '$got'" >&2
  fi
}

case_ "the weekly schedule sweeps the whole workspace" schedule "" "" 0 "" "mode=full" ""
case_ "a push to a release branch sweeps the whole workspace" push "" "" 0 "" "mode=full" ""
case_ "a dispatch with full_sweep sweeps the whole workspace" workflow_dispatch true "" 0 "" "mode=full" ""
case_ "a pull request sweeps the lines it changes against its base" pull_request "" main 0 \
  "plan/pr.diff" "mode=in-diff" "--in-diff plan/pr.diff"
if grep -qxF '+the change' plan/pr.diff; then passed=$((passed + 1)); else
  failed=$((failed + 1)); echo "FAIL: the pull request's diff does not hold its change" >&2
fi
git update-ref refs/tags/origin/main HEAD
case_ "a tag named origin/<base> on the head does not empty the diff" pull_request "" main 0 \
  "plan/pr.diff" "mode=in-diff" "--in-diff plan/pr.diff"
if grep -qxF '+the change' plan/pr.diff; then passed=$((passed + 1)); else
  failed=$((failed + 1)); echo "FAIL: a tag named origin/main emptied the pull request's diff" >&2
fi
git update-ref -d refs/tags/origin/main
case_ "a dispatch without full_sweep has no base to diff and is refused by name" workflow_dispatch false "" 1 \
  "::error::a workflow_dispatch run has no pull request to diff against" "" -

echo "mutants-scope crafted cases: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
