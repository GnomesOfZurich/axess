#!/usr/bin/env bash
# axess: crafted cases for the tag job of .github/workflows/tag.yml: the
# triggers of the workflow, the guard of the job, the step that creates the
# tag and the step that starts release.yml from it.
#
# Each step's script is read out of the workflow (scripts/lib/workflow_yaml.py)
# and run as the runner runs a step that names no shell (`bash -e`), in a
# checkout of a crafted repository whose `origin` is a bare repository on
# this host, with the step's own environment and a recorded `gh` first on
# the path. The recorded gh logs what it is asked and creates nothing; the
# tags each case needs are put in the bare repository first, lightweight
# and annotated, at the pushed commit and at another one. Each case asserts
# the exit status, a fragment of the output, what the step wrote to
# $GITHUB_OUTPUT and what it asked of gh.
#
# A small Python program hands each step to bash: scripts/check-workflow-pins.sh
# reads the step where the runner reads it, in tag.yml, and refuses a shell
# that runs a file the repository does not hold, which the extracted copy
# is. Nothing here reaches the network, so what the cases prove is the
# steps' reading of each state of the remote and the calls they make, not
# that GitHub answers so.
#
# Usage: ./scripts/tag-release-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKFLOW="$SCRIPT_DIR/../.github/workflows/tag.yml"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-tag-release.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
passed=0
failed=0

# Each step's script and environment, and the facts of the workflow and the
# job the cases check.
python3 -I -B - "$SCRIPT_DIR/lib" "$WORKFLOW" "$WORK" <<'PY' || { echo "FAIL: the tag job's steps could not be read from $WORKFLOW" >&2; exit 1; }
import os, sys
sys.path.insert(0, sys.argv[1])
import workflow_yaml as yaml
doc = yaml.read(open(sys.argv[2], encoding="utf-8").read())
job = doc.get("jobs").get("tag")
items = job.get("steps").items
shells = []
for prefix, base in (("Create the tag", "step"), ("Start the release workflow", "start")):
    steps = [s for s in items if s.get("name") is not None and s.get("name").value.startswith(prefix)]
    if len(steps) != 1:
        sys.exit("expected one step named '%s...' in the tag job" % prefix)
    step = steps[0]
    open(os.path.join(sys.argv[3], base + ".sh"), "w").write(step.get("run").value)
    env = step.get("env")
    names = sorted(k.value for k, _ in env.pairs) if env is not None else []
    open(os.path.join(sys.argv[3], base + ".env"), "w").write("".join(n + "\n" for n in names))
    shells.append(step.get("shell").value if step.get("shell") is not None else "unset")
on = doc.get("on")
triggers = sorted(k.value for k, _ in on.pairs) if isinstance(on, yaml.Mapping) else []
push = on.get("push") if isinstance(on, yaml.Mapping) else None
branches = push.get("branches") if isinstance(push, yaml.Mapping) else None
guard = job.get("if")
facts = {
    "triggers": ",".join(triggers),
    "push-branches": ",".join(b.value for b in branches.items) if isinstance(branches, yaml.Sequence) else "",
    "if": guard.value if isinstance(guard, yaml.Scalar) else "",
    "shell": ",".join(shells),
}
open(os.path.join(sys.argv[3], "facts"), "w").write("".join(f"{k}={v}\n" for k, v in facts.items()))
PY

# ── The workflow and the job ──────────────────────────────────────
fact_() {
  if grep -qxF -- "$2" "$WORK/facts"; then passed=$((passed + 1)); else
    failed=$((failed + 1)); echo "FAIL: $1: tag.yml does not have $2:" >&2; sed 's/^/    /' "$WORK/facts" >&2
  fi
}
fact_ "the workflow runs on a push and nothing else: no dispatch from a branch" "triggers=push"
fact_ "the push is to main alone" "push-branches=main"
fact_ "the job runs for main alone, whatever started it" "if=github.ref == 'refs/heads/main'"
fact_ "neither step names a shell, so the runner's is bash -e, as here" "shell=unset,unset"
for step in step start; do
  if grep -qE 'secrets\.|\$\{\{' "$WORK/$step.sh"; then
    failed=$((failed + 1)); echo "FAIL: the tag job's $step.sh pastes an expression into its script" >&2
  else passed=$((passed + 1)); fi
done

# ── A crafted repository ──────────────────────────────────────────
# origin.git holds main at PUSHED, whose parent is EARLIER; checkout is a
# clone of it at PUSHED, as the job's checkout is.
export GIT_AUTHOR_NAME=example GIT_AUTHOR_EMAIL=release@example.com
export GIT_COMMITTER_NAME=example GIT_COMMITTER_EMAIL=release@example.com
git init -q --bare "$WORK/origin.git"
git init -q "$WORK/seed"
git -C "$WORK/seed" commit -q --allow-empty -m earlier
git -C "$WORK/seed" commit -q --allow-empty -m pushed
git -C "$WORK/seed" push -q "$WORK/origin.git" HEAD:refs/heads/main
EARLIER="$(git -C "$WORK/seed" rev-parse HEAD~1)"
PUSHED="$(git -C "$WORK/seed" rev-parse HEAD)"
git clone -q --branch main "$WORK/origin.git" "$WORK/checkout"
# The step runs the repository's script from the checkout's root, as the
# job does; the copy stands where the clone would hold it.
mkdir -p "$WORK/checkout/scripts"
[ ! -f "$SCRIPT_DIR/tag-release.sh" ] || cp "$SCRIPT_DIR/tag-release.sh" "$WORK/checkout/scripts/tag-release.sh"

mkdir -p "$WORK/bin"
cat >"$WORK/bin/gh" <<'GH'
#!/usr/bin/env bash
set -u
printf 'gh %s\n' "$*" >>"$GH_LOG"
exit "${GH_EXIT:-0}"
GH
chmod +x "$WORK/bin/gh"
GH_LOG="$WORK/gh.log"
export GH_LOG

# tags_ [NAME=COMMIT|NAME=annotated:COMMIT ...]: origin holds these tags and
# no other.
tags_() {
  local spec name target
  for name in $(git -C "$WORK/origin.git" tag); do
    git -C "$WORK/origin.git" tag -d "$name" >/dev/null
  done
  for spec in "$@"; do
    name="${spec%%=*}"
    target="${spec#*=}"
    case "$target" in
      annotated:*) git -C "$WORK/origin.git" tag -a -m "$name" "$name" "${target#annotated:}" ;;
      *) git -C "$WORK/origin.git" tag "$name" "$target" ;;
    esac
  done
}

# run_ NAME EXPECTED_EXIT FRAGMENT: run a step and judge its output.
# STEP is the step (the tag's creation unless a case sets `start`), REF the
# ref of the run (main unless a case sets it).
run_() {
  local name="$1" want="$2" fragment="$3" status
  : >"$GH_LOG"
  : >"$WORK/output"
  python3 -I -B - "$WORK" "${REF:-refs/heads/main}" "$PUSHED" "${STEP:-step}" >"$WORK/out" 2>&1 <<'PY'
import os, subprocess, sys
work, ref, sha, step = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
env = dict(os.environ, PATH=os.path.join(work, "bin") + os.pathsep + os.environ["PATH"],
           GITHUB_REF=ref, GITHUB_SHA=sha, GITHUB_REPOSITORY="acme/example",
           GITHUB_OUTPUT=os.path.join(work, "output"))
# The step's own environment: TAG from the version step, GH_TOKEN from the job.
given = {"TAG": os.environ.get("CASE_TAG", "v1.2.3"), "GH_TOKEN": "recorded-token"}
for name in open(os.path.join(work, step + ".env")).read().split():
    if name in given:
        env[name] = given[name]
# A step that names no shell is run by the runner as `bash -e {0}`.
code = subprocess.call(["bash", "-e", os.path.join(work, step + ".sh")], env=env,
                       cwd=os.path.join(work, "checkout"))
sys.exit(code if code >= 0 else 99)
PY
  status=$?
  if [ "$status" -ne "$want" ] || ! grep -qF -- "$fragment" "$WORK/out"; then
    failed=$((failed + 1))
    echo "FAIL: $name: wanted exit $want with '$fragment', got exit $status:" >&2
    sed 's/^/    /' "$WORK/out" >&2
    return
  fi
  passed=$((passed + 1))
}

# asked_ NAME COUNT: GitHub was asked to create a tag COUNT times.
asked_() {
  local count
  count=$(grep -c 'git/refs' "$GH_LOG")
  if [ "$count" -eq "$2" ]; then passed=$((passed + 1)); else
    failed=$((failed + 1)); echo "FAIL: $1: GitHub was asked to create a tag $count time(s), wanted $2:" >&2
    sed 's/^/    /' "$GH_LOG" >&2
  fi
}

# wrote_ NAME LINE: the step wrote LINE to $GITHUB_OUTPUT, and no other line.
wrote_() {
  if [ "$(cat "$WORK/output")" = "$2" ]; then passed=$((passed + 1)); else
    failed=$((failed + 1)); echo "FAIL: $1: GITHUB_OUTPUT holds '$(cat "$WORK/output")', wanted '$2'" >&2
  fi
}

# ── The step ──────────────────────────────────────────────────────
tags_
run_ "a release with no tag yet is tagged at the pushed commit" 0 "v1.2.3 created at $PUSHED"
asked_ "once" 1
if grep -qxF "gh api -X POST repos/acme/example/git/refs -f ref=refs/tags/v1.2.3 -f sha=$PUSHED" "$GH_LOG"; then
  passed=$((passed + 1))
else
  failed=$((failed + 1)); echo "FAIL: the tag is not asked for at the pushed commit:" >&2; sed 's/^/    /' "$GH_LOG" >&2
fi
wrote_ "and says it created it" "created=true"

REF=refs/heads/release/next run_ "a run for another branch stops before it asks for a tag" 1 \
  "::error::refused: the release tag is created from main alone, and this run is for refs/heads/release/next."
asked_ "nothing is asked" 0
wrote_ "nothing is said" ""
REF=refs/tags/v1.2.3 run_ "a run for a tag stops too" 1 "this run is for refs/tags/v1.2.3."
asked_ "nothing is asked" 0

tags_ "v1.2.3=$PUSHED"
run_ "a tag already at the pushed commit is left as it is" 0 "already tagged: v1.2.3 is at $PUSHED, the pushed commit; nothing to do."
asked_ "nothing is asked" 0
wrote_ "and the release workflow is not started again" "created=false"

tags_ "v1.2.3=annotated:$PUSHED"
run_ "an annotated tag is judged by the commit it points to" 0 "already tagged: v1.2.3 is at $PUSHED"
asked_ "nothing is asked" 0

tags_ "v1.2.3=$EARLIER"
run_ "a tag already at another commit fails by name" 1 \
  "::error::v1.2.3 is at $EARLIER, not at the pushed commit $PUSHED"
asked_ "nothing is asked" 0
wrote_ "nothing is said" ""

tags_ "v1.2.3=annotated:$EARLIER"
run_ "an annotated tag at another commit fails by the commit it points to" 1 \
  "::error::v1.2.3 is at $EARLIER, not at the pushed commit $PUSHED"
asked_ "nothing is asked" 0

tags_ "v1.2.30=$EARLIER" "v1.2=$EARLIER"
run_ "a tag whose name starts with the version's is another tag" 0 "v1.2.3 created at $PUSHED"

# git ls-remote matches its pattern as the tail of a name, on a slash, so a
# tag whose name ends in refs/tags/v1.2.3 is listed for it.
tags_ "x/refs/tags/v1.2.3=$EARLIER"
run_ "a tag whose name ends in the release tag's full name does not stand for it" 0 "v1.2.3 created at $PUSHED"
asked_ "it is asked for once" 1
tags_ "refs/tags/v1.2.3=$EARLIER"
run_ "nor does a tag named after the release tag's full name" 0 "v1.2.3 created at $PUSHED"
asked_ "it is asked for once" 1
tags_
git -C "$WORK/origin.git" branch v1.2.3 "$EARLIER"
run_ "nor does a branch named like the release tag" 0 "v1.2.3 created at $PUSHED"
asked_ "it is asked for once" 1
git -C "$WORK/origin.git" branch -D v1.2.3 >/dev/null

tags_
GH_EXIT=1 run_ "a refused creation fails the step" 1 "::error::GitHub refused to create v1.2.3"
wrote_ "and the release workflow is not started" ""

tags_
git -C "$WORK/checkout" remote set-url origin "$WORK/no-such-origin.git"
run_ "a remote that cannot be read fails the step before it asks for a tag" 128 ""
asked_ "nothing is asked" 0
git -C "$WORK/checkout" remote set-url origin "$WORK/origin.git"

# ── Starting the release workflow ─────────────────────────────────
# The dispatch takes a branch or a tag; a short name a branch shares with
# the tag could start the branch's run, so the tag is named in full.
tags_
STEP=start run_ "the release workflow is started from the tag by its full name" 0 "OK: release.yml started from v1.2.3"
if [ "$(cat "$GH_LOG")" = "gh workflow run release.yml --repo acme/example --ref refs/tags/v1.2.3" ]; then
  passed=$((passed + 1))
else
  failed=$((failed + 1)); echo "FAIL: the release workflow is not started from refs/tags/v1.2.3 alone:" >&2; sed 's/^/    /' "$GH_LOG" >&2
fi

echo "tag-release tests: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
