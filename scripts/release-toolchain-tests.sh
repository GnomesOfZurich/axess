#!/usr/bin/env bash
# axess: crafted cases for the toolchain of .github/workflows/release.yml.
#
# rust-toolchain.toml names the stable channel, which moves, so the release
# workflow resolves the release it packages and publishes with once per
# run: the toolchain job's resolve step reads `rustc --version` and hands
# the release on as X.Y.Z, the package, audit, hardening and publish jobs
# take it in RUSTUP_TOOLCHAIN, and the publish job's first step stops the
# job, before anything is packaged or published, unless that is a release
# and cargo reports it. Both steps are read out of the workflow
# (scripts/lib/workflow_yaml.py) and run as the runner runs a step that names
# no shell (`bash -e`), with a recorded `rustc` and `cargo` first on the
# path; the facts that tie the jobs to the toolchain job's output are read
# from the workflow too. Each case asserts the exit status and a fragment of
# the output, and where it matters what the step wrote. Nothing here reaches
# the network.
#
# docs.yml resolves the release its build job builds with in a job of the
# same name, for the same reason: the deploy job publishes what that job
# made. Its resolve step is this one, word for word, which the cases check,
# so the cases below hold for both.
#
# Usage: ./scripts/release-toolchain-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKFLOW="$SCRIPT_DIR/../.github/workflows/release.yml"
DOCS="$SCRIPT_DIR/../.github/workflows/docs.yml"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-release-toolchain.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# The two steps' scripts, and the facts of the jobs the cases check.
python3 -I -B - "$SCRIPT_DIR/lib" "$WORKFLOW" "$WORK" "$DOCS" <<'PY' || { echo "FAIL: the toolchain steps could not be read from $WORKFLOW and $DOCS" >&2; exit 1; }
import os, sys
sys.path.insert(0, sys.argv[1])
import workflow_yaml as yaml
doc = yaml.read(open(sys.argv[2], encoding="utf-8").read())
jobs = doc.get("jobs")
def step(job, prefix, jobs=jobs):
    found = [s for s in jobs.get(job).get("steps").items if s.get("name") is not None and s.get("name").value.startswith(prefix)]
    if len(found) != 1:
        sys.exit("expected one step named '%s...' in the %s job" % (prefix, job))
    return found[0]
if jobs.get("toolchain") is None:
    sys.exit("expected a job named 'toolchain' in the workflow")
guard = step("publish", "The toolchain is")
resolve = step("toolchain", "The release the stable channel resolves to")
open(os.path.join(sys.argv[3], "guard.sh"), "w").write(guard.get("run").value)
open(os.path.join(sys.argv[3], "resolve.sh"), "w").write(resolve.get("run").value)
resolver = jobs.get("toolchain")
outputs = resolver.get("outputs")
perms = resolver.get("permissions")
facts = [
    "resolver-output=%s" % (outputs.get("release").value if outputs is not None and outputs.get("release") is not None else "unset"),
    "resolver-permissions=%s" % (",".join("%s=%s" % (k.value, v.value) for k, v in perms.pairs) if perms is not None else "unset"),
    "resolve-id=%s" % (resolve.get("id").value if resolve.get("id") is not None else "unset"),
]
for name in ("package", "audit-at-release", "hardening-at-release", "publish"):
    job = jobs.get(name)
    needs = job.get("needs")
    needs = [i.value for i in needs.items] if hasattr(needs, "items") else [needs.value] if needs is not None else []
    env = job.get("env")
    value = env.get("RUSTUP_TOOLCHAIN") if env is not None else None
    facts.append("%s-toolchain=%s" % (name, value.value if value is not None else "unset"))
    facts.append("%s-needs-toolchain=%s" % (name, "yes" if "toolchain" in needs else "no"))
docs = yaml.read(open(sys.argv[4], encoding="utf-8").read()).get("jobs")
if docs.get("toolchain") is None or docs.get("build") is None:
    sys.exit("expected jobs named 'toolchain' and 'build' in docs.yml")
copy = step("toolchain", "The release the stable channel resolves to", docs)
outputs = docs.get("toolchain").get("outputs")
needs = docs.get("build").get("needs")
needs = [i.value for i in needs.items] if hasattr(needs, "items") else [needs.value] if needs is not None else []
env = docs.get("build").get("env")
value = env.get("RUSTUP_TOOLCHAIN") if env is not None else None
facts += [
    "docs-resolve=%s" % ("the same" if copy.get("run").value == resolve.get("run").value else "another"),
    "docs-resolve-id=%s" % (copy.get("id").value if copy.get("id") is not None else "unset"),
    "docs-resolver-output=%s" % (outputs.get("release").value if outputs is not None and outputs.get("release") is not None else "unset"),
    "docs-build-toolchain=%s" % (value.value if value is not None else "unset"),
    "docs-build-needs-toolchain=%s" % ("yes" if "toolchain" in needs else "no"),
]
open(os.path.join(sys.argv[3], "facts"), "w").write("".join(f + "\n" for f in facts))
PY

passed=0
failed=0
mkdir -p "$WORK/bin" "$WORK/checkout"

# `cargo -vV`: the toolchain's release, as $TOOLCHAIN says (`fail` for a
# cargo that does not run, `unnamed` for one that names no release).
cat >"$WORK/bin/cargo" <<'CARGO'
#!/usr/bin/env bash
if [ "$*" != "-vV" ]; then echo "recorded cargo: $* is not an argument the step is known to pass" >&2; exit 2; fi
TOOLCHAIN="${TOOLCHAIN:-1.98.0}"
case "$TOOLCHAIN" in
  fail) echo "error: toolchain '1.98.0' is not installed" >&2; exit 1 ;;
  unnamed) printf 'cargo 1.98.0 (797e8a9bc 2026-08-05)\nhost: x86_64-unknown-linux-gnu\n' ;;
  *) printf 'cargo %s (797e8a9bc 2026-08-05)\nrelease: %s\ncommit-hash: 797e8a9bca276c1c9f9f738d2a20f484fa4eea9d\nhost: x86_64-unknown-linux-gnu\n' "$TOOLCHAIN" "$TOOLCHAIN" ;;
esac
CARGO
chmod +x "$WORK/bin/cargo"

# printed_ NAME FRAGMENT: the output of the last run holds FRAGMENT.
printed_() {
  if grep -qF -- "$2" "$WORK/out"; then passed=$((passed + 1)); else
    failed=$((failed + 1)); echo "FAIL: $1: the output does not hold '$2'" >&2
  fi
}

# ── The jobs take the release the toolchain job resolved ──────────
fact_() {
  if grep -qxF -- "$2" "$WORK/facts"; then passed=$((passed + 1)); else
    failed=$((failed + 1)); echo "FAIL: $1: the workflow does not have $2:" >&2; sed 's/^/    /' "$WORK/facts" >&2
  fi
}
fact_ "the toolchain job hands on what its resolve step wrote" "resolver-output=\${{ steps.resolve.outputs.release }}"
fact_ "the resolve step is the one the output names" "resolve-id=resolve"
fact_ "the toolchain job's token can only read" "resolver-permissions=contents=read"
for job in package audit-at-release hardening-at-release publish docs-build; do
  fact_ "the $job job builds with the release the toolchain job resolved, over rust-toolchain.toml" "$job-toolchain=\${{ needs.toolchain.outputs.release }}"
  fact_ "the $job job needs the toolchain job" "$job-needs-toolchain=yes"
done
fact_ "docs.yml resolves the release with this workflow's resolve step" "docs-resolve=the same"
fact_ "docs.yml's toolchain job hands on what its resolve step wrote" "docs-resolver-output=\${{ steps.resolve.outputs.release }}"
fact_ "docs.yml's resolve step is the one the output names" "docs-resolve-id=resolve"

# ── The toolchain is the release the run resolved ─────────────────
# guard_ NAME EXIT FRAGMENT RELEASE: run the first step with RUSTUP_TOOLCHAIN
# as the job's env sets it from the toolchain job's output (unset when
# RELEASE is `-`), in a checkout whose rust-toolchain.toml names the stable
# channel, which the step does not read, with the recorded cargo answering
# `cargo -vV` as $TOOLCHAIN says.
guard_() {
  local name="$1" want="$2" fragment="$3" status
  printf '[toolchain]\nchannel = "stable"\n' >"$WORK/checkout/rust-toolchain.toml"
  python3 -I -B - "$WORK" "$4" >"$WORK/out" 2>&1 <<'PY'
import os, subprocess, sys
work, release = sys.argv[1], sys.argv[2]
env = dict(os.environ, PATH=os.path.join(work, "bin") + os.pathsep + os.environ["PATH"],
           RUNNER_TEMP=os.path.join(work, "runner"))
env.pop("RUSTUP_TOOLCHAIN", None)
if release != "-":
    env["RUSTUP_TOOLCHAIN"] = release
sys.exit(subprocess.run(["bash", "-e", os.path.join(work, "guard.sh")], env=env,
                        cwd=os.path.join(work, "checkout")).returncode)
PY
  status=$?
  if [ "$status" -eq "$want" ] && grep -qF -- "$fragment" "$WORK/out"; then passed=$((passed + 1)); else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted exit $want with '$fragment', got exit $status:" >&2
    sed 's/^/    /' "$WORK/out" >&2
  fi
}
unset TOOLCHAIN
guard_ "the release the run resolved passes" 0 "OK: the toolchain is 1.98.0, the release this run resolved." 1.98.0
printed_ "and what cargo says is in the log" "release: 1.98.0"
export TOOLCHAIN=1.97.3
guard_ "the release is read from the job's env, not written in the step" 0 "OK: the toolchain is 1.97.3" 1.97.3
export TOOLCHAIN=1.97.0
guard_ "another release stops the job by name" 1 "::error::refused: the toolchain is 1.97.0 and this run resolved 1.98.0; nothing was packaged or published." 1.98.0
export TOOLCHAIN=fail
guard_ "a toolchain that is not installed stops the job by name" 1 "::error::refused: cargo did not run, so the toolchain 1.98.0 is not installed" 1.98.0
export TOOLCHAIN=unnamed
guard_ "a cargo that names no release stops the job" 1 "refused: the toolchain is of no release cargo names and this run resolved 1.98.0" 1.98.0
unset TOOLCHAIN
guard_ "a channel that is no exact release stops the job" 1 "::error::refused: this run resolved no exact release (stable); nothing was packaged or published." stable
guard_ "a run that resolved nothing stops the job" 1 "this run resolved no exact release (none)" -
guard_ "an empty release stops the job" 1 "this run resolved no exact release (none)" ""
guard_ "a two-part release stops the job" 1 "this run resolved no exact release (1.98)" 1.98
guard_ "a release with more after it stops the job" 1 "this run resolved no exact release" "1.98.0
stable"
unset TOOLCHAIN

# ── The release the stable channel resolves to ────────────────────
# resolve_ NAME EXIT FRAGMENT: run the toolchain job's resolve step with
# the recorded rustc answering `rustc --version` as $RUSTC_ANSWER says (`fail` for
# a rustc that does not run), and $GITHUB_OUTPUT a file of its own.
cat >"$WORK/bin/rustc" <<'RUSTC'
#!/usr/bin/env bash
if [ "$*" != "--version" ]; then echo "recorded rustc: $* is not an argument the step is known to pass" >&2; exit 2; fi
case "${RUSTC_ANSWER:-ok}" in
  ok) echo "rustc 1.98.1 (1a2b3c4d5 2026-08-05)" ;;
  fail) echo "error: toolchain 'stable' is not installed" >&2; exit 1 ;;
  *) printf '%s\n' "$RUSTC_ANSWER" ;;
esac
RUSTC
chmod +x "$WORK/bin/rustc"
resolve_() {
  local name="$1" want="$2" fragment="$3" status
  : >"$WORK/output"
  python3 -I -B - "$WORK" >"$WORK/out" 2>&1 <<'PY'
import os, subprocess, sys
work = sys.argv[1]
env = dict(os.environ, PATH=os.path.join(work, "bin") + os.pathsep + os.environ["PATH"],
           GITHUB_OUTPUT=os.path.join(work, "output"))
env.pop("RUSTUP_TOOLCHAIN", None)
sys.exit(subprocess.run(["bash", "-e", os.path.join(work, "resolve.sh")], env=env,
                        cwd=os.path.join(work, "checkout")).returncode)
PY
  status=$?
  if [ "$status" -eq "$want" ] && grep -qF -- "$fragment" "$WORK/out"; then passed=$((passed + 1)); else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted exit $want with '$fragment', got exit $status:" >&2
    sed 's/^/    /' "$WORK/out" >&2
  fi
}
# output_ NAME WANT: the step's output file holds exactly WANT.
output_() {
  if [ "$(cat "$WORK/output")" = "$2" ]; then passed=$((passed + 1)); else
    failed=$((failed + 1)); echo "FAIL: $1: the output file holds '$(cat "$WORK/output")', not '$2'" >&2
  fi
}
unset RUSTC_ANSWER
resolve_ "the stable release is handed on as X.Y.Z" 0 "OK: the stable channel resolved to 1.98.1."
output_ "as the job's one output" "release=1.98.1"
printed_ "and what rustc says is in the log" "rustc 1.98.1 (1a2b3c4d5 2026-08-05)"
export RUSTC_ANSWER="rustc 1.99.0-beta.3 (1a2b3c4d5 2026-08-05)"
resolve_ "a pre-release is no release and stops the job" 1 "::error::refused: rustc names no release X.Y.Z (rustc 1.99.0-beta.3 (1a2b3c4d5 2026-08-05)); nothing was resolved."
output_ "and hands nothing on" ""
export RUSTC_ANSWER=fail
resolve_ "a rustc that does not run stops the job by name" 1 "::error::refused: rustc did not run, so no stable release was resolved."
output_ "and hands nothing on" ""
export RUSTC_ANSWER="rustc"
resolve_ "a rustc that names no release stops the job" 1 "::error::refused: rustc names no release X.Y.Z (rustc); nothing was resolved."
export RUSTC_ANSWER="rustc 1.98.1 (1a2b3c4d5 2026-08-05)
rustc 1.98.2 (1a2b3c4d5 2026-08-05)"
resolve_ "two answers are no release" 1 "::error::refused: rustc names no release X.Y.Z"
output_ "and hand nothing on" ""
unset RUSTC_ANSWER

echo "release-toolchain tests: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
