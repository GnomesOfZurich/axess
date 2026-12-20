#!/usr/bin/env bash
# axess: zizmor.yml's self-repository waiver ends when the pinned actionlint
# reads the `$/` local-action form.
#
# zizmor's self-repository audit asks for a local action to be written
# `uses: $/.github/actions/<name>`, GitHub's form for an action of the
# repository the workflow runs in, in place of `./.github/actions/<name>`.
# The actionlint scripts/install-actionlint.sh pins refuses that form as an
# action without a ref, so a workflow cannot satisfy both tools, and
# zizmor.yml disables the audit. The waiver stands only while actionlint
# refuses the form: this check writes a scratch repository with a
# composite action and two workflows that use it, one in each form, and
# runs the pinned actionlint on each.
#
#   - The `./` workflow must pass, or the check cannot judge and says why.
#   - The `$/` workflow refused, with the `$/` action named in the
#     finding: the waiver holds.
#   - The `$/` workflow passing: the reason is gone, and the check fails
#     until zizmor.yml runs the audit again and the workflows and local
#     actions use the `$/` form.
#
# A zizmor.yml that runs the audit has no waiver, and the check passes
# without running actionlint. The actionlint on PATH must state the version
# scripts/install-actionlint.sh pins: the question is whether the pinned
# version reads the form, so a pin moved to a later release is judged by
# that release, and any other version is refused rather than trusted to
# agree. ShellCheck and pyflakes are switched off for the scratch
# workflows, which hold no script.
#
# Usage: ./scripts/check-self-repository-waiver.sh [--root DIR]
#   --root DIR  read zizmor.yml and scripts/install-actionlint.sh under DIR
#               instead of the repository
#               (scripts/check-self-repository-waiver-tests.sh)

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB="$SCRIPT_DIR/lib"
ROOT="$SCRIPT_DIR/.."
if [ $# -gt 0 ]; then
  if [ "$1" != "--root" ] || [ ! -d "${2:-}" ] || [ $# -ne 2 ]; then
    echo "usage: $0 [--root DIR]" >&2
    exit 2
  fi
  ROOT="$2"
fi

pinned="$(sed -n 's/^ACTIONLINT_VERSION=//p' "$ROOT/scripts/install-actionlint.sh" 2>/dev/null)"
if [ -z "$pinned" ]; then
  echo "REFUSED: scripts/install-actionlint.sh pins no ACTIONLINT_VERSION." >&2
  exit 1
fi

# "waived" when zizmor.yml disables the audit, "runs" when it does not.
state="$(python3 -I -B -c '
import os, sys

sys.path.insert(0, sys.argv[1])
import workflow_yaml as yaml

path = sys.argv[2]
if not os.path.isfile(path):
    sys.exit("REFUSED: no zizmor.yml at the root.")
try:
    with open(path, encoding="utf-8") as f:
        doc = yaml.read(f.read())
except yaml.Refusal as err:
    sys.exit(f"REFUSED: zizmor.yml:{err.line}: the YAML cannot be read: {err.message}")
rules = doc.get("rules") if isinstance(doc, yaml.Mapping) else None
rule = rules.get("self-repository") if isinstance(rules, yaml.Mapping) else None
disable = rule.get("disable") if isinstance(rule, yaml.Mapping) else None
if disable is None:
    print("runs")
elif isinstance(disable, yaml.Scalar) and disable.value in ("true", "false"):
    print("waived" if disable.value == "true" else "runs")
else:
    sys.exit(f"REFUSED: zizmor.yml:{disable.line}: the self-repository rule'"'"'s `disable` is neither true nor false.")
' "$LIB" "$ROOT/zizmor.yml")" || exit 1
if [ "$state" = runs ]; then
  echo "ok: zizmor.yml runs the self-repository audit; there is no waiver to hold."
  exit 0
fi

if ! command -v actionlint >/dev/null 2>&1; then
  echo "REFUSED: actionlint is not installed; install actionlint $pinned (scripts/install-actionlint.sh on Linux x86_64)." >&2
  exit 1
fi
found="$(actionlint -version 2>/dev/null | sed -n 1p)"
if [ "$found" != "$pinned" ]; then
  echo "REFUSED: actionlint ${found:-of no stated version} is installed and scripts/install-actionlint.sh pins $pinned; the waiver rests on what the pinned version reads." >&2
  exit 1
fi

unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-self-repository.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
if ! git -c init.defaultBranch=main init -q "$WORK"; then
  echo "REFUSED: git could not make the scratch repository actionlint reads." >&2
  exit 1
fi
mkdir -p "$WORK/.github/workflows" "$WORK/.github/actions/hello"
cat > "$WORK/.github/actions/hello/action.yml" <<'EOF'
name: hello
description: A composite action of the scratch repository.
runs:
  using: composite
  steps:
    - run: echo hello
      shell: bash
EOF

# lint FORM: write the scratch workflow with FORM in front of the action's
# path and run actionlint on the repository; its output is in $out and its
# status in $status.
lint() {
  cat > "$WORK/.github/workflows/w.yml" <<EOF
name: scratch
on: push
permissions:
  contents: read
jobs:
  hello:
    runs-on: ubuntu-latest
    steps:
      - uses: $1.github/actions/hello
EOF
  out="$(cd "$WORK" && actionlint -no-color -shellcheck= -pyflakes= 2>&1)"
  status=$?
}

lint './'
if [ "$status" -ne 0 ]; then
  echo "REFUSED: actionlint $found refuses the scratch workflow that writes the \`./\` form, so it cannot judge the \`\$/\` form:" >&2
  printf '%s\n' "$out" | sed 's/^/    /' >&2
  exit 1
fi
lint '$/'
if [ "$status" -eq 0 ]; then
  echo "FAILED: actionlint $found reads the \`\$/\` local-action form: enable zizmor's self-repository audit in zizmor.yml again and write every local action as \`\$/...\`." >&2
  exit 1
fi
case "$out" in
  *'"$/.github/actions/hello"'*) ;;
  *)
    echo "REFUSED: actionlint $found refuses the scratch workflow that writes the \`\$/\` form without naming the \`\$/\` action, so the check cannot tell why:" >&2
    printf '%s\n' "$out" | sed 's/^/    /' >&2
    exit 1 ;;
esac
echo "ok: actionlint $found refuses the \`\$/\` local-action form, so zizmor.yml's self-repository waiver holds."
