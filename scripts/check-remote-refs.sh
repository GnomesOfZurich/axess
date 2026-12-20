#!/usr/bin/env bash
# axess: no git command names a branch of origin by its short name.
#
# git reads a short name such as origin/main as a tag or a local branch of
# that name before the remote-tracking branch, and a CI checkout holds every
# tag of the repository. A tag named origin/main on another commit would
# then be read as main: by the job that levels release/next with main, by
# the mutation sweep's diff of a pull request, by any check that judges a
# commit against a branch. This refuses, by file and line, every git
# command that names a branch of origin as `origin/...` rather than as
# `refs/remotes/origin/...`, in:
#
#   - every shell script git lists, tracked or untracked and not ignored
#     (as scripts/check-pipe-readers.sh selects them);
#   - every `run:` script of a workflow or a local action under .github/;
#   - the scripts those hand to a shell (`bash -c`, `sh -c`, `eval`, a
#     here-document a shell reads);
#   - the string literals of every Python file git lists, docstrings and
#     the crafted cases (`*_tests.py`) left out.
#
# scripts/lib/remote_refs.py says which words are read and why. Text shown
# to a person (an echoed message, a comment, a usage line) is not a git
# command and is not refused, nor is an argument git reads as text and never
# as a revision: a commit or tag message, a log search, a grep pattern. It
# refuses to report clean when it read no file.
#
# Usage: ./scripts/check-remote-refs.sh [--root DIR]
#   --root DIR  check the files under DIR instead of the files git lists
#               in this repository (scripts/check-remote-refs-tests.sh)

set -euo pipefail

AXESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$AXESS_DIR/scripts/lib"

if [ "${1:-}" = "--root" ]; then
  [ -d "${2:-}" ] || { echo "usage: $0 [--root DIR]" >&2; exit 2; }
  cd "$2"
  listed="$(find . -type f | sed 's|^\./||' | sort)"
else
  [ $# -eq 0 ] || { echo "usage: $0 [--root DIR]" >&2; exit 2; }
  cd "$AXESS_DIR"
  # Tracked files and untracked ones git does not ignore, so a file not
  # yet added is checked as well.
  listed="$(git ls-files --cached --others --exclude-standard --deduplicate)"
fi

python3 -I -B -c '
import os, sys

sys.path.insert(0, sys.argv[1])
import remote_refs
import shell_scripts
import workflow_yaml as yaml

scripts = runs = programs = 0
refused = []
for path in sys.stdin.read().split("\n"):
    if not path or not os.path.isfile(path):
        continue
    if shell_scripts.is_workflow(path):
        try:
            doc = yaml.read(open(path, encoding="utf-8").read())
        except yaml.Refusal as err:
            refused.append(f"{path}:{err.line}: the YAML cannot be read: {err.message}")
            continue
        for run in shell_scripts.run_steps(doc):
            runs += 1
            for line, words, reason in remote_refs.shell_findings(run.value, line_of=run.line_at):
                refused.append(f"{path}:{line}: {words + ": " if words else ""}{reason}")
        continue
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        continue
    if path.endswith(".py"):
        if path.endswith("_tests.py"):
            continue
        programs += 1
        for line, words, reason in remote_refs.python_findings(text):
            refused.append(f"{path}:{line}: {words + ": " if words else ""}{reason}")
        continue
    if not shell_scripts.is_script(path, text):
        continue
    scripts += 1
    for line, words, reason in remote_refs.shell_findings(text):
        refused.append(f"{path}:{line}: {words + ": " if words else ""}{reason}")
for line in refused:
    print(line, file=sys.stderr)
if refused:
    print(f"{len(refused)} short name(s) refused; see the header of scripts/check-remote-refs.sh.", file=sys.stderr)
    sys.exit(1)
if scripts + runs + programs == 0:
    print("ERROR: no shell script, run step or Python file read; nothing was checked.", file=sys.stderr)
    sys.exit(1)
print(f"ok: no git command names a branch of origin by its short name in {scripts} shell script(s), {runs} run step(s) and {programs} Python file(s)")
' "$LIB" <<<"$listed"
