#!/usr/bin/env bash
# axess: crafted cases for scripts/check-remote-refs.sh.
#
# Two kinds. The first plants a tag named like a branch of origin in a
# throwaway repository and shows what the short name reads: the tag's
# commit, where the full name reads the branch. The second writes scripts,
# workflows and Python files under a temporary root, runs the check against
# it with `--root`, and asserts the exit status and a fragment of the
# output: every git command that names a branch of origin by its short
# name is refused by file and line wherever it stands, and the full name,
# a pattern under refs/remotes/, text shown to a person and text git reads
# as a message or a search pattern pass.
#
# Usage: ./scripts/check-remote-refs-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$SCRIPT_DIR/check-remote-refs.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-remote-refs.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

passed=0
failed=0

# ── What the short name reads ─────────────────────────────────────
# main holds M0 and M1; refs/remotes/origin/main is M1, as a fetch leaves
# it, and a tag origin/main stands on M0.
REPO="$WORK/repo"
git init -q -b main "$REPO"
git -C "$REPO" config user.name cases
git -C "$REPO" config user.email cases@example.org
git -C "$REPO" config commit.gpgsign false
git -C "$REPO" commit -q --allow-empty -m m0
M0="$(git -C "$REPO" rev-parse HEAD)"
git -C "$REPO" commit -q --allow-empty -m m1
M1="$(git -C "$REPO" rev-parse HEAD)"
git -C "$REPO" update-ref refs/remotes/origin/main "$M1"
git -C "$REPO" update-ref refs/tags/origin/main "$M0"
# reads NAME WANTED REVISION: REVISION reads the commit WANTED.
reads() {
  local got
  got="$(git -C "$REPO" rev-parse --verify --quiet "$3^{commit}" 2>/dev/null)"
  if [ "$got" = "$2" ]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $1: wanted $2, got '${got}'" >&2
  fi
}
reads "the short name reads the planted tag, not the branch" "$M0" origin/main
reads "the full name reads the branch" "$M1" refs/remotes/origin/main

# ── The check ──────────────────────────────────────────────────────
# case_ NAME EXPECTED_EXIT FRAGMENT [UNWANTED] -- FILE CONTENT [FILE CONTENT...]
case_() {
  local name="$1" want="$2" fragment="$3" unwanted=""
  shift 3
  if [ "$1" != "--" ]; then unwanted="$1"; shift; fi
  shift
  local root="$WORK/root-$passed-$failed"
  mkdir -p "$root"
  while [ $# -gt 0 ]; do
    mkdir -p "$root/$(dirname "$1")"
    printf '%s\n' "$2" >"$root/$1"
    shift 2
  done
  local out status
  out="$("$CHECK" --root "$root" 2>"$WORK/stderr")"
  status=$?
  rm -rf "$root"
  judge "$name" "$want" "$fragment" "$status" "$out" "$unwanted"
}
# sh_ NAME EXPECTED_EXIT FRAGMENT LINE...: one script, s.sh, of the lines.
sh_() {
  local name="$1" want="$2" fragment="$3" text
  shift 3
  text="$(printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' "$@")"
  case_ "$name" "$want" "$fragment" -- s.sh "$text"
}
# run_ NAME EXPECTED_EXIT FRAGMENT LINE...: one workflow step running the lines.
run_() {
  local name="$1" want="$2" fragment="$3" text line
  shift 3
  text='on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: |'
  for line in "$@"; do text="$text
          $line"; done
  case_ "$name" "$want" "$fragment" -- .github/workflows/w.yml "$text"
}
# py_ NAME EXPECTED_EXIT FRAGMENT LINE...: one Python file, p.py, of the lines.
py_() {
  local name="$1" want="$2" fragment="$3" text
  shift 3
  text="$(printf '%s\n' "$@")"
  case_ "$name" "$want" "$fragment" -- scripts/lib/p.py "$text"
}

OK="ok: no git command names a branch of origin by its short name"
SHORT="names a branch of origin by its short name"

case_ "nothing to read is no pass" 1 "ERROR: no shell script, run step or Python file read" -- README.md "nothing"
sh_ "a script with no git command passes" 0 "$OK in 1 shell script(s), 0 run step(s) and 0 Python file(s)" 'echo hello'
sh_ "a script the lexer cannot read is refused" 1 "s.sh:3: a script the check cannot read" 'echo "open'

# The sites the class was found in, each in its own shape.
run_ "the release workflow's read of main is refused" 1 "w.yml:8: origin/main: $SHORT" \
  'set -eu' 'main=$(git rev-parse origin/main)'
run_ "its read of release/next is refused" 1 "w.yml:8: origin/release/next: $SHORT" \
  'set -eu' 'next=$(git rev-parse origin/release/next)'
run_ "the mutation sweep's diff against the base branch is refused" 1 "w.yml:9: \"origin/\$BASE_REF\"...HEAD: $SHORT" \
  'set -eu' 'git fetch origin "$BASE_REF"' 'git diff "origin/$BASE_REF"...HEAD > plan/pr.diff'

# Every spelling of a revision that holds the short name.
sh_ "a range that ends in the short name is refused" 1 "s.sh:3: HEAD...origin/main: $SHORT" 'git diff HEAD...origin/main'
sh_ "a two-dot range is refused" 1 "HEAD..origin/main: $SHORT" 'git log HEAD..origin/main'
sh_ "an exclusion is refused" 1 "^origin/main: $SHORT" 'git rev-list HEAD ^origin/main'
sh_ "a path read at the branch is refused" 1 "origin/main:Cargo.lock: $SHORT" 'git show origin/main:Cargo.lock'
sh_ "an ancestry check is refused" 1 "origin/release/1.0.x: $SHORT" \
  'if git merge-base --is-ancestor "$c" origin/release/1.0.x; then echo on; fi'
sh_ "a branch cut from the short name is refused" 1 "origin/main: $SHORT" 'git checkout -b next origin/main'
sh_ "a merge of the short name is refused" 1 "origin/main: $SHORT" 'git merge --no-ff origin/main'
sh_ "an option's value is refused" 1 "--not=origin/main: $SHORT" 'git log --not=origin/main'
sh_ "a git in another directory is refused" 1 "origin/main: $SHORT" 'git -C "$repo" rev-parse origin/main'
sh_ "a tag created with the short name is refused, as it is the name that shadows" 1 "origin/main: $SHORT" \
  'git tag origin/main "$c"'
sh_ "a git behind command is refused" 1 "origin/main: $SHORT" 'command git rev-parse origin/main'
sh_ "a git behind env and an assignment is refused" 1 "origin/main: $SHORT" 'env GIT_PAGER=cat git log origin/main'
sh_ "a git xargs runs is refused" 1 "origin/main: $SHORT" 'printf "%s\n" a b >list' 'xargs -n 1 git show origin/main <list'
sh_ "a git behind timeout is refused" 1 "origin/main: $SHORT" 'timeout 5 git rev-parse origin/main'
sh_ "a git behind nice is refused" 1 "origin/main: $SHORT" 'nice -n 5 git rev-parse origin/main'
sh_ "a git behind nohup, setsid, stdbuf or sudo is refused" 1 "s.sh:6: origin/main: $SHORT" \
  'nohup git rev-parse origin/main' 'setsid git rev-parse origin/main' \
  'stdbuf -oL git rev-parse origin/main' 'sudo git rev-parse origin/main'
sh_ "a program a variable names is read as git, as it may be one" 1 "s.sh:3: origin/main: $SHORT" \
  '"$GIT" rev-parse origin/main'
sh_ "and so is one a variable names behind a wrapper" 1 "s.sh:3: origin/main: $SHORT" \
  'timeout 5 "$GIT" rev-parse origin/main'
sh_ "a git inside a function and a substitution is refused" 1 "s.sh:4: origin/main: $SHORT" \
  'f() {' '  echo "$(git rev-parse origin/main)"' '}'
sh_ "a git in a script handed to bash is refused" 1 "s.sh:3: origin/main: $SHORT" \
  "bash -c 'git rev-parse origin/main'"
sh_ "a git in eval is refused" 1 "origin/main: $SHORT" "eval git rev-parse origin/main"

# What passes.
sh_ "the full name passes" 0 "$OK" 'git rev-parse --verify "refs/remotes/origin/main^{commit}"'
sh_ "a full name in a range and a refspec passes" 0 "$OK" \
  'git diff "refs/remotes/origin/$BASE...HEAD" --' \
  'git fetch origin "+refs/heads/$BASE:refs/remotes/origin/$BASE"'
sh_ "a pattern git matches under refs/remotes/ alone passes" 0 "$OK" \
  "git log --format=%H --remotes='origin/release/*' --not refs/remotes/origin/main"
sh_ "the remote itself and a branch of the remote named in a refspec pass" 0 "$OK" \
  'git fetch --no-tags origin main' 'git push origin refs/heads/x:refs/heads/x'
sh_ "a full tag and a full local branch of the shadowing name pass" 0 "$OK" \
  'git update-ref refs/tags/origin/main "$c"' 'git update-ref -d refs/heads/origin/main'
sh_ "a name that only ends in origin passes" 0 "$OK" 'git log upstream-origin/main myorigin/main'
sh_ "a message, an echo and a comment are text for a person" 0 "$OK" \
  'echo "run git rev-parse origin/main by hand"' \
  'refuse "origin/main is not fetched"' \
  '# git rev-parse origin/main'
# A commit or tag message, a log search and a grep pattern are text git
# never reads as a revision; the revisions beside them are still read.
sh_ "a commit message that names the short name is text" 0 "$OK" \
  'git commit -m "fix the read of origin/main"' 'git commit -am "origin/main"' \
  'git commit --message="origin/main"' 'git commit -q --file origin/notes.txt' 'git commit -morigin/main'
sh_ "a tag message and a merge message are text" 0 "$OK" \
  'git tag -a v1.0.0 -m "not origin/main" "$c"' 'git merge --no-ff -m "Merge origin/main" refs/remotes/origin/main'
sh_ "a log search is text" 0 "$OK" \
  "git log --grep='origin/main' --oneline" 'git log --author origin/x --committer=origin/y HEAD'
sh_ "a grep pattern is text" 0 "$OK" \
  "git grep -n 'origin/' -- scripts" "git grep -e 'origin/' -f origin/patterns.txt HEAD"
sh_ "a revision a commit reuses the message of is still read" 1 "s.sh:3: origin/main: $SHORT" 'git commit -C origin/main'
sh_ "a revision beside a commit message is still read" 1 "s.sh:3: origin/main: $SHORT" \
  'git commit-tree -m "a tree" -p origin/main "$tree"'
sh_ "a merge's revision is still read after its message" 1 "s.sh:3: origin/main: $SHORT" 'git merge -m "Merge" origin/main'
sh_ "a log's -m takes no value, so the revision after it is read" 1 "s.sh:3: origin/main: $SHORT" 'git log -m origin/main'
sh_ "a merge's -s takes the strategy, so -sm is no message" 1 "s.sh:3: origin/main: $SHORT" 'git merge -sm origin/main'
sh_ "a log search's revision is still read" 1 "s.sh:3: origin/main: $SHORT" "git log --grep=x origin/main"
sh_ "a revision a grep searches is still read" 1 "s.sh:3: origin/main: $SHORT" "git grep -n 'x' origin/main -- scripts"
sh_ "a grep given its pattern by -e reads every operand as a revision" 1 "s.sh:3: origin/main: $SHORT" \
  "git grep -e x origin/main"
sh_ "and so does one given its pattern by an attached -e" 1 "s.sh:3: origin/main: $SHORT" "git grep -nex origin/main"
sh_ "a short name in another program's words is not a git command" 0 "$OK" \
  'grep -n "origin/main" notes.txt >hits.txt'
sh_ "an expansion before the slash is not seen" 0 "$OK" 'git rev-parse "$REMOTE/main"'
run_ "a run step with the full names passes" 0 "$OK in 0 shell script(s), 1 run step(s) and 0 Python file(s)" \
  'set -eu' 'main=$(git rev-parse --verify "refs/remotes/origin/main^{commit}")'

# Python.
py_ "a git argument list with the short name is refused" 1 "scripts/lib/p.py:2: \"origin/main\": $SHORT" \
  'import subprocess' 'subprocess.run(["git", "rev-parse", "origin/main"], check=True)'
py_ "a short name built in an f-string is refused" 1 "scripts/lib/p.py:2: " \
  'import subprocess' 'subprocess.run(["git", "diff", f"origin/{base}...HEAD"], check=True)'
py_ "a range in a string is refused" 1 "\"HEAD..origin/main\": $SHORT" 'RANGE = "HEAD..origin/main"'
py_ "the full name passes" 0 "$OK in 0 shell script(s), 0 run step(s) and 1 Python file(s)" \
  'import subprocess' 'subprocess.run(["git", "rev-parse", "refs/remotes/origin/main"], check=True)'
py_ "a docstring and a comment pass" 0 "$OK" \
  '"""Reads origin/main as refs/remotes/origin/main."""' '' 'def f():' '    """origin/main, for a person."""' '    return 1  # origin/main'
py_ "a file Python cannot read is refused" 1 "scripts/lib/p.py:1: a Python file the check cannot read" 'x = """open'
case_ "the crafted cases of a Python module are not read" 0 "$OK in 1 shell script(s), 0 run step(s) and 0 Python file(s)" \
  -- scripts/lib/p_tests.py 'CASE = "git reset --hard origin/main"' s.sh 'echo hello'

# The gate as it runs on the repository, on the files git lists: a script
# not yet added is read, and a script the ignore rules name is not. The
# gate's own copy is the one tracked script.
READS="$(printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' 'git rev-parse origin/main')"
listed "$CHECK" "an untracked script is read" 1 "new.sh:3: origin/main: $SHORT" "ignored.sh" \
  new.sh "$READS" ignored.sh "$READS"
listed "$CHECK" "an ignored script is not read" 0 "$OK in 1 shell script(s)" "ignored.sh" \
  ignored.sh "$READS"

echo "check-remote-refs crafted cases: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
