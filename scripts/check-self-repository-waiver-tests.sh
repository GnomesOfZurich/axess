#!/usr/bin/env bash
# axess: crafted cases for scripts/check-self-repository-waiver.sh.
#
# Each case writes a root holding a zizmor.yml and a
# scripts/install-actionlint.sh that pins a version, runs the check against
# it with `--root` and asserts the exit status and a fragment of the output.
# The cases that read the scratch workflows run the actionlint on PATH, so
# they need the version scripts/install-actionlint.sh pins, as the check
# itself does; the cases about another version, a later actionlint that
# reads the `$/` form, or a missing program run against stand-ins on a PATH
# of their own.
#
# Usage: ./scripts/check-self-repository-waiver-tests.sh

# The cases hold workflow and script text as data: a dollar sign in single
# quotes is meant as written.
# shellcheck disable=SC2016
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$SCRIPT_DIR/check-self-repository-waiver.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-self-repository-waiver.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

passed=0
failed=0
n=0

PINNED="$(sed -n 's/^ACTIONLINT_VERSION=//p' "$SCRIPT_DIR/install-actionlint.sh")"
LATER=9.9.9

DISABLED='rules:
  self-repository:
    disable: true'

# root ZIZMOR VERSION: a root with that zizmor.yml and an install script
# pinning VERSION (none when empty); its path is in $root.
root() {
  n=$((n + 1))
  root="$WORK/root-$n"
  mkdir -p "$root/scripts"
  [ -z "$1" ] || printf '%s\n' "$1" > "$root/zizmor.yml"
  if [ -n "$2" ]; then
    printf '#!/usr/bin/env bash\nset -euo pipefail\n\nACTIONLINT_VERSION=%s\n' "$2" > "$root/scripts/install-actionlint.sh"
  else
    printf '#!/usr/bin/env bash\nset -euo pipefail\n' > "$root/scripts/install-actionlint.sh"
  fi
}

# stand_in NAME VERSION MODE: an actionlint in $WORK/bin-NAME that states
# VERSION and, for a workflow, accepts every one (`reads`), refuses the one
# that writes `$/` by name (`refuses`), refuses it without naming it
# (`mute`) or refuses every one (`broken`).
stand_in() {
  local dir="$WORK/bin-$1"
  mkdir -p "$dir"
  cat > "$dir/actionlint" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = -version ]; then
  printf '%s\ninstalled by a test\n' "$2"
  exit 0
fi
case "$3" in
  reads) exit 0 ;;
  broken) echo "w.yml:1:1: something else [syntax-check]"; exit 1 ;;
esac
if grep -q 'uses: [$]/' .github/workflows/*.yml; then
  if [ "$3" = refuses ]; then
    echo '.github/workflows/w.yml:9:15: specifying action "\$/.github/actions/hello" in invalid format because ref is missing [action]'
  else
    echo 'a finding'
  fi
  exit 1
fi
exit 0
EOF
  chmod +x "$dir/actionlint"
}

# case_ NAME EXPECTED_EXIT FRAGMENT PATH_PREFIX: run the check on $root with
# PATH_PREFIX (empty for none) in front of PATH.
case_() {
  local name="$1" want="$2" fragment="$3" prefix="$4"
  local out status
  out="$(PATH="${prefix:+$prefix:}$PATH" "$CHECK" --root "$root" 2>"$WORK/stderr")"
  status=$?
  judge "$name" "$want" "$fragment" "$status" "$out"
}

# ── The pinned actionlint on PATH ─────────────────────────────────
root "$DISABLED" "$PINNED"
case_ "the pinned actionlint refuses the \$/ form, so the waiver holds" 0 \
  "ok: actionlint $PINNED refuses the \`\$/\` local-action form" ""

out="$("$CHECK" 2>"$WORK/stderr")"
judge "the repository's waiver holds against the pinned actionlint" 0 \
  "ok: actionlint $PINNED refuses the \`\$/\` local-action form" "$?" "$out"

root "$DISABLED" "$LATER"
case_ "a pin the installed actionlint is not is refused" 1 \
  "actionlint $PINNED is installed and scripts/install-actionlint.sh pins $LATER" ""

# ── A later actionlint, by stand-in ───────────────────────────────
stand_in later-reads "$LATER" reads
stand_in later-refuses "$LATER" refuses
root "$DISABLED" "$LATER"
case_ "a later pinned actionlint that reads the \$/ form ends the waiver" 1 \
  "actionlint $LATER reads the \`\$/\` local-action form" "$WORK/bin-later-reads"
case_ "a later pinned actionlint that still refuses it keeps the waiver" 0 \
  "ok: actionlint $LATER refuses the \`\$/\` local-action form" "$WORK/bin-later-refuses"

stand_in pinned-reads "$PINNED" reads
root "$DISABLED" "$PINNED"
case_ "the pinned version reading the \$/ form ends the waiver" 1 \
  "reads the \`\$/\` local-action form: enable zizmor's self-repository audit" "$WORK/bin-pinned-reads"

stand_in broken "$PINNED" broken
case_ "an actionlint that refuses the ./ form cannot judge" 1 \
  "refuses the scratch workflow that writes the \`./\` form" "$WORK/bin-broken"
stand_in mute "$PINNED" mute
case_ "a refusal that does not name the \$/ form cannot judge" 1 \
  "without naming the \`\$/\` action" "$WORK/bin-mute"

# ── No actionlint at all ──────────────────────────────────────────
mkdir -p "$WORK/bin-none"
for tool in bash dirname sed python3 cat env; do
  ln -s "$(command -v "$tool")" "$WORK/bin-none/$tool"
done
out="$(PATH="$WORK/bin-none" "$CHECK" --root "$root" 2>"$WORK/stderr")"
judge "no actionlint is refused" 1 "actionlint is not installed" "$?" "$out"

# ── The waiver and the pin ────────────────────────────────────────
root 'rules: {}' "$PINNED"
case_ "a zizmor.yml that runs the audit has no waiver to hold" 0 \
  "ok: zizmor.yml runs the self-repository audit" "$WORK/bin-pinned-reads"
root 'rules:
  self-repository:
    disable: false' "$PINNED"
case_ "the audit disabled as false is run" 0 \
  "ok: zizmor.yml runs the self-repository audit" "$WORK/bin-pinned-reads"
root 'rules:
  self-repository:
    disable: yes' "$PINNED"
case_ "a disable the check cannot read is refused" 1 \
  "zizmor.yml:3: the self-repository rule's \`disable\` is neither true nor false" ""
root "" "$PINNED"
case_ "a root without zizmor.yml is refused" 1 "no zizmor.yml" ""
root "$DISABLED" ""
case_ "an install script that pins no version is refused" 1 \
  "scripts/install-actionlint.sh pins no ACTIONLINT_VERSION" ""

out="$("$CHECK" --root 2>"$WORK/stderr")"
judge "--root without a directory is a usage error" 2 "usage:" "$?" "$out"

echo "check-self-repository-waiver: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
