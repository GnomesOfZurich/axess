#!/usr/bin/env bash
# axess: crafted cases for scripts/check-facade-features.sh.
#
# Each case writes the facade's manifest as `cargo metadata` gives it and a
# tree as `cargo tree --prefix none` prints it, runs the check on the two
# with `--metadata` and `--tree`, and asserts the exit status and a
# fragment of the output. The refusals are the contract: with no feature
# chosen, no feature a facade feature names is on, and no optional
# dependency a facade feature names is in the tree. The check run on the
# repository reads cargo's own answers.
#
# Usage: ./scripts/check-facade-features-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$SCRIPT_DIR/check-facade-features.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-facade-features.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"

passed=0
failed=0

# dep NAME FEATURES [OPTIONAL [RENAME [KIND]]]: one dependency entry, FEATURES
# a JSON list.
dep() {
  local rename="null" kind="null"
  [ -z "${4:-}" ] || rename="\"$4\""
  [ -z "${5:-}" ] || kind="\"$5\""
  printf '{"name":"%s","rename":%s,"kind":%s,"target":null,"optional":%s,"uses_default_features":false,"features":%s}' \
    "$1" "$rename" "$kind" "${3:-false}" "$2"
}

DEPS="[$(dep axess-core '["default-error-response","serde"]'),$(dep axess-identity '["serde"]'),$(dep cedar-policy '[]' true)]"
FEATURES='{"default":["authz","device"],"authz":["axess-core/authz","dep:cedar-policy"],"device":["axess-core/device"],"testing":["axess-core/testing","axess-identity/testing"]}'

# manifest DEPENDENCIES FEATURES: the facade's entry, beside another package.
manifest() {
  printf '{"packages":[{"name":"axess-core","dependencies":[],"features":{"authz":[]}},{"name":"axess","dependencies":%s,"features":%s}]}\n' "$1" "$2"
}

# The tree of the facade as it stands: the features its own lines name.
TREE='axess v0.21.0 (/src/axess)
axess-core feature "default-error-response"
axess-core v0.21.0 (/src/axess-core)
axess-identity feature "serde"
axess-identity v0.21.0 (/src/axess-identity)
axess-core feature "serde"
serde_derive v1.0.229 (proc-macro)'

# case NAME EXPECTED_EXIT FRAGMENT MANIFEST TREE: run the check on the two.
case_() {
  local name="$1" want="$2" fragment="$3"
  printf '%s\n' "$4" > "$WORK/metadata.json"
  printf '%s\n' "$5" > "$WORK/tree.txt"
  local out status
  out="$("$CHECK" --metadata "$WORK/metadata.json" --tree "$WORK/tree.txt" 2>"$WORK/stderr")"
  status=$?
  judge "$name" "$want" "$fragment" "$status" "$out"
}

FACADE="$(manifest "$DEPS" "$FEATURES")"
OK='ok: with no feature chosen, `axess` turns on nothing its own features turn on: 4 features of the crates beneath it and 1 optional dependency checked'

case_ "the facade with only its own lines' features on passes" 0 "$OK" "$FACADE" "$TREE"
case_ "a facade feature named on the facade's own line is refused" 1 \
  'axess-core/authz is on, which the facade'"'"'s feature `authz` turns on' "$FACADE" "$TREE
axess-core feature \"authz\""
case_ "a facade feature a crate beneath it turns on is refused, a repeat mark after it" 1 \
  'axess-core/device is on, which the facade'"'"'s feature `device` turns on' "$FACADE" "$TREE
axess-core feature \"device\" (*)"
case_ "an optional dependency of a facade feature in the tree is refused" 1 \
  'cedar-policy is in the tree, an optional dependency the facade'"'"'s feature `authz` turns on' "$FACADE" "$TREE
cedar-policy v4.15.0
cedar-policy-core v4.15.0"
case_ "a feature two facade features name is refused with both" 1 \
  'axess-core/testing is on, which the facade'"'"'s features `memory` and `testing` turn on' \
  "$(manifest "$DEPS" '{"testing":["axess-core/testing"],"memory":["axess-core/testing"]}')" "$TREE
axess-core feature \"testing\""
case_ "a weak feature a facade feature names is refused when on" 1 \
  'axess-core/fido2 is on, which the facade'"'"'s feature `fido2` turns on' \
  "$(manifest "$DEPS" '{"fido2":["axess-core?/fido2"]}')" "$TREE
axess-core feature \"fido2\""
case_ "a renamed dependency is read as its package" 1 \
  'axess-core/authz is on, which the facade'"'"'s feature `authz` turns on' \
  "$(manifest "[$(dep axess-core '["default-error-response","serde"]' false core),$(dep axess-identity '["serde"]')]" '{"authz":["core/authz"]}')" "$TREE
axess-core feature \"authz\""
case_ "a feature of another crate that no facade feature names passes" 0 "$OK" "$FACADE" "$TREE
tokio feature \"rt\"
axess-core feature \"memory-free\""
case_ "a crate with a facade feature's name but another feature passes" 0 "$OK" "$FACADE" "$TREE
axess-core feature \"default\""
case_ "a dev-dependency a facade feature names is not read" 0 \
  '0 features of the crates beneath it and 0 optional dependencies checked' \
  "$(manifest "[$(dep axess-core '["default-error-response","serde"]'),$(dep axess-identity '["serde"]'),$(dep axess-testing '[]' false '' dev)]" '{"testing":["axess-testing/testing"]}')" "$TREE
axess-testing feature \"testing\""
case_ "a tree without a feature the facade's own line names fails" 1 \
  "the tree does not show what the facade's own dependency lines turn on (axess-core/serde)" \
  "$FACADE" "$(grep -v 'axess-core feature "serde"' <<<"$TREE")"
case_ "a tree without the facade fails" 1 \
  "the tree does not show what the facade's own dependency lines turn on (the \`axess\` line itself)" \
  "$(manifest "[]" '{}')" ''
case_ "a manifest without the facade fails" 1 "cargo metadata names no package \`axess\`" \
  '{"packages":[{"name":"axess-core","dependencies":[],"features":{}}]}' "$TREE"

out="$("$CHECK" --tree "$WORK/tree.txt" 2>"$WORK/stderr")"
judge "a tree without a manifest prints the usage" 2 "usage:" "$?" "$out"

echo "check-facade-features tests: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
