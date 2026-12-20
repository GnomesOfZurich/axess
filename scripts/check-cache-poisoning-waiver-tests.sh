#!/usr/bin/env bash
# axess: crafted cases for scripts/check-cache-poisoning-waiver.sh.
#
# Each case writes a small repository under a temporary root: a zizmor.yml
# that waives cache-poisoning for ci.yml, mutants.yml and hardening.yml, the
# three workflows, and a release.yml that calls ci.yml from a job that needs
# its tag check. A case replaces one of those files, or adds one, runs the
# check against the tree with `--root` and asserts the exit status and a
# fragment of the output: every condition the waiver rests on is refused by
# file and line when it stops holding, and the forms that keep it pass. The
# last case runs the check on the repository itself.
#
# Usage: ./scripts/check-cache-poisoning-waiver-tests.sh

# The cases hold workflow text as data: a dollar sign in single quotes is
# meant as written.
# shellcheck disable=SC2016
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$SCRIPT_DIR/check-cache-poisoning-waiver.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-cache-poisoning-waiver.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"

passed=0
failed=0
n=0

SHA=0123456789abcdef0123456789abcdef01234567

ZIZMOR='rules:
  cache-poisoning:
    ignore:
      - ci.yml
      - mutants.yml
      - hardening.yml'

# ci STEPS [HEAD]: a CI workflow whose one job runs the checkout and then
# STEPS; HEAD replaces the lines from `permissions:` to `jobs:`.
ci() {
  local head="${2-permissions:
  contents: read
}"
  printf '%s\n' "name: CI
on:
  push:
    branches: [main]
  workflow_call:
${head}jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@$SHA # v7
$1"
}

# The step condition that skips a cache in a run for a tag.
TAG_IF='      - if: ${{ !startsWith(github.ref, '"'refs/tags/'"') }}'

CI="$(ci "$TAG_IF"'
        uses: Swatinem/rust-cache@'"$SHA"' # v2
      - run: cargo test --locked')"

# calls USES [NAME]: a workflow named NAME (CI by default) that a push to
# main or a caller starts, whose one job calls the workflow USES names.
calls() {
  printf '%s\n' "name: ${2:-CI}
on:
  push:
    branches: [main]
  workflow_call:
permissions:
  contents: read
jobs:
  inner:
    uses: $1"
}

# called STEPS [NAME]: a workflow named NAME (Warm by default) that only a
# caller starts, whose one job runs STEPS.
called() {
  printf '%s\n' "name: ${2:-Warm}
on:
  workflow_call:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
$1"
}

MUTANTS='name: Mutants
on:
  push:
    branches: [release/next]
permissions:
  contents: read
jobs:
  sweep:
    runs-on: ubuntu-latest
    steps:
      - run: ./scripts/mutants.sh'

HARDENING='name: Hardening
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  supply-chain:
    runs-on: ubuntu-latest
    steps:
      - run: ./scripts/supply-chain.sh'

# release JOBS [ON]: a release workflow with the tag check, a job that calls
# ci.yml after it, and JOBS; ON replaces the trigger's lines.
release() {
  local on="${2-  push:
    tags: ['v*']
  workflow_dispatch:}"
  printf '%s\n' "name: Release
on:
$on
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - run: ./scripts/check-release-version.sh
  ci:
    needs: verify
    uses: ./.github/workflows/ci.yml
$1"
}

PACKAGE="  package:
    needs: [verify, ci]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@$SHA # v7
      - run: cargo package --locked"
RELEASE="$(release "$PACKAGE")"

# case_ NAME EXPECTED_EXIT FRAGMENT [FILE CONTENT...]: the base tree with each
# FILE written over it (an empty CONTENT removes the file), checked with
# --root.
case_() {
  local name="$1" want="$2" fragment="$3"
  shift 3
  n=$((n + 1))
  local tree="$WORK/tree-$n"
  mkdir -p "$tree/.github/workflows"
  printf '%s\n' "$ZIZMOR" > "$tree/zizmor.yml"
  printf '%s\n' "$CI" > "$tree/.github/workflows/ci.yml"
  printf '%s\n' "$MUTANTS" > "$tree/.github/workflows/mutants.yml"
  printf '%s\n' "$HARDENING" > "$tree/.github/workflows/hardening.yml"
  printf '%s\n' "$RELEASE" > "$tree/.github/workflows/release.yml"
  while [ $# -gt 0 ]; do
    if [ -z "$2" ]; then
      rm -f "${tree:?}/$1"
    else
      mkdir -p "$(dirname "$tree/$1")"
      printf '%s\n' "$2" > "$tree/$1"
    fi
    shift 2
  done
  local out status
  out="$("$CHECK" --root "$tree" 2>"$WORK/stderr")"
  status=$?
  judge "$name" "$want" "$fragment" "$status" "$out"
}

W=.github/workflows

case_ "the waiver's conditions all holding passes" 0 "ok: zizmor.yml waives cache-poisoning in 3 workflow(s)"

# ── The waiver itself ─────────────────────────────────────────────
case_ "a waiver for release.yml is refused" 1 "zizmor.yml:7: the cache-poisoning waiver covers ci.yml, mutants.yml and hardening.yml alone, not release.yml" \
  zizmor.yml "$ZIZMOR
      - release.yml"
case_ "a waiver for a workflow other than ci.yml, mutants.yml and hardening.yml is refused" 1 "not docs.yml" \
  zizmor.yml "$ZIZMOR
      - docs.yml"
case_ "the audit disabled everywhere is refused" 1 "disables the audit in every workflow, release.yml included" \
  zizmor.yml 'rules:
  cache-poisoning:
    disable: true'
case_ "a waiver narrowed to a line passes" 0 "ok: zizmor.yml waives cache-poisoning in 1 workflow(s)" \
  zizmor.yml 'rules:
  cache-poisoning:
    ignore:
      - ci.yml:12'
case_ "no waiver still holds release.yml to no cache" 1 "release.yml:" \
  zizmor.yml 'rules: {}' \
  "$W/release.yml" "$(release "$PACKAGE
  more:
    runs-on: ubuntu-latest
    steps:
      - uses: Swatinem/rust-cache@$SHA # v2")"
case_ "a missing zizmor.yml is refused" 1 "no zizmor.yml" \
  zizmor.yml ""
case_ "a waived workflow that is not there is refused" 1 "mutants.yml: the waiver names a workflow that is not there" \
  "$W/mutants.yml" ""

# ── No secret but a read-only GITHUB_TOKEN ────────────────────────
case_ "a stored secret in a waived workflow is refused" 1 "ci.yml:15: names a secret other than GITHUB_TOKEN" \
  "$W/ci.yml" "$(ci '      - run: cargo test --locked
        env:
          TOKEN: ${{ secrets.CRATES_TOKEN }}')"
case_ "the GITHUB_TOKEN by name passes" 0 "ok:" \
  "$W/ci.yml" "$(ci '      - run: gh api repos/acme/example
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}')"
case_ "the job's token as github.token passes" 0 "ok:" \
  "$W/ci.yml" "$(ci '      - run: gh api repos/acme/example
        env:
          GH_TOKEN: ${{ github.token }}')"
case_ "a secret read by index is refused" 1 "names a secret other than GITHUB_TOKEN" \
  "$W/mutants.yml" "$MUTANTS
        env:
          TOKEN: \${{ secrets[ 'NPM_TOKEN' ] }}"
case_ "the whole secrets context is refused" 1 "names a secret other than GITHUB_TOKEN" \
  "$W/hardening.yml" "$HARDENING
        env:
          ALL: \${{ toJSON(secrets) }}"
case_ "a secret named in a step's condition is refused" 1 "names a secret other than GITHUB_TOKEN" \
  "$W/ci.yml" "$(ci '      - if: ${{ secrets.DEPLOY_KEY != '"''"' }}
        run: echo set')"
case_ "secrets handed on to a called workflow are refused" 1 "mutants.yml:9: hands secrets to the workflow it calls" \
  "$W/mutants.yml" 'name: Mutants
on:
  push:
    branches: [release/next]
permissions:
  contents: read
jobs:
  sweep:
    secrets: inherit
    uses: ./.github/workflows/sweep.yml' \
  "$W/sweep.yml" 'name: Sweep
on:
  workflow_call:
permissions:
  contents: read
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: ./scripts/mutants.sh'
case_ "a secret a caller may hand in is refused" 1 "ci.yml:6: declares secrets a calling workflow hands it" \
  "$W/ci.yml" 'name: CI
on:
  push:
    branches: [main]
  workflow_call:
    secrets:
      registry-token:
        required: false
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test --locked'
case_ "an expression the check cannot read is refused" 1 "ci.yml:13: an expression the check cannot read" \
  "$W/ci.yml" "$(ci '      - run: echo ${{ github.sha')"

# ── The token reads and nothing more ──────────────────────────────
case_ "a token that writes the contents is refused" 1 "ci.yml:7: the GITHUB_TOKEN may write (contents: write)" \
  "$W/ci.yml" "$(ci '      - run: cargo test --locked' 'permissions:
  contents: write
')"
case_ "a job that may ask for an OIDC token is refused" 1 "hardening.yml:11: the GITHUB_TOKEN may write (id-token: write)" \
  "$W/hardening.yml" 'name: Hardening
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  supply-chain:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - run: ./scripts/supply-chain.sh'
case_ "write-all is refused" 1 "the GITHUB_TOKEN may write (write-all)" \
  "$W/ci.yml" "$(ci '      - run: cargo test --locked' 'permissions: write-all
')"
case_ "no top-level permissions is refused" 1 "ci.yml: sets no top-level permissions" \
  "$W/ci.yml" "$(ci '      - run: cargo test --locked' '')"
case_ "permissions with no value are refused" 1 "ci.yml:6: the GITHUB_TOKEN may write (no value, which leaves the default)" \
  "$W/ci.yml" "$(ci '      - run: cargo test --locked' 'permissions:
')"
case_ "read-all passes" 0 "ok:" \
  "$W/ci.yml" "$(ci '      - run: cargo test --locked' 'permissions: read-all
')"
case_ "no permission at all passes" 0 "ok:" \
  "$W/ci.yml" "$(ci '      - run: cargo test --locked' 'permissions: {}
')"

# ── No publish or release step ────────────────────────────────────
case_ "cargo publish is refused" 1 "ci.yml:13: runs a publish or release step (cargo publish)" \
  "$W/ci.yml" "$(ci '      - run: cargo publish --locked -p axess')"
case_ "cargo publish after a toolchain and a flag is refused" 1 "(cargo publish)" \
  "$W/ci.yml" "$(ci '      - run: CARGO_TERM_COLOR=always cargo +stable --locked publish -p axess')"
case_ "cargo publish --dry-run passes" 0 "ok:" \
  "$W/ci.yml" "$(ci '      - run: |
          for c in axess-clock axess; do
            cargo publish --dry-run -p "$c"
          done')"
case_ "a push from a waived workflow is refused" 1 "(git push)" \
  "$W/mutants.yml" "$MUTANTS
      - run: git -C . push origin HEAD:main"
case_ "a GitHub release from a waived workflow is refused" 1 "(gh release)" \
  "$W/hardening.yml" "$HARDENING
      - run: gh release create \"\$TAG\" --verify-tag"
case_ "a release action is refused" 1 "ci.yml:13: uses a publish or release action (softprops/action-gh-release)" \
  "$W/ci.yml" "$(ci '      - uses: softprops/action-gh-release@'"$SHA"' # v2')"
case_ "the crates.io token action is refused" 1 "(rust-lang/crates-io-auth-action)" \
  "$W/ci.yml" "$(ci '      - uses: rust-lang/crates-io-auth-action@'"$SHA"' # v1')"
case_ "the tag script run from a waived workflow is refused" 1 "(scripts/tag-release.sh)" \
  "$W/ci.yml" "$(ci '      - run: "$GITHUB_WORKSPACE/scripts/tag-release.sh"')"
case_ "a publish inside a local action a waived workflow uses is refused" 1 ".github/actions/ship/action.yml:6: runs a publish or release step (cargo publish)" \
  "$W/mutants.yml" "$MUTANTS
      - uses: ./.github/actions/ship" \
  .github/actions/ship/action.yml 'name: ship
runs:
  using: composite
  steps:
    - shell: bash
      run: cargo publish -p axess'
case_ "a local action written as action.yaml is read" 1 ".github/actions/ship/action.yaml:6: runs a publish or release step (cargo publish)" \
  "$W/mutants.yml" "$MUTANTS
      - uses: ./.github/actions/ship" \
  .github/actions/ship/action.yaml 'name: ship
runs:
  using: composite
  steps:
    - shell: bash
      run: cargo publish -p axess'
case_ "a waived workflow that calls the release workflow is refused" 1 "(./.github/workflows/release.yml)" \
  "$W/hardening.yml" 'name: Hardening
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  again:
    uses: ./.github/workflows/release.yml'

# ── release.yml restores no cache in any job ──────────────────────
case_ "a cache step in a release job is refused" 1 "release.yml:22: restores a cache in release.yml's job package (swatinem/rust-cache)" \
  "$W/release.yml" "$(release "$PACKAGE
      - uses: Swatinem/rust-cache@$SHA # v2")"
case_ "a cache step in a release job is refused under the tag guard too" 1 "restores a cache in release.yml's job package" \
  "$W/release.yml" "$(release "$PACKAGE
$TAG_IF
        uses: Swatinem/rust-cache@$SHA # v2")"
case_ "a cache restore action is refused" 1 "(actions/cache/restore)" \
  "$W/release.yml" "$(release "$PACKAGE
      - uses: actions/cache/restore@$SHA # v4
        with:
          path: ~/.cargo/bin
          key: tools")"
case_ "a setup action's cache input is refused" 1 "(actions/setup-python with cache)" \
  "$W/release.yml" "$(release "$PACKAGE
      - uses: actions/setup-python@$SHA # v6
        with:
          python-version: '3.13'
          cache: pip")"
case_ "a setup action that caches by default is refused" 1 "(actions/setup-go, which caches unless told not to)" \
  "$W/release.yml" "$(release "$PACKAGE
      - uses: actions/setup-go@$SHA # v6")"
case_ "a setup action told not to cache passes" 0 "ok:" \
  "$W/release.yml" "$(release "$PACKAGE
      - uses: actions/setup-go@$SHA # v6
        with:
          cache: false")"
case_ "a compiler cache action in a release job is refused" 1 "release.yml:22: restores a cache in release.yml's job package (mozilla-actions/sccache-action)" \
  "$W/release.yml" "$(release "$PACKAGE
      - uses: Mozilla-Actions/sccache-action@$SHA # v0.0.9")"
case_ "a compiler cache action in the called CI workflow is refused" 1 "ci.yml:13: restores a cache in release.yml's job ci (mozilla-actions/sccache-action)" \
  "$W/ci.yml" "$(ci '      - uses: mozilla-actions/sccache-action@'"$SHA"' # v0.0.9')"
case_ "a toolchain action that caches by default in the called CI workflow is refused" 1 "ci.yml:13: restores a cache in release.yml's job ci (actions-rust-lang/setup-rust-toolchain, which caches unless told not to)" \
  "$W/ci.yml" "$(ci '      - uses: actions-rust-lang/setup-rust-toolchain@'"$SHA"' # v1')"
case_ "a toolchain action told not to cache passes" 0 "ok:" \
  "$W/ci.yml" "$(ci '      - uses: actions-rust-lang/setup-rust-toolchain@'"$SHA"' # v1
        with:
          cache: false')"
case_ "an action the check does not know in the called CI workflow is refused" 1 "ci.yml:13: uses acme/setup-tool, which the check does not know to restore no cache, in release.yml's job ci" \
  "$W/ci.yml" "$(ci '      - uses: acme/setup-tool@'"$SHA"' # v1')"
case_ "an action the check does not know in a release job is refused" 1 "release.yml:22: uses acme/setup-tool, which the check does not know to restore no cache, in release.yml's job package" \
  "$W/release.yml" "$(release "$PACKAGE
      - uses: acme/setup-tool@$SHA # v1")"
case_ "an action the check does not know under the tag guard in the called CI workflow passes" 0 "ok:" \
  "$W/ci.yml" "$(ci "$TAG_IF"'
        uses: acme/setup-tool@'"$SHA"' # v1')"
case_ "a cache restored in a local action of a release job is refused" 1 ".github/actions/warm/action.yml:5: restores a cache in release.yml's job package" \
  "$W/release.yml" "$(release "$PACKAGE
      - uses: ./.github/actions/warm")" \
  .github/actions/warm/action.yml 'name: warm
runs:
  using: composite
  steps:
    - uses: Swatinem/rust-cache@0123456789abcdef0123456789abcdef01234567 # v2'
case_ "an unguarded cache in the called CI workflow is refused" 1 "ci.yml:13: restores a cache in release.yml's job ci" \
  "$W/ci.yml" "$(ci '      - uses: Swatinem/rust-cache@'"$SHA"' # v2
      - run: cargo test --locked')"
case_ "a cache in the called workflow under another guard is refused" 1 "restores a cache in release.yml's job ci" \
  "$W/ci.yml" "$(ci '      - if: ${{ github.event_name != '"'push'"' }}
        uses: Swatinem/rust-cache@'"$SHA"' # v2')"
case_ "the tag guard in a job that skips the tag check is refused" 1 "release.yml:14: the job ci runs before the tag check, so the tag guard on a cache in what it calls does not hold" \
  "$W/release.yml" "$(release "$PACKAGE" | sed 's/^    needs: verify$/    needs: []/')"
case_ "the tag guard in a release workflow a branch push starts is refused" 1 "a run of it may be for a branch" \
  "$W/release.yml" "$(release "$PACKAGE" '  push:
    tags: ['"'v*'"']
    branches: [main]
  workflow_dispatch:')"
case_ "a remote called workflow in release.yml is refused" 1 "calls a workflow of another repository, which the check cannot read" \
  "$W/release.yml" "$(release "$PACKAGE
  remote:
    needs: verify
    uses: acme/workflows/.github/workflows/build.yml@$SHA")"
case_ "an unguarded cache in a workflow the called CI workflow calls is refused" 1 ".github/workflows/warm.yml:10: restores a cache in release.yml's job ci (swatinem/rust-cache)" \
  "$W/ci.yml" "$(calls ./.github/workflows/warm.yml)" \
  "$W/warm.yml" "$(called '      - uses: Swatinem/rust-cache@'"$SHA"' # v2')"
case_ "a guarded cache in a workflow the called CI workflow calls passes" 0 "ok:" \
  "$W/ci.yml" "$(calls ./.github/workflows/warm.yml)" \
  "$W/warm.yml" "$(called "$TAG_IF"'
        uses: Swatinem/rust-cache@'"$SHA"' # v2')"
case_ "an unguarded cache two calls below release.yml is refused" 1 ".github/workflows/deeper.yml:10: restores a cache in release.yml's job ci" \
  "$W/ci.yml" "$(calls ./.github/workflows/warm.yml)" \
  "$W/warm.yml" "$(calls ./.github/workflows/deeper.yml Warm)" \
  "$W/deeper.yml" "$(called '      - uses: Swatinem/rust-cache@'"$SHA"' # v2' Deeper)"
case_ "a remote workflow the called CI workflow calls is refused" 1 "ci.yml:10: calls a workflow of another repository, which the check cannot read, in release.yml's job ci" \
  "$W/ci.yml" "$(calls "acme/workflows/.github/workflows/build.yml@$SHA")"
case_ "a workflow the called CI workflow calls that calls it back is read once" 0 "ok:" \
  "$W/ci.yml" "$(calls ./.github/workflows/warm.yml)" \
  "$W/warm.yml" "$(calls ./.github/workflows/ci.yml Warm)"
case_ "a release.yml that is not there is refused" 1 "release.yml: not there" \
  "$W/release.yml" ""
case_ "a waived workflow the reader refuses is refused" 1 "hardening.yml:2: the YAML cannot be read" \
  "$W/hardening.yml" 'name: Hardening
on: !!str push'

out="$("$CHECK" --root 2>"$WORK/stderr")"
judge "--root without a directory is a usage error" 2 "usage:" "$?" "$out"

out="$("$CHECK" 2>"$WORK/stderr")"
judge "the repository holds its waiver" 0 "ok: zizmor.yml waives cache-poisoning in 3 workflow(s)" "$?" "$out"

echo "check-cache-poisoning-waiver: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
