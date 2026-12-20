# shellcheck shell=bash disable=SC2016,SC2154
# Cases for scripts/check-workflow-pins.sh: the job that creates the release
# tag (it runs scripts/tag-release.sh) runs for main alone, and its workflow
# on a push to main and nothing else. Sourced by
# scripts/check-workflow-pins-tests.sh.

TAG_SCRIPT='#!/usr/bin/env bash
echo tagged'
GUARD_MESSAGE="the job tag runs scripts/tag-release.sh, which creates the release tag"

# tag_case NAME EXPECTED_EXIT FRAGMENT ON IF RUN: a tag workflow whose
# triggers are ON (YAML, two spaces in), whose job carries IF (empty for
# none) and whose step runs RUN.
tag_case() {
  local guard=""
  [ -z "$5" ] || guard="
    if: $5"
  case_ "$1" "$2" "$3" tag.yml "on:
$4
jobs:
  tag:
    name: Tag the release on main$guard
    runs-on: ubuntu-latest
    steps:
      - run: $6" scripts/tag-release.sh "$TAG_SCRIPT"
}
MAIN_PUSH='  push:
    branches: [main]'
MAIN_REF="github.ref == 'refs/heads/main'"

tag_case "the tag job guarded, on a push to main, passes" 0 "OK: every action" "$MAIN_PUSH" "$MAIN_REF" ./scripts/tag-release.sh
tag_case "the guard may be written as an expression" 0 "OK: every action" "$MAIN_PUSH" "\${{ github.ref == 'refs/heads/main' }}" ./scripts/tag-release.sh
tag_case "the script named another way is the same script" 1 "$GUARD_MESSAGE, and its if: is none" "$MAIN_PUSH" "" 'bash "$GITHUB_WORKSPACE/scripts/tag-release.sh"'
tag_case "a tag job with no guard is refused" 1 "line 9: $GUARD_MESSAGE, and its if: is none, not github.ref == 'refs/heads/main'" "$MAIN_PUSH" "" ./scripts/tag-release.sh
tag_case "a guard that admits another ref is refused" 1 "$GUARD_MESSAGE, and its if: is github.ref != 'refs/heads/release/next'" "$MAIN_PUSH" "github.ref != 'refs/heads/release/next'" ./scripts/tag-release.sh
tag_case "a guard joined to another condition is refused" 1 "$GUARD_MESSAGE, and its if: is always() || github.ref == 'refs/heads/main'" "$MAIN_PUSH" "always() || $MAIN_REF" ./scripts/tag-release.sh
tag_case "a dispatch beside the push is refused" 1 "$GUARD_MESSAGE, and its workflow runs on push, workflow_dispatch: a push to main is the only trigger" "$MAIN_PUSH
  workflow_dispatch:" "$MAIN_REF" ./scripts/tag-release.sh
tag_case "a dispatch alone is refused" 1 "its workflow runs on workflow_dispatch: a push to main is the only trigger" "  workflow_dispatch:" "$MAIN_REF" ./scripts/tag-release.sh
tag_case "a push to another branch too is refused" 1 "its workflow runs on a push to main, release/next: a push to main is the only trigger" '  push:
    branches: [main, release/next]' "$MAIN_REF" ./scripts/tag-release.sh
tag_case "a push with no branch named is refused" 1 "its workflow runs on a push to any branch: a push to main is the only trigger" '  push:' "$MAIN_REF" ./scripts/tag-release.sh
tag_case "a push of tags beside main is refused" 1 "its workflow runs on a push with tags: a push to main is the only trigger" "$MAIN_PUSH
    tags: ['v*']" "$MAIN_REF" ./scripts/tag-release.sh
case_ "a trigger written as one word is read as that trigger" 1 "its workflow runs on workflow_dispatch: a push to main is the only trigger" tag.yml "on: workflow_dispatch
jobs:
  tag:
    if: $MAIN_REF
    steps:
      - run: ./scripts/tag-release.sh" scripts/tag-release.sh "$TAG_SCRIPT"
case_ "a job that does not run the script is not held" 0 "OK: every action" ci.yml "on:
  workflow_dispatch:
jobs:
  build:
    steps:
      - run: echo scripts/tag-release.sh.bak" scripts/tag-release.sh "$TAG_SCRIPT"
