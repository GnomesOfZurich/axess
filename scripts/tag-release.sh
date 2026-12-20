#!/usr/bin/env bash
# axess: create the release tag at the pushed commit, unless it is there
# already. The step of .github/workflows/tag.yml that writes a ref.
#
# The tag workflow runs on a push to main. Its version step has read the
# workspace version and its dated changelog section; this script then:
#
#   - refuses a run for any ref but main before it asks origin anything.
#     The job's `if:` says the same. Both are a guard against a mistake,
#     such as a run started on a release branch whose version and dated
#     section are already written, which would make the tag on a commit
#     that is not on main and cannot be moved. Neither binds a writer: a
#     branch's copy of the workflow and of this script runs as that branch
#     holds them. What binds a writer is the tag-creation ruleset
#     (docs/project/publishing.md, settings step 8);
#   - reads `refs/tags/$TAG` from origin, peeled to the commit it points
#     to (an annotated tag is an object of its own). No tag: it creates the
#     tag at GITHUB_SHA and writes `created=true`. A tag at GITHUB_SHA: it
#     says so, creates nothing and writes `created=false`. A tag at any
#     other commit: it fails by name, so that a tag made earlier on another
#     commit shows at the merge, rather than leaving the release untagged
#     behind a green run. A tag cannot be moved (settings step 3), so the
#     maintainer reads how it got there before anything else is done.
#
# Environment: TAG (vX.Y.Z), GH_TOKEN (a token that may create the ref), and
# the runner's GITHUB_REF, GITHUB_SHA, GITHUB_REPOSITORY and GITHUB_OUTPUT.
# scripts/tag-release-tests.sh runs the step against a crafted repository.
#
# Usage: ./scripts/tag-release.sh   (from the repository's root, in tag.yml)

set -euo pipefail

fail() {
  echo "::error::$*"
  exit 1
}

if [ "${GITHUB_REF:-}" != refs/heads/main ]; then
  fail "refused: the release tag is created from main alone, and this run is for ${GITHUB_REF:-no ref}."
fi
case "${TAG:-}" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) fail "refused: '${TAG:-}' is not a release tag vX.Y.Z." ;;
esac
if ! [[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]]; then
  fail "refused: GITHUB_SHA '${GITHUB_SHA:-}' is not a commit."
fi

# Not a pipeline: a pipeline's status is its last command's, which once read
# an absent tag as present and tagged nothing. The patterns are matched
# against the end of every ref, so each line is kept only for the exact name.
listing=$(git ls-remote origin "refs/tags/${TAG}" "refs/tags/${TAG}^{}")
at=""
peeled=""
while read -r sha ref; do
  case "$ref" in
    "refs/tags/${TAG}") at="$sha" ;;
    "refs/tags/${TAG}^{}") peeled="$sha" ;;
  esac
done <<<"$listing"
commit="${peeled:-$at}"

if [ -n "$commit" ]; then
  if [ "$commit" = "$GITHUB_SHA" ]; then
    echo "already tagged: ${TAG} is at ${GITHUB_SHA}, the pushed commit; nothing to do."
    echo "created=false" >>"$GITHUB_OUTPUT"
    exit 0
  fi
  fail "${TAG} is at ${commit}, not at the pushed commit ${GITHUB_SHA}. A release tag cannot be moved: find how it was made before anything else (docs/project/publishing.md, The release workflow)."
fi

if ! gh api -X POST "repos/${GITHUB_REPOSITORY}/git/refs" \
  -f ref="refs/tags/${TAG}" -f sha="${GITHUB_SHA}" >/dev/null; then
  fail "GitHub refused to create ${TAG} at ${GITHUB_SHA}. With the tag-creation ruleset in force and no app in its bypass list, the maintainer tags by hand (docs/project/publishing.md, settings step 8)."
fi
echo "created=true" >>"$GITHUB_OUTPUT"
echo "OK: ${TAG} created at ${GITHUB_SHA}."
