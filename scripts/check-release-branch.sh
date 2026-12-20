#!/usr/bin/env bash
# axess: a release tag's commit is the checkout, and is on main or on a
# release/X.Y.x branch.
#
# A tag on a commit no release branch carries would publish code that never
# went through the pull-request gate into main, or through the patch line
# it claims to belong to. The release workflow's verify job runs this after
# it checks the tag out and fetches main and release/* from origin, so the
# branches are judged as they stand at the time of the run, and a branch
# that was force-moved since tagging is judged as it stands.
#
# TAG is a tag's name, one git's check-ref-format admits under refs/tags/,
# so revision syntax such as v1.0.0~1 or v1.0.0^ is a usage error rather
# than a way to name another commit.
#
# The tag is read as the commit it names, so an annotated tag counts as its
# commit, a tag on a tree or a blob is refused as naming none, and that
# commit must be HEAD: the run builds and publishes the checkout, not the
# tag. It is admitted when it is an ancestor of origin/main or of an
# origin/release/X.Y.x branch (digits, a dot, digits, `.x`: release/1.0.x,
# not release/1.0, release/1.0.x-rc, release/v1.0.x or release/next). The
# OK line names every such branch.
#
# Each branch is read by its full name under refs/remotes/origin/. git reads
# a short name such as origin/main as a tag or a local branch of that name
# first, so a tag named origin/main on any commit would put that commit on
# main, and a tag named like a patch line would hide the line.
#
# Once HEAD is the tag's commit, `on_main=true` or `on_main=false` is
# written to $GITHUB_OUTPUT when it is set: the job that levels
# release/next with main after a publish runs only for a tag on main.
#
# Usage: ./scripts/check-release-branch.sh TAG
#
# Exit 0 with an OK line, 1 with a refusal (an ::error:: line), 2 for a
# usage error.

set -euo pipefail

if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "usage: $0 TAG" >&2
  exit 2
fi
TAG="$1"
if ! git check-ref-format "refs/tags/${TAG}"; then
  echo "usage: $0 TAG: ${TAG} is not a tag name" >&2
  exit 2
fi

if ! git show-ref --verify --quiet "refs/tags/${TAG}"; then
  echo "::error::refused: the checkout holds no tag ${TAG}."
  exit 1
fi
if ! tag_commit=$(git rev-parse --verify --quiet "refs/tags/${TAG}^{commit}" 2>/dev/null); then
  echo "::error::refused: the tag ${TAG} names no commit."
  exit 1
fi
head_commit=$(git rev-parse HEAD)
if [ "$tag_commit" != "$head_commit" ]; then
  echo "::error::refused: the checkout is ${head_commit}, not the commit of ${TAG} (${tag_commit})."
  exit 1
fi

on=""
on_main=false
if git merge-base --is-ancestor "$tag_commit" refs/remotes/origin/main; then
  on="main"
  on_main=true
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "on_main=$on_main" >> "$GITHUB_OUTPUT"
fi
for ref in $(git for-each-ref --format='%(refname)' 'refs/remotes/origin/release/'); do
  if [[ "$ref" =~ ^refs/remotes/origin/release/[0-9]+\.[0-9]+\.x$ ]] \
     && git merge-base --is-ancestor "$tag_commit" "$ref"; then
    on="${on:+$on, }${ref#refs/remotes/origin/}"
  fi
done
if [ -z "$on" ]; then
  echo "::error::refused: ${TAG} (${tag_commit}) is on neither main nor a release/X.Y.x branch. Releases are cut from main or from a patch line."
  exit 1
fi
echo "OK: ${TAG} (${tag_commit}) is on ${on}."
