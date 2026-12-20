#!/usr/bin/env bash
# axess: zizmor.yml's cache-poisoning waiver holds only while its reason does.
#
# zizmor's cache-poisoning audit reads a workflow pushed on a branch named
# like `release/...`, or on a tag, as one that publishes, and refuses a cache
# it restores. In this repository one workflow publishes: release.yml, from
# a tag, and it restores no cache. ci.yml, mutants.yml and hardening.yml run
# on the release branches and tags too, but they hold nothing a poisoned
# cache could turn into a release: no secret, a token that reads, and no
# publish or release step. zizmor.yml therefore ignores the audit for those
# three workflows. This check holds every condition that reasoning rests
# on, so a change that breaks one turns the gate red instead of hiding
# behind the waiver:
#
#   - zizmor.yml's cache-poisoning rule is an `ignore` list of ci.yml,
#     mutants.yml and hardening.yml (an entry may narrow one to a line), and
#     never disables the audit;
#   - each waived workflow sets top-level permissions, and neither they nor
#     any job's permissions let the GITHUB_TOKEN write (`read`, `none`,
#     `read-all` and `{}` pass);
#   - no `${{ }}` expression in it names a secret but `GITHUB_TOKEN`
#     (`github.token` is that token), no job hands secrets to a workflow it
#     calls, and it declares no secret a caller could hand it;
#   - no step uses an action named for publishing or releasing, or the
#     crates.io token action, and no `run:` script runs `cargo publish`
#     (`--dry-run` passes), `cargo login`, `owner` or `yank`, `git push` or
#     `git tag`, `gh release`, a package publish or an image push, or
#     scripts/tag-release.sh. The local actions and workflows it uses are
#     held to the same rules;
#   - no job of release.yml restores a cache: no `actions/cache`, no
#     `Swatinem/rust-cache` and no other action zizmor knows to cache
#     whatever its inputs say, no action with a `cache` input that is set,
#     no `actions/setup-go` or other action that caches by default without
#     `cache: false`, and no action the check does not know to restore no
#     cache (scripts/lib/cache_poisoning_waiver.py lists the actions of
#     scripts/lib/workflow_actions.txt that restore none). That holds in
#     its own steps, in a local action they use, in a local workflow a job
#     calls and in the workflows that one calls in turn, to any depth; a
#     workflow of another repository called at any depth is refused, since
#     the check cannot read it. A step of a called workflow guarded by
#     `!startsWith(github.ref, 'refs/tags/')` does not run there, because a
#     run of release.yml is for a tag: it is started by a tag push or a
#     dispatch alone, and the calling job needs the `verify` job, which
#     refuses any other ref. A cache step in release.yml itself is refused
#     under any guard.
#
# What the script reading does not see: a command assembled from variables,
# or one handed to another shell. The token rule is what binds there: with
# no secret and a token that reads, such a command has nothing to publish
# with.
#
# Usage: ./scripts/check-cache-poisoning-waiver.sh [--root DIR]
#   --root DIR  check the tree at DIR instead of the repository
#               (scripts/check-cache-poisoning-waiver-tests.sh)

set -euo pipefail

AXESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$AXESS_DIR/scripts/lib"

ROOT="$AXESS_DIR"
if [ $# -gt 0 ]; then
  if [ "$1" != "--root" ] || [ ! -d "${2:-}" ] || [ $# -ne 2 ]; then
    echo "usage: $0 [--root DIR]" >&2
    exit 2
  fi
  ROOT="$2"
fi

python3 -I -B -c '
import sys

sys.path.insert(0, sys.argv[1])
import cache_poisoning_waiver as waiver

found, files, jobs = waiver.findings(sys.argv[2])
for path, line, message in found:
    print(f"{path}:{line}: {message}" if line is not None else f"{path}: {message}", file=sys.stderr)
if found:
    print(f"{len(found)} finding(s); see the header of scripts/check-cache-poisoning-waiver.sh.", file=sys.stderr)
    sys.exit(1)
names = ", ".join(files) if files else "none"
print(f"ok: zizmor.yml waives cache-poisoning in {len(files)} workflow(s) ({names}), none of which names a secret but GITHUB_TOKEN, lets its token write or publishes; release.yml restores no cache in its {jobs} job(s)")
' "$LIB" "$ROOT"
