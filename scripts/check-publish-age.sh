#!/usr/bin/env bash
# axess: each crate's publish takes the workspace crates published before it,
# and nothing else, past the minimum publish age.
#
# .cargo/config.toml holds cargo to crate versions published at least seven
# days ago. A crate packaged alone, as the release workflow's `cargo publish
# -p` packages it, reads the workspace crates it depends on from crates.io,
# where the same run published them minutes before: at 0.20.0 cargo refused
# axess-identity because axess-rng was too new. The workflow admits them with
# CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow on each crate's own `cargo
# package` and `cargo publish`, with --locked, and on nothing else.
#
# Two halves:
#   - the static read (scripts/lib/publish_age.py, whose header has the
#     rules): every workflow, local action and release runbook command that
#     packages a crate alone carries the exemption and --locked, a
#     --workspace one does not, and the exemption and the age settings stand
#     nowhere else in the workflows. The 0.20.0 publish step is refused by it.
#   - the probe, with real cargo against crates.io: the commit of the newest
#     release tag below HEAD is cloned, read by the tag's full name under
#     refs/tags/ (`git clone --branch` would take a local branch of the
#     tag's name before the tag), and each crate it publishes is packaged
#     alone from this repository's root (so its toolchain and
#     .cargo/config.toml apply) with a minimum publish age of 520 weeks,
#     which makes every crates.io
#     version too new. With the exemption every crate must package, and the
#     lock packaged into it may hold only the crate, the workspace crates at
#     the release version from crates.io, and entries of the tag's Cargo.lock.
#     Without it, a crate whose packaged lock holds a workspace crate must be
#     refused by cargo as too new, naming one, as at 0.20.0, and any other must
#     package. At least one crate must be refused without and packaged with.
#     A registry of fixtures would need a cargo configuration this check
#     cannot write: scripts/check-workflow-pins.sh refuses source replacement
#     and other registries in every script a workflow runs.
#
# The probe calls the network (index.crates.io), as scripts/check-lock-age.sh
# does, so an offline gate leaves this out by name or runs `--root .` for the
# static half alone; its crafted cases (scripts/check-publish-age-tests.sh)
# run offline. A failure to read the index is a refusal, never a pass.
#
# Usage: ./scripts/check-publish-age.sh [--root DIR [--cargo-config FILE]] [--tag TAG]
#   --root DIR           the static read of DIR alone, no probe (the crafted
#                        cases)
#   --cargo-config FILE  with --root, read the age from FILE in place of
#                        DIR/.cargo/config.toml (the crafted cases)
#   --tag TAG            the release tag the probe packages, by its name
#                        (default: the newest v* tag that is a strict
#                        ancestor of HEAD)
#
# Exit 0 with OK lines, 1 with every refusal, 2 for a usage error.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AXESS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ROOT=""
TAG=""
CONFIG=""

usage() {
  echo "usage: $0 [--root DIR [--cargo-config FILE]] [--tag TAG]" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --root) [ $# -ge 2 ] || usage; ROOT="$2"; shift 2 ;;
    --tag) [ $# -ge 2 ] || usage; TAG="$2"; shift 2 ;;
    --cargo-config) [ $# -ge 2 ] || usage; CONFIG="$2"; shift 2 ;;
    *) usage ;;
  esac
done

if [ -n "$ROOT" ]; then
  [ -z "$TAG" ] || usage
  exec python3 -I -B "$SCRIPT_DIR/lib/publish_age.py" static "$ROOT" ${CONFIG:+"$CONFIG"}
fi
[ -z "$CONFIG" ] || usage

python3 -I -B "$SCRIPT_DIR/lib/publish_age.py" static "$AXESS_DIR" || exit 1

cd "$AXESS_DIR" || exit 1
release="$(cargo -V 2>/dev/null)" || release=""
minor="$(sed -nE 's/^cargo 1\.([0-9]+)\..*/\1/p' <<<"$release")"
if [ -z "$minor" ] || [ "$minor" -lt 100 ]; then
  echo "REFUSED: the probe needs cargo 1.100 or later, which reads a minimum publish age; this is ${release:-no cargo}." >&2
  exit 1
fi
if [ -z "$TAG" ]; then
  TAG="$(git tag --merged HEAD --no-contains HEAD --list 'v[0-9]*' --sort=-v:refname | sed -n 1p)"
  if [ -z "$TAG" ]; then
    echo "REFUSED: no release tag v* is an ancestor of HEAD, so there is no release to package." >&2
    echo "         Fetch the tags (git fetch --tags, or fetch-depth: 0 in CI), or name one: $0 --tag <tag>." >&2
    exit 1
  fi
fi

if ! git show-ref --verify --quiet "refs/tags/$TAG" \
   || ! commit="$(git rev-parse --verify --quiet --end-of-options "refs/tags/$TAG^{commit}")"; then
  echo "REFUSED: no tag $TAG in this repository that names a commit, so there is no release to package." >&2
  exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-publish-age.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
if ! git clone --quiet --shared --no-checkout "$AXESS_DIR" "$WORK/tag" 2>"$WORK/clone.err" \
   || ! git -C "$WORK/tag" checkout --quiet --detach "$commit" 2>>"$WORK/clone.err"; then
  echo "REFUSED: $TAG ($commit) could not be cloned: $(head -c 300 "$WORK/clone.err")" >&2
  exit 1
fi
if ! cargo metadata --locked --no-deps --format-version 1 --manifest-path "$WORK/tag/Cargo.toml" >"$WORK/metadata.json" 2>"$WORK/metadata.err"; then
  echo "REFUSED: cargo metadata of $TAG failed: $(head -c 300 "$WORK/metadata.err")" >&2
  exit 1
fi
python3 -I -B "$SCRIPT_DIR/lib/publish_age.py" members "$WORK/metadata.json" >"$WORK/members" || exit 1
names=()
while read -r name _; do names+=("$name"); done <"$WORK/members"
if [ "${#names[@]}" -eq 0 ]; then
  echo "REFUSED: $TAG publishes no crate, so the probe packaged nothing." >&2
  exit 1
fi

TARGET="${CARGO_TARGET_DIR:-$AXESS_DIR/target}/publish-age-probe"
refused=0
shown=0
echo "Publish-age probe: each crate of $TAG packaged alone against crates.io with every version too new ($release)"
while read -r name version; do
  crate="$TARGET/package/$name-$version.crate"
  rm -f "$crate"
  if ! CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo --config 'registry.global-min-publish-age="520 weeks"' package --manifest-path "$WORK/tag/Cargo.toml" \
      -p "$name" --locked --no-verify --target-dir "$TARGET" >"$WORK/with.log" 2>&1; then
    echo "REFUSED: $name: cargo did not package it with the exemption: $(tail -c 600 "$WORK/with.log" | tr '\n' ' ')" >&2
    refused=$((refused + 1)); continue
  fi
  if ! python3 -I -B "$SCRIPT_DIR/lib/publish_age.py" lock-subset "$crate" "$WORK/tag/Cargo.lock" "$name" "$version" "${names[@]}" >"$WORK/subset"; then
    echo "REFUSED: $name: the lock packaged with the exemption took what the release's lock does not hold:" >&2
    sed 's/^/    /' "$WORK/subset" >&2
    refused=$((refused + 1)); continue
  fi
  inner="$(python3 -I -B "$SCRIPT_DIR/lib/publish_age.py" held "$crate" "$name" "$version" "${names[@]}")" || inner=""
  rm -f "$crate"
  if env -u CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE cargo --config 'registry.global-min-publish-age="520 weeks"' \
      --config 'resolver.incompatible-publish-age="deny"' \
      package --manifest-path "$WORK/tag/Cargo.toml" -p "$name" --locked --no-verify --target-dir "$TARGET" >"$WORK/without.log" 2>&1; then
    if [ -n "$inner" ]; then
      echo "REFUSED: $name: cargo packaged it without the exemption although its lock holds $inner, which the age refuses: the probe shows nothing." >&2
      refused=$((refused + 1)); continue
    fi
    echo "  $name: no workspace crate in its lock; packages with and without the exemption"
    continue
  fi
  if [ -z "$inner" ]; then
    echo "REFUSED: $name: cargo refused it without the exemption, and its lock holds no workspace crate: $(tail -c 600 "$WORK/without.log" | tr '\n' ' ')" >&2
    refused=$((refused + 1)); continue
  fi
  # shellcheck disable=SC2086 # the names are words
  if ! named="$(python3 -I -B "$SCRIPT_DIR/lib/publish_age.py" too-new "$WORK/without.log" $inner)"; then
    echo "REFUSED: $name: cargo refused it without the exemption, but not as too new: $(tail -c 600 "$WORK/without.log" | tr '\n' ' ')" >&2
    refused=$((refused + 1)); continue
  fi
  echo "  $name: refused without the exemption ($named is too new), packaged with it; its lock holds nothing else new"
  shown=$((shown + 1))
done <"$WORK/members"

if [ "$refused" -gt 0 ]; then
  echo "ERROR: the publish-age probe refused $refused crate(s) of $TAG." >&2
  exit 1
fi
if [ "$shown" -eq 0 ]; then
  echo "REFUSED: the probe met no crate packaged against a workspace crate, so it showed nothing." >&2
  exit 1
fi
echo "OK: $shown of ${#names[@]} crates of $TAG are refused as too new without the exemption and package with it, taking nothing outside the release's lock."
