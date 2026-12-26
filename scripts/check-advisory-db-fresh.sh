#!/usr/bin/env bash
# axess: the advisory databases cargo audit and cargo deny read were fetched
# within the last day, and the commit each one read.
#
# Both tools read a git clone of the RustSec advisory database and fetch it
# when they run, unless they are offline or told not to; a fetch that does
# not happen leaves the clone as it was, and the tools then judge the
# lockfile against an old database without saying so. This check runs after
# them (scripts/supply-chain.sh) and reads each clone:
#
#   - the clone exists and was brought up to date at most MAX_AGE_SECONDS
#     (a day) ago: by the modification time of FETCH_HEAD, which every
#     fetch writes, or, in a clone never fetched since it was made, by the
#     oldest entry of HEAD's reflog, which the clone wrote. A clone with
#     neither is refused. The age of the newest advisory commit is not the
#     measure: the database often goes more than a day with no commit;
#   - when FETCH_HEAD is there, the checkout is at the commit it names, so
#     the tool read what it fetched;
#   - it prints the commit each tool read, with the commit's date and the
#     time since the update, so a run's log names the database it judged by.
#
# Where the clones are, with cargo's home the directory --cargo-home names,
# or $CARGO_HOME, or .cargo in the home directory:
#   cargo audit  advisory-db in cargo's home, the clone itself;
#   cargo deny   the `db-path` of [advisories] in deny.toml (a leading `~/`
#                is the home directory; a relative path is read from the
#                repository root; advisory-dbs in cargo's home when unset),
#                which holds one clone per database URL, named
#                `advisory-db-<hash>`. More than one clone there is refused:
#                the check cannot tell which one cargo deny read.
#
# A refusal says which clone, why, and how to fetch it. Exit status: 0 when
# both clones were brought up to date within the day, 1 when any was not, 2
# on a usage error or a repository with no deny.toml.
#
# Usage: scripts/check-advisory-db-fresh.sh [--root DIR] [--home DIR] [--cargo-home DIR]
#   --root DIR        the repository whose deny.toml is read (default: this one)
#   --home DIR        the home directory, for `~/` and cargo's default home
#                     (default: $HOME)
#   --cargo-home DIR  cargo's home (default: $CARGO_HOME, or .cargo in the
#                     home directory)
set -uo pipefail

usage() { sed -n 's/^# Usage: //p' "${BASH_SOURCE[0]}" >&2; exit 2; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOME_DIR="${HOME:-}"
CARGO_DIR="${CARGO_HOME:-}"
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || usage
  case "$1" in
    --root) ROOT="$(cd "$2" && pwd)" || exit 2 ;;
    --home) HOME_DIR="$2" ;;
    --cargo-home) CARGO_DIR="$2" ;;
    *) usage ;;
  esac
  shift 2
done
CARGO_DIR="${CARGO_DIR:-$HOME_DIR/.cargo}"
MAX_AGE_SECONDS=86400

[ -f "$ROOT/deny.toml" ] || { echo "REFUSED: no deny.toml at the repository root $ROOT" >&2; exit 2; }

# deny_db_path: the `db-path` of deny.toml's [advisories] table, expanded.
deny_db_path() {
  local path
  path="$(awk '
    /^\[/ { in_adv = ($0 ~ /^\[advisories\][[:space:]]*$/) }
    in_adv && /^[[:space:]]*db-path[[:space:]]*=/ {
      sub(/^[^=]*=[[:space:]]*"/, ""); sub(/".*$/, ""); print; exit
    }' "$ROOT/deny.toml")"
  case "$path" in
    '') echo "$CARGO_DIR/advisory-dbs" ;;
    \~/*) echo "$HOME_DIR/${path#\~/}" ;;
    /*) echo "$path" ;;
    *) echo "$ROOT/$path" ;;
  esac
}

# mtime FILE: its modification time in seconds since the epoch.
mtime() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1"; }

refused=0
refuse() { echo "REFUSED: $1" >&2; refused=1; }

# updated_at CLONE: when the clone was last brought up to date, in seconds
# since the epoch: FETCH_HEAD's modification time, or, with no FETCH_HEAD,
# the oldest entry of HEAD's reflog (the clone); nothing when it has neither.
updated_at() {
  local clone="$1" fetch_head
  fetch_head="$(git -C "$clone" rev-parse --path-format=absolute --git-path FETCH_HEAD)"
  if [ -f "$fetch_head" ]; then
    mtime "$fetch_head"
    return
  fi
  git -C "$clone" reflog --date=unix --format=%gd HEAD 2>/dev/null | tail -1 | sed -nE 's/^HEAD@\{([0-9]+)\}$/\1/p'
}

# check TOOL CLONE: judge one clone and name the commit it holds.
check() {
  local tool="$1" clone="$2" head fetch_head fetched updated age hours date top
  # The clone must be a repository of its own: a directory inside another
  # repository (cargo deny's clones sit inside cargo audit's) would read that
  # repository's commit instead.
  top="$(git -C "$clone" rev-parse --show-toplevel 2>/dev/null)"
  if [ -z "$top" ] || [ "$top" != "$(cd "$clone" && pwd -P)" ] \
     || ! head="$(git -C "$clone" rev-parse --verify --quiet 'HEAD^{commit}' 2>/dev/null)"; then
    refuse "$tool: no advisory database at $clone. Run $tool once with network access, which clones it."
    return
  fi
  # A format of its own: %cI writes a time in UTC as `Z` or as `+00:00`,
  # by the release of git.
  date="$(TZ=UTC0 git -C "$clone" log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd "$head")"
  updated="$(updated_at "$clone")"
  if [ -z "$updated" ]; then
    refuse "$tool: the advisory database at $clone, commit $head of $date, holds no record of when it was cloned or fetched (no FETCH_HEAD and no reflog of HEAD). Fetch it and run again."
    return
  fi
  age=$(($(date +%s) - updated))
  hours=$((age / 3600))
  if [ "$age" -gt "$MAX_AGE_SECONDS" ]; then
    refuse "$tool read the advisory database at $clone at commit $head of $date, last brought up to date $hours hours ago, more than a day. Fetch it (run $tool with network access, or git -C $clone pull --ff-only) and run again."
    return
  fi
  fetch_head="$(git -C "$clone" rev-parse --path-format=absolute --git-path FETCH_HEAD)"
  if [ -f "$fetch_head" ]; then
    fetched="$(awk 'NR == 1 { print $1 }' "$fetch_head")"
    if [ "$fetched" != "$head" ]; then
      refuse "$tool: the advisory database at $clone was last fetched at commit $fetched, but its checkout is at commit $head of $date, so $tool read another database than it fetched. Bring the checkout to the fetched commit and run again."
      return
    fi
  fi
  echo "$tool read the advisory database at $clone: commit $head of $date, brought up to date $hours hours ago."
}

check "cargo audit" "$CARGO_DIR/advisory-db"

deny_dir="$(deny_db_path)"
deny_clones=()
for d in "$deny_dir"/advisory-db-*; do
  [ -d "$d" ] && deny_clones+=("$d")
done
case "${#deny_clones[@]}" in
  0) refuse "cargo deny: no advisory database under $deny_dir (deny.toml's db-path). Run cargo deny fetch with network access." ;;
  1) check "cargo deny" "${deny_clones[0]}" ;;
  *) refuse "cargo deny: ${#deny_clones[@]} advisory databases under $deny_dir (${deny_clones[*]}); the check cannot tell which one cargo deny read. Remove the ones deny.toml no longer names and run again." ;;
esac

exit "$refused"
