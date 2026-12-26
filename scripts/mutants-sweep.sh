#!/usr/bin/env bash
# axess: the sharded mutation sweep, as CI runs it and as you can run it here.
#
#   scripts/mutants-sweep.sh plan [cargo-mutants filter args...]
#       List the mutants the filter selects (none: the whole workspace) and
#       print `total=T` and `shards=N`, with N = ceil(T / MUTANTS_PER_SHARD).
#       Refuses an N above 512, what two matrix jobs of 256 hold (256 is
#       GitHub's cap on one matrix), by name.
#
#   scripts/mutants-sweep.sh split N WIDTH
#       Deal N shards to the workflow's two shard jobs and print, one
#       `key=value` line each, `matrix_a`, `count_a`, `width_a`, `matrix_b`,
#       `count_b` and `width_b`: the JSON list of shards, their count and the
#       `max-parallel` of each job. Up to 256 shards the first job takes
#       them all at the whole WIDTH and the second none; past 256 the first
#       takes the first ceil(N / 2) at ceil(WIDTH / 2) and the second the
#       rest at the rest of the width, so the two together run WIDTH shards
#       at a time. Refuses an N above 512, and a WIDTH of 1 for two jobs.
#
#   scripts/mutants-sweep.sh shard K N OUT [cargo-mutants filter args...]
#       Run shard K of N (0-based) into OUT/mutants-shard-K and write the
#       cargo-mutants exit status to OUT/mutants-shard-K.exit. First it
#       writes the compiler, `rustc --version` and `cargo --version`, to
#       OUT/mutants-shard-K.toolchain: rust-toolchain.toml names the stable
#       channel, which moves, so a result a new release causes reads as one.
#       Exits 0 when the shard ran to its end (cargo-mutants 0, 2 for missed
#       mutants, 3 for timeouts: those are results, judged by
#       mutants-summary.py), and with cargo-mutants' own status otherwise.
#
#   scripts/mutants-sweep.sh width EVENT
#       Print how many shards run at a time for a run the event started:
#       MUTANTS_WIDTH_RELEASE for `push` (a release commit on a release
#       branch), MUTANTS_WIDTH_SWEEP for every other event. mutants.yml sets
#       both at its top. Refuses either unset or not a whole number above 0.
#
#   scripts/mutants-sweep.sh live-plan [cargo-mutants filter args...]
#       List the mutants of the live-store modules (LIVE_VALKEY_FILES below)
#       that the filter selects and print `total=T`.
#
#   scripts/mutants-sweep.sh live OUT [cargo-mutants filter args...]
#       Run those mutants as one shard into OUT/mutants-shard-0, each against
#       the crate's lib tests whose name holds `valkey`, the ignored ones
#       included, on the Valkey that VALKEY_URL names. Refuses without
#       VALKEY_URL. The compiler, the exit status and the exit as for
#       `shard`.
#
# `shard` and `live` run cargo-mutants under the memory watch of
# scripts/mutants-memory-watch.sh (scripts/lib/mutants_memory.sh;
# scripts/mutants-baseline.sh runs the unmutated suite under the same
# watch). A mutant whose test grows without end then has that test killed
# while the runner still has memory, instead of taking the runner and the
# shard with it. A system without /proc/meminfo (macOS) is refused before
# anything runs, unless MUTANTS_MEMORY_WATCH=off.
#
# Every command that tests a mutant runs its tests with cargo-nextest
# (`cargo nextest run`) under the `mutants` profile of .config/nextest.toml,
# which stops at the first failing test: .cargo/mutants.toml sets both, so a
# run of this script, a plain `cargo mutants` and CI test a mutant alike, and
# cargo-nextest must be installed.
#
# Then `scripts/mutants-summary.py --shards N --expected-total T OUT` merges
# the shards and fails the sweep if any shard is missing, unfinished or short
# (`--shards 1` for the OUT of `live`).
#
# The live-store modules. A module whose tests need a running server has
# them behind `#[ignore]`, so a sweep without the server judges every one of
# its mutants on tests that do not run and reports each as missed. `plan`
# and `shard` leave these files out,
# and `live` judges them with the server up. Its baseline always runs, so a
# Valkey that does not answer fails the run instead of passing every mutant
# as missed.
#
# The flags every shard runs with, and why:
#
#   --sharding round-robin  mutant i goes to shard i % N, so every shard gets
#                           the same mix of axess-core (slow) and the small
#                           crates (fast); the default slices would give some
#                           shards nothing but axess-core.
#   --baseline skip         the full sweep runs the unmutated suite once in
#                           its own job instead of once per shard
#                           (MUTANTS_BASELINE=run keeps it in the shard, as a
#                           pull request's single shard does).
#   --timeout / --build-timeout
#                           a hung mutant costs at most this, instead of five
#                           times the whole-workspace baseline (3354 s each,
#                           two of them in six hours, on a measured run).
#   --no-shuffle            the same mutants land in the same shard each week.
#
# Sizing. MUTANTS_PER_SHARD is 36, set from the full sweep of the 0.20.0
# workspace under cargo-nextest on ubuntu-latest, read from the
# outcomes.json of its 241 finished shards of 48 (11546 mutants judged): a
# mutant cost 196 s on average (caught 197 s, missed 651 s, unviable 29 s),
# and a shard of 48 ran 152 minutes at the median and 257 at the longest,
# with 6 minutes of setup outside cargo-mutants. Dealt round-robin again
# into shards of 36, the same measured mutants make a longest shard of
# 177 minutes. 0.21.0 has 16% more axess-core tests and 20% more mutants
# (14080); at 20% more a mutant the longest shard is about 212 minutes,
# against the 300 the shard step allows and the 330 of its job. At 48 it
# would be about 309, past the step limit. 14080 mutants at 36 make 392
# shards, more than one matrix holds, so the workflow runs them as two
# matrix jobs (`split`), and `plan` takes up to 512 shards: 18432 mutants
# at 36. Past that, cut the per-mutant cost before raising the size, and
# measure it from a full sweep's outcomes.json as above.

set -euo pipefail

MEMORY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/mutants_memory.sh
. "$MEMORY_DIR/lib/mutants_memory.sh"
MUTANTS_PER_SHARD="${MUTANTS_PER_SHARD:-36}"
MUTANTS_TEST_TIMEOUT="${MUTANTS_TEST_TIMEOUT:-1500}"
MUTANTS_BUILD_TIMEOUT="${MUTANTS_BUILD_TIMEOUT:-900}"
MUTANTS_BASELINE="${MUTANTS_BASELINE:-skip}"
MATRIX_CAP=256
# The shard jobs of mutants.yml, each one matrix of at most MATRIX_CAP.
MATRIX_JOBS=2
LIVE_VALKEY_FILES=(axess-core/src/federation/valkey_logout.rs)
# The package those files are in, and the test selection, as nextest
# options: the lib tests of that package named `valkey`, ignored ones
# included, without the ones that need a cluster. They reach nextest through
# `--cargo-test-arg`, never after a `--`, which would also hand the options
# .cargo/mutants.toml adds (the profile) to the test binaries.
LIVE_VALKEY_PACKAGE=axess-core
LIVE_VALKEY_TESTS=(--run-ignored=all '--filterset=test(valkey) - test(valkey_cluster)')

# `--exclude F` for every live-store file, for `plan` and `shard`.
live_excludes() {
  local f
  for f in "${LIVE_VALKEY_FILES[@]}"; do
    printf '%s\n%s\n' --exclude "$f"
  done
}

# `--file F` for every live-store file, for `live-plan` and `live`.
live_files() {
  local f
  for f in "${LIVE_VALKEY_FILES[@]}"; do
    printf '%s\n%s\n' --file "$f"
  done
}

usage() {
  sed -n '2,45p' "$0" >&2
  exit 64
}

# compiler OUT K: write the compiler the shard builds with to
# OUT/mutants-shard-K.toolchain, and print it, before the shard runs.
compiler() {
  local file="$1/mutants-shard-$2.toolchain"
  {
    rustc --version
    cargo --version
  } >"$file"
  cat "$file"
}

width() {
  [ "$#" -eq 1 ] || usage
  local name value
  case "$1" in
    push) name=MUTANTS_WIDTH_RELEASE ;;
    *) name=MUTANTS_WIDTH_SWEEP ;;
  esac
  value="${!name:-}"
  case "$value" in
    "" | *[!0-9]* | 0*)
      echo "error: $name is '$value'; it must be a whole number above 0 (set at the top of mutants.yml)" >&2
      exit 64
      ;;
  esac
  echo "$value"
}

plan() {
  local list total shards excludes=()
  while IFS= read -r arg; do excludes+=("$arg"); done < <(live_excludes)
  list="$(cargo mutants --list "${excludes[@]}" "$@")"
  if [ -z "$list" ]; then
    total=0
  else
    total="$(printf '%s\n' "$list" | wc -l | tr -d ' ')"
  fi
  shards=$(((total + MUTANTS_PER_SHARD - 1) / MUTANTS_PER_SHARD))
  if [ "$shards" -gt $((MATRIX_CAP * MATRIX_JOBS)) ]; then
    echo "error: $total mutants at $MUTANTS_PER_SHARD a shard need $shards shards," \
      "over the $((MATRIX_CAP * MATRIX_JOBS)) that two matrix jobs of $MATRIX_CAP hold" \
      "(GitHub's cap on one matrix); raise MUTANTS_PER_SHARD only with a measured" \
      "per-mutant cost that keeps a shard inside its time limit." >&2
    exit 1
  fi
  echo "total=$total"
  echo "shards=$shards"
}

# list FROM TO: the JSON list of the whole numbers FROM to TO-1.
list() {
  awk -v from="$1" -v to="$2" 'BEGIN {
    printf "["
    for (i = from; i < to; i++) printf "%s%d", (i > from ? "," : ""), i
    print "]"
  }'
}

split_shards() {
  [ "$#" -eq 2 ] || usage
  local n="$1" width="$2" half wide
  case "$n" in "" | *[!0-9]*) n=x ;; esac
  case "$width" in "" | *[!0-9]* | 0*) n=x ;; esac
  if [ "$n" = x ]; then
    echo "error: split takes a shard count and a width, which must be whole numbers (the width above 0); got '$1' and '$2'" >&2
    exit 64
  fi
  if [ "$n" -gt $((MATRIX_CAP * MATRIX_JOBS)) ]; then
    echo "error: $n shards are more than the $((MATRIX_CAP * MATRIX_JOBS)) that two matrix jobs of $MATRIX_CAP hold" >&2
    exit 64
  fi
  if [ "$n" -le "$MATRIX_CAP" ]; then
    printf 'matrix_a=%s\ncount_a=%s\nwidth_a=%s\nmatrix_b=[]\ncount_b=0\nwidth_b=0\n' \
      "$(list 0 "$n")" "$n" "$width"
    return
  fi
  if [ "$width" -lt 2 ]; then
    echo "error: a width of $width cannot run two matrix jobs; $n shards need both" >&2
    exit 64
  fi
  half=$(((n + 1) / 2))
  wide=$(((width + 1) / 2))
  printf 'matrix_a=%s\ncount_a=%s\nwidth_a=%s\nmatrix_b=%s\ncount_b=%s\nwidth_b=%s\n' \
    "$(list 0 "$half")" "$half" "$wide" "$(list "$half" "$n")" "$((n - half))" "$((width - wide))"
}

shard() {
  [ "$#" -ge 3 ] || usage
  local k="$1" n="$2" out="$3"
  shift 3
  case "$k$n" in *[!0-9]*) echo "error: shard index and count must be numbers" >&2; exit 64 ;; esac
  if [ "$k" -ge "$n" ]; then
    echo "error: shard $k does not exist in $n shards (0-based)" >&2
    exit 64
  fi
  local work dest status excludes=()
  while IFS= read -r arg; do excludes+=("$arg"); done < <(live_excludes)
  work="$(mktemp -d "${TMPDIR:-/tmp}/mutants-shard-$k.XXXXXX")"
  dest="$out/mutants-shard-$k"
  mkdir -p "$out"
  rm -rf "$dest"
  compiler "$out" "$k"
  memory_watch_start
  set +e
  cargo mutants \
    --shard "$k/$n" \
    --sharding round-robin \
    --baseline "$MUTANTS_BASELINE" \
    --timeout "$MUTANTS_TEST_TIMEOUT" \
    --build-timeout "$MUTANTS_BUILD_TIMEOUT" \
    --no-shuffle \
    --output "$work" \
    "${excludes[@]}" \
    "$@"
  status=$?
  set -e
  memory_watch_stop
  if [ -d "$work/mutants.out" ]; then
    mv "$work/mutants.out" "$dest"
  fi
  rm -rf "$work"
  echo "$status" > "$out/mutants-shard-$k.exit"
  case "$status" in
    0 | 2 | 3) exit 0 ;;
    *)
      echo "error: cargo-mutants exited $status on shard $k/$n: the shard did not run to its end" >&2
      exit "$status"
      ;;
  esac
}

live_plan() {
  local list total files=()
  while IFS= read -r arg; do files+=("$arg"); done < <(live_files)
  list="$(cargo mutants --list "${files[@]}" "$@")"
  if [ -z "$list" ]; then
    total=0
  else
    total="$(printf '%s\n' "$list" | wc -l | tr -d ' ')"
  fi
  echo "total=$total"
}

live() {
  [ "$#" -ge 1 ] || usage
  local out="$1"
  shift
  if [ -z "${VALKEY_URL:-}" ]; then
    echo "error: live-store mutants NOT run: VALKEY_URL is unset. This is a refusal, not a" \
      "pass; start a Valkey (the recipe is at the top of scripts/check-live-stores.sh)." >&2
    exit 1
  fi
  local work dest status opt files=() tests=()
  while IFS= read -r arg; do files+=("$arg"); done < <(live_files)
  for opt in "${LIVE_VALKEY_TESTS[@]}"; do tests+=("--cargo-test-arg=$opt"); done
  work="$(mktemp -d "${TMPDIR:-/tmp}/mutants-live.XXXXXX")"
  dest="$out/mutants-shard-0"
  mkdir -p "$out"
  rm -rf "$dest"
  compiler "$out" 0
  memory_watch_start
  set +e
  cargo mutants \
    --baseline run \
    --timeout "$MUTANTS_TEST_TIMEOUT" \
    --build-timeout "$MUTANTS_BUILD_TIMEOUT" \
    --no-shuffle \
    --output "$work" \
    "${files[@]}" \
    "$@" \
    --test-package "$LIVE_VALKEY_PACKAGE" \
    --cargo-arg=--lib \
    "${tests[@]}"
  status=$?
  set -e
  memory_watch_stop
  if [ -d "$work/mutants.out" ]; then
    mv "$work/mutants.out" "$dest"
  fi
  rm -rf "$work"
  echo "$status" > "$out/mutants-shard-0.exit"
  case "$status" in
    0 | 2 | 3) exit 0 ;;
    *)
      echo "error: cargo-mutants exited $status on the live-store mutants: the run did not reach its end" >&2
      exit "$status"
      ;;
  esac
}

[ "$#" -ge 1 ] || usage
cmd="$1"
shift
case "$cmd" in
  plan) plan "$@" ;;
  split) split_shards "$@" ;;
  shard) shard "$@" ;;
  width) width "$@" ;;
  live-plan) live_plan "$@" ;;
  live) live "$@" ;;
  *) usage ;;
esac
