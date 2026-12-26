#!/usr/bin/env bash
# axess: crafted cases for the width of the mutation sweep, and for the
# compiler each of its shards records.
#
# mutants.yml names two widths at its top, MUTANTS_WIDTH_RELEASE for the
# sweep a push to a release branch starts and MUTANTS_WIDTH_SWEEP for every
# other, and `scripts/mutants-sweep.sh width EVENT` picks one; the plan job
# hands it to the shard jobs. These cases read the two values from the
# workflow, resolve each trigger through the script and hold the workflow
# to its wiring: the plan job resolves the width from the event, and every
# `max-parallel` of the workflow is that width or its half.
#
# A matrix holds at most 256 values, so a sweep of more shards runs as two
# matrix jobs side by side, each at half the width
# (`scripts/mutants-sweep.sh split`), and `plan` refuses more than the two
# hold. The cases plan sweeps of crafted sizes with a recorded cargo that
# lists that many mutants, split them, and hold the two shard jobs to the
# same steps.
#
# rust-toolchain.toml names the stable channel, which moves, so a shard and
# the live-store run write the compiler they ran with beside their results
# (OUT/mutants-shard-K.toolchain). The last cases run both with a recorded
# rustc, cargo and cargo-mutants first on the path and read that file.
#
# Every test the sweep runs, in a shard, in the live-store run and in the
# unmutated baseline, runs under the memory watch of
# scripts/mutants-memory-watch.sh. The recorded cargo writes whether a watch
# over the script that ran it was running then, found by its command line,
# whether MUTANTS_MEMORY_WATCH reached it, and the name of every variable
# of its environment that holds the watch's process id: that variable only
# switches the watch off, and the watch's process id stays in the script
# that started it. The cases read all three.
# Nothing builds.
#
# Usage: ./scripts/check-mutants-width-tests.sh

# The cases match workflow text that holds `${{ ... }}` literally.
# shellcheck disable=SC2016
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SWEEP="$SCRIPT_DIR/mutants-sweep.sh"
BASELINE="$SCRIPT_DIR/mutants-baseline.sh"
WORKFLOW="${WORKFLOW:-$SCRIPT_DIR/../.github/workflows/mutants.yml}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-mutants-width.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"

passed=0
failed=0
# The cases set MUTANTS_MEMORY_WATCH where they want it, never by the caller.
unset MUTANTS_MEMORY_WATCH

# top NAME: the value the top-level `env:` of the workflow gives NAME.
top() {
  awk -v name="$1" '/^env:/ { in_env = 1; next } in_env && /^[^ #]/ { in_env = 0 }
    in_env && $1 == name ":" { print $2 }' "$WORKFLOW"
}
RELEASE="$(top MUTANTS_WIDTH_RELEASE)"
SWEEP_WIDTH="$(top MUTANTS_WIDTH_SWEEP)"

# holds NAME FRAGMENT: the workflow holds the fragment as a whole line.
holds() {
  if grep -qxF -- "$2" "$WORKFLOW"; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $1: $WORKFLOW has no line '$2'" >&2
  fi
}

# resolve NAME EVENT WANTED_EXIT FRAGMENT RELEASE SWEEP: the script's width
# for the event with the two widths set to RELEASE and SWEEP, where "-"
# leaves one unset.
resolve() {
  local name="$1" event="$2" want="$3" fragment="$4" release="$5" sweep="$6" out
  out="$(
    unset MUTANTS_WIDTH_RELEASE MUTANTS_WIDTH_SWEEP
    [ "$release" = - ] || export MUTANTS_WIDTH_RELEASE="$release"
    [ "$sweep" = - ] || export MUTANTS_WIDTH_SWEEP="$sweep"
    "$SWEEP" width "$event" 2>"$WORK/stderr"
  )"
  judge "$name" "$want" "$fragment" "$?" "$out"
}

# The two widths the workflow names, as whole numbers above 0.
for pair in "MUTANTS_WIDTH_RELEASE=$RELEASE" "MUTANTS_WIDTH_SWEEP=$SWEEP_WIDTH"; do
  case "${pair#*=}" in
    "" | *[!0-9]* | 0*)
      failed=$((failed + 1))
      echo "FAIL: the top of mutants.yml names ${pair%%=*} as a whole number above 0, got '${pair#*=}'" >&2 ;;
    *) passed=$((passed + 1)) ;;
  esac
done

# Each trigger resolves to the width the workflow names for it.
resolve "a push to a release branch takes the release width" push 0 "$RELEASE" "$RELEASE" "$SWEEP_WIDTH"
resolve "the weekly sweep takes the sweep width" schedule 0 "$SWEEP_WIDTH" "$RELEASE" "$SWEEP_WIDTH"
resolve "a dispatched sweep takes the sweep width" workflow_dispatch 0 "$SWEEP_WIDTH" "$RELEASE" "$SWEEP_WIDTH"
resolve "a pull request takes the sweep width" pull_request 0 "$SWEEP_WIDTH" "$RELEASE" "$SWEEP_WIDTH"
# The script refuses a width it cannot use, rather than a default.
resolve "an unset release width is refused" push 64 "MUTANTS_WIDTH_RELEASE is ''" - "$SWEEP_WIDTH"
resolve "an unset sweep width is refused" schedule 64 "MUTANTS_WIDTH_SWEEP is ''" "$RELEASE" -
resolve "a width that is not a number is refused" push 64 "MUTANTS_WIDTH_RELEASE is 'wide'" wide -
resolve "a width of zero is refused" schedule 64 "MUTANTS_WIDTH_SWEEP is '0'" - 0
resolve "a width with a leading zero is refused" push 64 "MUTANTS_WIDTH_RELEASE is '016'" 016 -

# The wiring: the triggers the release width is for, the plan job resolving
# the width from the event and splitting the shards between the two shard
# jobs, and every max-parallel taking the width or its share.
holds "a push to a patch line starts a sweep" "    branches: ['release/*.x']"
holds "the plan job reads the event" "          EVENT: \${{ github.event_name }}"
holds "the plan job resolves the width" '          width=$(scripts/mutants-sweep.sh width "$EVENT")'
holds "the plan job hands the width on" "      width: \${{ steps.plan.outputs.width }}"
holds "the plan job splits the shards at that width" '          scripts/mutants-sweep.sh split "$shards" "$width" >> "$GITHUB_OUTPUT"'
for x in a b; do
  for out in matrix count width; do
    holds "the plan job hands ${out}_$x on" "      ${out}_$x: \${{ steps.plan.outputs.${out}_$x }}"
  done
done
widths="$(grep -cE '^[[:space:]]*max-parallel:' "$WORKFLOW")"
named="$(grep -cxF '      max-parallel: ${{ fromJSON(needs.plan.outputs.width) }}' "$WORKFLOW")"
named_a="$(grep -cxF '      max-parallel: ${{ fromJSON(needs.plan.outputs.width_a) }}' "$WORKFLOW")"
named_b="$(grep -cxF '      max-parallel: ${{ fromJSON(needs.plan.outputs.width_b) }}' "$WORKFLOW")"
if [ "$widths" -eq 3 ] && [ "$named" -eq 1 ] && [ "$named_a" -eq 1 ] && [ "$named_b" -eq 1 ]; then
  passed=$((passed + 1))
else
  failed=$((failed + 1))
  echo "FAIL: the retry job takes the width, each shard job its share, and no other max-parallel stands: $named, $named_a and $named_b of $widths do" >&2
fi
holds "the first shard job takes the first list" "        shard: \${{ fromJSON(needs.plan.outputs.matrix_a) }}"
holds "the second shard job takes the second list" "        shard: \${{ fromJSON(needs.plan.outputs.matrix_b) }}"
holds "the job that finds lost shards waits for both shard jobs" "    needs: [plan, shard_a, shard_b]"
holds "the summary waits for both shard jobs" "    needs: [plan, baseline, shard_a, shard_b, lost, retry, live]"

# job NAME: the lines of job NAME of the workflow, up to the next line at
# its indentation (a job or a comment), with its own suffix written _X, so
# the two shard jobs compare line by line.
job() {
  local lines
  lines="$(awk -v name="  $1:" '$0 == name { on = 1; next } on && /^  [^ ]/ { on = 0 } on' "$WORKFLOW")"
  case "$1" in
    shard_a) sed -E 's/_a([^A-Za-z0-9_]|$)/_X\1/g' <<<"$lines" ;;
    shard_b) sed -E 's/_b([^A-Za-z0-9_]|$)/_X\1/g' <<<"$lines" ;;
  esac
}
if [ -n "$(job shard_a)" ] && [ "$(job shard_a)" = "$(job shard_b)" ]; then
  passed=$((passed + 1))
else
  failed=$((failed + 1))
  echo "FAIL: the two shard jobs differ in more than the list, count and width they take:" >&2
  diff <(job shard_a) <(job shard_b) | sed 's/^/    /' >&2
fi

# The size of the sweep. The recorded cargo below lists $LISTED mutants.
plan() {
  local name="$1" listed="$2" want="$3" fragment="$4" out
  out="$(PATH="$WORK/bin:$PATH" LISTED="$listed" "$SWEEP" plan 2>"$WORK/stderr")"
  judge "$name" "$want" "$fragment" "$?" "$out"
}
# split NAME SHARDS WIDTH WANTED_EXIT FRAGMENT: one split, judged by a
# fragment of what it prints; each line of a fragment of several lines must
# be a whole line of the output.
split() {
  local name="$1" want="$4" fragment="$5" out
  out="$("$SWEEP" split "$2" "$3" 2>"$WORK/stderr")"
  judge "$name" "$want" "$fragment" "$?" "$out"
}
# range FROM TO: the JSON list FROM..TO-1, as split prints it.
range() {
  python3 -I -c 'import json, sys; print(json.dumps(list(range(int(sys.argv[1]), int(sys.argv[2]))), separators=(",", ":")))' "$1" "$2"
}

# The compiler beside the results. The recorded cargo answers `--version`
# and runs `cargo mutants` as a shard that ran to its end and wrote nothing.
mkdir -p "$WORK/bin"
cat >"$WORK/bin/cargo" <<'CARGO'
#!/usr/bin/env bash
case "$1" in
  --version) echo "cargo 9.8.7 (recorded 2026-08-05)" ;;
  mutants | nextest)
    # `--list` prints one line a mutant, as many as LISTED says.
    case " $* " in *" --list "*) [ "${LISTED:-0}" -eq 0 ] || seq 1 "$LISTED" ;; esac
    # Whether a memory watch over the script that ran this (its parent) was
    # running, what MUTANTS_MEMORY_WATCH this run was handed, and which
    # variables of its environment hold the watch's process id, for the
    # cases to read.
    if [ -n "${WATCH_RECORD:-}" ]; then
      # A subshell the watch forks has its command line too, so every
      # process that has it counts.
      state=none
      watch_pids=" "
      for f in /proc/[0-9]*/cmdline; do
        case "$(tr '\0' ' ' <"$f" 2>/dev/null)" in
          *"mutants-memory-watch.sh watch $PPID ")
            state=watched
            pid="${f#/proc/}"
            watch_pids="$watch_pids${pid%/cmdline} " ;;
        esac
      done
      [ "$state" = watched ] || [ "${MUTANTS_MEMORY_WATCH:-}" != off ] || state=off
      holders=""
      for name in $(compgen -e); do
        case "${!name}" in
          "" | *[!0-9]*) ;;
          *) case "$watch_pids" in *" ${!name} "*) holders="$holders $name" ;; esac ;;
        esac
      done
      if [ -n "${MUTANTS_MEMORY_WATCH+set}" ]; then
        printf '%s, MUTANTS_MEMORY_WATCH=%s' "$state" "$MUTANTS_MEMORY_WATCH"
      else
        printf '%s, MUTANTS_MEMORY_WATCH unset' "$state"
      fi >"$WATCH_RECORD"
      [ -z "$holders" ] || printf ', the id in%s' "$holders" >>"$WATCH_RECORD"
      echo >>"$WATCH_RECORD"
    fi
    exit 0 ;;
  *) echo "recorded cargo: $* is not an argument the sweep is known to pass" >&2; exit 2 ;;
esac
CARGO
cat >"$WORK/bin/rustc" <<'RUSTC'
#!/usr/bin/env bash
case "$*" in
  --version) echo "rustc 9.8.7 (recorded 2026-08-05)" ;;
  *) echo "recorded rustc: $* is not an argument the sweep is known to pass" >&2; exit 2 ;;
esac
RUSTC
chmod +x "$WORK/bin/cargo" "$WORK/bin/rustc"
RECORDED="rustc 9.8.7 (recorded 2026-08-05)
cargo 9.8.7 (recorded 2026-08-05)"
# compiler NAME FILE: FILE holds the recorded rustc and cargo, in that order.
compiler() {
  if [ -f "$2" ] && [ "$(cat "$2")" = "$RECORDED" ]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $1: $2 does not hold the recorded rustc and cargo:" >&2
    { cat "$2" 2>&1 || true; } | sed 's/^/    /' >&2
  fi
}
# printed NAME TEXT OUTPUT: OUTPUT, the standard output of a run, holds
# TEXT. On macOS the judge of a run takes the warning on its error stream as
# its fragment, so this checks what the run printed there too.
printed() {
  if grep -qF -- "$2" <<<"$3"; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $1: the run printed no '$2':" >&2
    printf '%s\n' "$3" | sed 's/^/    /' >&2
  fi
}
# Linux has the /proc/meminfo the memory watch reads and macOS does not
# (scripts/mutants-memory-watch.sh). On macOS the runs that are not about
# the watch run with it off, and say so on their error stream.
watch_mode=""
said=""
if [ ! -r /proc/meminfo ]; then
  watch_mode=off
  said="warning: MUTANTS_MEMORY_WATCH=off"
fi
out="$(MUTANTS_MEMORY_WATCH="$watch_mode" PATH="$WORK/bin:$PATH" "$SWEEP" shard 1 2 "$WORK/shards" 2>"$WORK/stderr")"
judge "a shard runs to its end with the recorded tools" 0 "${said:-rustc 9.8.7}" "$?" "$out"
printed "a shard prints the compiler it runs with" "rustc 9.8.7" "$out"
compiler "a shard records the compiler beside its results" "$WORK/shards/mutants-shard-1.toolchain"
out="$(MUTANTS_MEMORY_WATCH="$watch_mode" PATH="$WORK/bin:$PATH" VALKEY_URL=redis://127.0.0.1:1 "$SWEEP" live "$WORK/live" 2>"$WORK/stderr")"
judge "the live-store run runs to its end with the recorded tools" 0 "${said:-cargo 9.8.7}" "$?" "$out"
printed "the live-store run prints the compiler it runs with" "cargo 9.8.7" "$out"
compiler "the live-store run records the compiler beside its results" "$WORK/live/mutants-shard-0.toolchain"

# watched NAME WANTED SCRIPT ARGS...: SCRIPT ran cargo as WANTED says: the
# state of the memory watch ("watched", "off" or "none"), the
# MUTANTS_MEMORY_WATCH cargo was handed and the variables that held the
# watch's process id, if any ("the id in NAME..."), or "no run" when cargo
# never ran.
watched() {
  local name="$1" want="$2" got
  shift 2
  rm -f "$WORK/watch"
  PATH="$WORK/bin:$PATH" WATCH_RECORD="$WORK/watch" "$@" >/dev/null 2>"$WORK/stderr"
  got="$(cat "$WORK/watch" 2>/dev/null || echo "no run")"
  if [ "$got" = "$want" ]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $name: cargo ran with the memory watch '$got', not '$want'" >&2
    sed 's/^/    /' "$WORK/stderr" >&2
  fi
}
# Each system runs the cases of its own kind, and both the case that
# switches the watch off.
if [ -z "$said" ]; then
  wanted="watched, MUTANTS_MEMORY_WATCH unset"
  watched "a shard runs its mutants under the memory watch, whose id cargo is not handed" "$wanted" \
    "$SWEEP" shard 0 2 "$WORK/shards"
  VALKEY_URL=redis://127.0.0.1:1 watched "the live-store run runs under the memory watch, whose id cargo is not handed" \
    "$wanted" "$SWEEP" live "$WORK/live"
  watched "the baseline runs under the memory watch, whose id cargo is not handed" "$wanted" "$BASELINE"
else
  out="$(PATH="$WORK/bin:$PATH" "$SWEEP" shard 0 2 "$WORK/shards" 2>"$WORK/stderr")"
  judge "a shard on a system the memory watch cannot read is refused before cargo runs" 1 \
    "this system has none" "$?" "$out"
  out="$(PATH="$WORK/bin:$PATH" VALKEY_URL=redis://127.0.0.1:1 "$SWEEP" live "$WORK/live" 2>"$WORK/stderr")"
  judge "the live-store run on a system the memory watch cannot read is refused before cargo runs" 1 \
    "this system has none" "$?" "$out"
  out="$(PATH="$WORK/bin:$PATH" "$BASELINE" 2>"$WORK/stderr")"
  judge "the baseline on a system the memory watch cannot read is refused before cargo runs" 1 \
    "this system has none" "$?" "$out"
fi
MUTANTS_MEMORY_WATCH=off watched "a shard with the watch off runs without it" "off, MUTANTS_MEMORY_WATCH=off" \
  "$SWEEP" shard 0 2 "$WORK/shards"
if grep -qF "warning: MUTANTS_MEMORY_WATCH=off" "$WORK/stderr"; then passed=$((passed + 1)); else
  failed=$((failed + 1)); echo "FAIL: a shard with the watch off does not say so" >&2
fi
# A MEMORY_WATCH_PID the caller exported names no watch of the run: the
# run does not kill the process it names, and hands cargo no variable
# holding the watch's id.
sleep 60 &
stale=$!
MEMORY_WATCH_PID="$stale" MUTANTS_MEMORY_WATCH=off watched \
  "a shard with the watch off and a MEMORY_WATCH_PID from its caller runs with the watch off" \
  "off, MUTANTS_MEMORY_WATCH=off" "$SWEEP" shard 0 2 "$WORK/shards"
if kill -0 "$stale" 2>/dev/null; then passed=$((passed + 1)); else
  failed=$((failed + 1)); echo "FAIL: a shard killed process $stale, which the MEMORY_WATCH_PID of its caller named" >&2
fi
if [ -z "$said" ]; then
  MEMORY_WATCH_PID="$stale" watched \
    "a shard under a MEMORY_WATCH_PID from its caller hands cargo no variable holding the watch's id" \
    "watched, MUTANTS_MEMORY_WATCH unset" "$SWEEP" shard 0 2 "$WORK/shards"
fi
kill "$stale" 2>/dev/null
wait "$stale" 2>/dev/null
holds "the baseline job tests through the baseline script" "        run: scripts/mutants-baseline.sh"
holds "the plan job proves the memory watch" "        run: scripts/mutants-memory-watch.sh --self-test"

# Plans of crafted sizes: 0.21.0's 14080 mutants, the most the two matrix
# jobs hold at 36 a shard, and one more.
plan "no mutants plan no shards" 0 0 "shards=0"
plan "the 14080 mutants of 0.21.0 plan 392 shards of 36" 14080 0 "shards=392"
plan "the most two matrix jobs hold is planned" 18432 0 "shards=512"
plan "a sweep past two matrix jobs is refused by name" 18433 1 \
  "error: 18433 mutants at 36 a shard need 513 shards, over the 512 that two matrix jobs of 256 hold"

# Splits: within one matrix the first job takes every shard at the whole
# width; past it each job takes half the shards and half the width.
split "a sweep within one matrix runs in the first job" 246 10 0 "matrix_a=$(range 0 246)
count_a=246
width_a=10
matrix_b=[]
count_b=0
width_b=0"
split "a single shard runs in the first job" 1 10 0 "matrix_a=[0]"
split "no shards split into two empty lists" 0 10 0 "matrix_a=[]
count_a=0"
split "392 shards split evenly at half the width each" 392 10 0 "matrix_a=$(range 0 196)
count_a=196
width_a=5
matrix_b=$(range 196 392)
count_b=196
width_b=5"
split "an odd count gives the first job the extra shard" 391 16 0 "matrix_a=$(range 0 196)
count_a=196
width_a=8
matrix_b=$(range 196 391)
count_b=195
width_b=8"
split "an odd width gives the first job the extra slot, and the two hold the whole width" 392 15 0 "matrix_a=$(range 0 196)
count_a=196
width_a=8
matrix_b=$(range 196 392)
count_b=196
width_b=7"
split "a width of one cannot run two jobs and is refused" 300 1 64 "a width of 1 cannot run two matrix jobs"
split "more shards than two matrix jobs hold are refused" 513 10 64 "513 shards are more than the 512"
split "a count that is not a number is refused" many 10 64 "must be whole numbers"

echo "check-mutants-width crafted cases: $passed passed, $failed failed (release width $RELEASE, sweep width $SWEEP_WIDTH)"
[ "$failed" -eq 0 ]
