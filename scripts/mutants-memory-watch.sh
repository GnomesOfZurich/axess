#!/usr/bin/env bash
# axess: end a test of the mutation sweep that takes the runner's memory.
#
#   scripts/mutants-memory-watch.sh watch PID
#       Until process PID ends, read the memory the system has available
#       (MemAvailable) every half second. While it is below
#       MUTANTS_MEMORY_FLOOR_MIB (2048 unless set), kill the largest test
#       process: of the processes cargo-nextest started, the one with the
#       most resident memory, when it holds more than
#       MUTANTS_MEMORY_TEST_MIB (1024 unless set). When no test holds that
#       much but cargo-nextest does (it keeps a running test's output in
#       memory, so a test that writes without end grows nextest), kill every
#       test process it started. nextest then reports a failed test, so
#       cargo-mutants counts the mutant caught. Each kill is logged on the
#       error stream. Refuses a system without /proc/meminfo
#       (Linux has it, macOS does not) and a limit that is not a whole
#       number of MiB above 0.
#
#   scripts/mutants-memory-watch.sh --self-test
#       Prove the watch on this system, at a floor 384 MiB below the memory
#       available now and a test size of 128 MiB:
#         - a test, a process whose parent is named cargo-nextest, that
#           holds more than the test size is left to run while the floor is
#           not reached;
#         - a process that grows past the floor under another parent than
#           cargo-nextest is left to run;
#         - a test that holds less than the test size is left to run below
#           the floor;
#         - one that grows past the floor under a parent named
#           cargo-nextest is killed;
#         - when a process named cargo-nextest grows past the floor, its
#           child is killed;
#         - when a process named otherwise (rustc) grows past the floor,
#           its child is left to run;
#         - while processes start and end without pause, the watch runs on
#           and still kills a test that grows past the floor.
#       The plan job of mutants.yml runs it on the runner the shards run on.
#
# Why. A mutant can turn a loop that fills a buffer into one that never
# ends: `index += 1` made `index *= 1` in percent_decoded pushes the same
# byte forever. nextest ends a test only at its slow timeout, 300 s, and the
# test took the runner's memory before that: the runner shut down, the
# shard was lost, and its second run, which tests the same mutants, was
# lost the same way, so the weekly sweep ended red. With the watch, the
# test is killed while the runner still has 2 GiB, and the mutant is caught.
#
# The thresholds. An ubuntu-latest runner has 16 GiB. A test of the
# unmutated suite holds far less than 1 GiB, and the unmutated baseline runs
# under the same watch, so a kill there fails the baseline by name before
# any shard judges a mutant. Only a process cargo-nextest started is ever
# killed: a compiler or linker that needs the memory is left to finish.
#
# Usage: scripts/mutants-memory-watch.sh watch PID | --self-test

set -euo pipefail

FLOOR_MIB="${MUTANTS_MEMORY_FLOOR_MIB:-2048}"
TEST_MIB="${MUTANTS_MEMORY_TEST_MIB:-1024}"

usage() {
  sed -n '2,53p' "$0" >&2
  exit 64
}

whole() {
  case "$2" in
    "" | *[!0-9]* | 0*)
      echo "error: $1 is '$2'; it must be a whole number of MiB above 0" >&2
      exit 64
      ;;
  esac
}

available_mib() {
  awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo
}

# processes: every process as `RSS_KIB PID PPID NAME`, the largest first.
# A process that ends between the glob and its read has no status file
# left: `cat` reads on past it and exits 1, which pipefail would hand to the
# caller and `set -e` would turn into the end of the watch, at the moment it
# has to act. So that status is dropped.
processes() {
  # shellcheck disable=SC2002
  { cat /proc/[0-9]*/status 2>/dev/null || true; } |
    awk '/^Name:/ { name = $2 } /^Pid:/ { pid = $2 } /^PPid:/ { ppid = $2 }
      /^VmRSS:/ { print $2, pid, ppid, name }' |
    sort -rn
}

# kill_runaway AVAILABLE: kill the test process with the most resident
# memory, if it holds more than TEST_MIB. Failing that, when cargo-nextest
# itself holds more than TEST_MIB, which is the output of a test it keeps
# while the test runs, kill every test process it started: the one that
# floods it is among them.
kill_runaway() {
  local table rss pid ppid name parent killed=no
  table="$(processes)"
  while read -r rss pid ppid name; do
    [ -n "$rss" ] && [ "$rss" -gt $((TEST_MIB * 1024)) ] || break
    parent="$(awk -v p="$ppid" '$2 == p { print $4 }' <<<"$table")"
    [ "$parent" = cargo-nextest ] || continue
    if kill -KILL "$pid" 2>/dev/null; then
      echo "memory watch: killed test process $pid ($name), which held $((rss / 1024)) MiB, with $1 MiB available (floor $FLOOR_MIB MiB)" >&2
    fi
    killed=yes
    break
  done <<<"$table"
  [ "$killed" = no ] || return 0
  while read -r rss pid ppid name; do
    [ -n "$rss" ] && [ "$rss" -gt $((TEST_MIB * 1024)) ] || break
    [ "$name" = cargo-nextest ] || continue
    awk -v p="$pid" '$3 == p { print $2 }' <<<"$table" | while read -r child; do
      if kill -KILL "$child" 2>/dev/null; then
        echo "memory watch: killed test process $child, started by cargo-nextest $pid, which held $((rss / 1024)) MiB, with $1 MiB available (floor $FLOOR_MIB MiB)" >&2
      fi
    done
  done <<<"$table"
}

watch_memory() {
  [ "$#" -eq 1 ] || usage
  local target="$1" available
  while kill -0 "$target" 2>/dev/null; do
    available="$(available_mib)"
    if [ "$available" -lt "$FLOOR_MIB" ]; then
      kill_runaway "$available"
    fi
    sleep 0.5
  done
}

# GROW: the python3 program of a probe that grows 32 MiB every tenth of a
# second to argv[1] MiB, then holds it for two seconds.
GROW='
import sys, time
blocks = []
for _ in range(int(sys.argv[1]) // 32):
    blocks.append(bytearray(32 * 1024 * 1024))
    time.sleep(0.1)
time.sleep(2)
'

# grow PARENT [MIB]: under a process named PARENT (prctl sets the name the
# watch reads), a probe grows to MIB, 512 MiB past the floor unless given,
# and holds it for two seconds. Exits as the probe did: 0, or 137 when it
# was killed.
grow() {
  python3 -I -c '
import ctypes, subprocess, sys
ctypes.CDLL(None).prctl(15, sys.argv[1].encode(), 0, 0, 0)
code = subprocess.call([sys.executable, "-I", "-c", sys.argv[2], sys.argv[3]])
sys.exit(128 - code if code < 0 else code)
' "$1" "$GROW" "${2:-$(($(available_mib) - FLOOR_MIB + 512))}"
}

# churn: start processes that end at once, one after another, until it is
# killed, so the list the watch reads names processes that end before their
# status file is read.
churn() {
  while :; do (:); done
}

# parent_grows NAME: a process named NAME starts a child that sleeps, small,
# then grows itself as a probe does and holds it for four seconds. Exits 0
# when its child was killed, 2 when the child still ran at the end, 1
# otherwise.
parent_grows() {
  python3 -I -c '
import ctypes, signal, subprocess, sys, time
ctypes.CDLL(None).prctl(15, sys.argv[1].encode(), 0, 0, 0)
child = subprocess.Popen(["sleep", "30"])
blocks = []
for _ in range(int(sys.argv[2]) // 32):
    if child.poll() is not None:
        break
    blocks.append(bytearray(32 * 1024 * 1024))
    time.sleep(0.1)
for _ in range(40):
    if child.poll() is not None:
        break
    time.sleep(0.1)
if child.poll() is None:
    child.kill()
    sys.exit(2)
sys.exit(0 if child.returncode == -signal.SIGKILL else 1)
' "$1" "$(($(available_mib) - FLOOR_MIB + 512))"
}

self_test() {
  local now watcher churner holder status failed=0
  now="$(available_mib)"
  if [ "$now" -lt 1024 ]; then
    echo "self-test FAILED: $now MiB available, too little to prove the watch" >&2
    return 1
  fi
  FLOOR_MIB=$((now - 384))
  TEST_MIB=128
  watch_memory "$$" &
  watcher=$!
  # First, while the memory available is closest to what the floor was set
  # from: a test 32 MiB over the test size stays 224 MiB above the floor.
  status=0
  grow cargo-nextest $((TEST_MIB + 32)) || status=$?
  if [ "$status" -eq 0 ]; then
    echo "self-test ok: above the floor, a test that holds more than the test size is left to run" >&2
  else
    echo "self-test FAILED: above the floor, a test that held more than the test size ended $status" >&2
    failed=1
  fi
  status=0
  grow another-parent || status=$?
  if [ "$status" -eq 0 ]; then
    echo "self-test ok: a process that is not a test is left to run past the floor" >&2
  else
    echo "self-test FAILED: a process under another parent ended $status" >&2
    failed=1
  fi
  # A process named cargo-nextest starts a child that sleeps, small, and
  # waits for SIGUSR1; it exits 0 when its child still runs then. It runs
  # in the background of this shell, so the signal goes to it.
  python3 -I -c '
import ctypes, signal, subprocess, sys
signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGUSR1])
ctypes.CDLL(None).prctl(15, b"cargo-nextest", 0, 0, 0)
child = subprocess.Popen(["sleep", "60"])
signal.sigtimedwait([signal.SIGUSR1], 60)
running = child.poll() is None
child.kill()
sys.exit(0 if running else 1)
' &
  holder=$!
  grow another-parent || true
  kill -USR1 "$holder"
  status=0
  wait "$holder" || status=$?
  if [ "$status" -eq 0 ]; then
    echo "self-test ok: below the floor, a test that holds less than the test size is left to run" >&2
  else
    echo "self-test FAILED: below the floor, a test that held less than the test size was killed" >&2
    failed=1
  fi
  status=0
  grow cargo-nextest 2>/dev/null || status=$?
  if [ "$status" -eq 137 ]; then
    echo "self-test ok: a test that grows past the floor is killed" >&2
  else
    echo "self-test FAILED: a test that grew past the floor ended $status, not killed (137)" >&2
    failed=1
  fi
  status=0
  parent_grows cargo-nextest || status=$?
  if [ "$status" -eq 0 ]; then
    echo "self-test ok: when cargo-nextest grows past the floor, the tests it started are killed" >&2
  else
    echo "self-test FAILED: a cargo-nextest that grew past the floor kept its test (exit $status)" >&2
    failed=1
  fi
  status=0
  parent_grows rustc || status=$?
  if [ "$status" -eq 2 ]; then
    echo "self-test ok: when a process named otherwise grows past the floor, its child is left to run" >&2
  else
    echo "self-test FAILED: a process named rustc grew past the floor and its child did not run to the end (exit $status)" >&2
    failed=1
  fi
  churn &
  churner=$!
  status=0
  grow cargo-nextest 2>/dev/null || status=$?
  kill "$churner" 2>/dev/null || true
  if [ "$status" -eq 137 ] && kill -0 "$watcher" 2>/dev/null; then
    echo "self-test ok: while processes end as the watch reads them, it runs on and kills a test that grows past the floor" >&2
  else
    echo "self-test FAILED: while processes ended as the watch read them, a test that grew past the floor ended $status, not killed (137), or the watch stopped" >&2
    failed=1
  fi
  kill "$watcher" 2>/dev/null || true
  return "$failed"
}

whole MUTANTS_MEMORY_FLOOR_MIB "$FLOOR_MIB"
whole MUTANTS_MEMORY_TEST_MIB "$TEST_MIB"
if [ ! -r /proc/meminfo ]; then
  echo "error: $(uname -s) has no /proc/meminfo; the memory watch of the mutation sweep runs on Linux" >&2
  exit 64
fi
[ "$#" -ge 1 ] || usage
case "$1" in
  watch) shift; watch_memory "$@" ;;
  --self-test) self_test ;;
  *) usage ;;
esac
