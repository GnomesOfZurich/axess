#!/usr/bin/env bash
# axess: the memory watch over the mutation sweep's tests, for the scripts
# that run them (scripts/mutants-sweep.sh, scripts/mutants-baseline.sh).
#
# `memory_watch_start` starts scripts/mutants-memory-watch.sh in the
# background over the calling script, which kills a test process that
# takes the runner's memory (that script says why and how), and keeps its
# process id in MEMORY_WATCH_PID, a variable of the calling script that
# nothing it starts is handed; `memory_watch_stop` ends it. A system the
# watch cannot read (macOS has no /proc/meminfo) is refused.
# MUTANTS_MEMORY_WATCH=off starts no watch and says so: a mutant whose test
# grows without end can then take the machine's memory. CI never sets it.
#
# The script that sources this sets MEMORY_DIR to the scripts directory.

# A MEMORY_WATCH_PID the caller exported names no watch of this script:
# kept, it would be exported again with the watch's id, handed to cargo,
# and killed by memory_watch_stop when no watch starts.
unset MEMORY_WATCH_PID

memory_watch_start() {
  if [ "${MUTANTS_MEMORY_WATCH:-}" = off ]; then
    echo "warning: MUTANTS_MEMORY_WATCH=off: no memory watch, and a mutant whose test grows without end can take this machine's memory" >&2
    return
  fi
  if [ ! -r /proc/meminfo ]; then
    echo "error: the tests of the sweep run under a memory watch, which reads /proc/meminfo, and this system has none;" \
      "run on Linux, or set MUTANTS_MEMORY_WATCH=off to run them without it" >&2
    exit 1
  fi
  "$MEMORY_DIR/mutants-memory-watch.sh" watch "$$" >/dev/null &
  MEMORY_WATCH_PID=$!
}

memory_watch_stop() {
  if [ -n "${MEMORY_WATCH_PID:-}" ]; then
    kill "$MEMORY_WATCH_PID" 2>/dev/null || true
    MEMORY_WATCH_PID=""
  fi
}
