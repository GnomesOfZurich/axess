# Mutation testing

The test suite is graded by `cargo-mutants`: it changes one thing in the
library code at a time (a `>` to a `>=`, a function body to
`Default::default()`) and runs the tests. A change the tests notice is
*caught*; one they do not is *missed*, and a missed mutant names code
whose behaviour no test pins. This page covers how the sweep runs, what it
guarantees and how it fails.

## What runs, and when

- **On a pull request** the workflow mutates only the lines the PR
  touches (`--in-diff`) and fails the PR on a missed mutant or a timeout.
- **Every Sunday at 03:00 UTC**, on a push to `release/X.Y.x` (a
  release commit), or on a manual dispatch with
  `full_sweep`, it mutates the whole workspace and reports the kill rate
  per file on the run's summary page. Survivors are listed, not failed:
  the full sweep is a measurement. It ends in success when every shard
  finished. The release workflow reads the full sweep on the release
  commit and reports its address and ending without waiting for it
  (`--mutants-report-only`) until a full sweep passes at the shard size
  below; then it requires the sweep.
- **A manual dispatch without `full_sweep`** is refused by name: only a
  pull request has a base branch to diff against.

## Why it is sharded

The workspace had 11771 mutants at 0.20.0 and has 14080 at 0.21.0. In the
0.20.0 sweep under cargo-nextest on `ubuntu-latest` a mutant cost 196 s on
average: 197 s when caught, 651 s when missed (every test of its crate
runs) and 29 s when it does not build. That is about 640 runner-hours for
0.20.0, and about 920 for 0.21.0 at 20% more a mutant. A job may run for
at most six hours, so one job cannot hold the sweep; it runs as shards:

- `shards = ceil(mutants / 36)`, 392 for 0.21.0. In the 0.20.0 sweep a
  shard of 48 ran 152 minutes at the median and 257 at the longest; dealt
  again into shards of 36, the same mutants make a longest shard of 177
  minutes, about 212 at 0.21.0's cost, against the shard step's limit of
  300 minutes. `scripts/mutants-sweep.sh` (Sizing) holds the arithmetic.
- GitHub runs at most 256 values in one matrix, so the shards run as two
  matrix jobs with the same steps: up to 256 shards all in the first, past
  that half in each. `plan` refuses more than 512 shards (18432 mutants).
- Mutants are dealt round-robin (`--sharding round-robin`), so each
  shard gets the same mix of slow and fast crates.
- The width (how many shards run at a time) is set once at the top of
  `mutants.yml` and depends on the trigger. A free organisation has twenty
  concurrent jobs, shared by every workflow. The weekly and dispatched
  sweeps take 10 (`MUTANTS_WIDTH_SWEEP`), so pull-request CI is not queued
  behind them: about 95 hours for 0.21.0, with 6 minutes of setup a
  shard. A push to a patch line (the release commit) takes 16
  (`MUTANTS_WIDTH_RELEASE`) and leaves 4 for that commit's CI and
  Hardening runs: about 60 hours. When both shard jobs hold shards, each
  runs at half the width. A push to `release/next` starts no sweep.
- Each mutant is tested with cargo-nextest (`test_tool = "nextest"` in
  `.cargo/mutants.toml`) under the `mutants` profile of
  `.config/nextest.toml`: the run stops at the first failing test and ends
  the tests still running, and a test past the profile's slow timeout is
  ended and counts as failed.
- The unmutated suite runs once, in its own job, rather than once per
  shard (`--baseline skip`), under the same tool and profile.
- A mutant's build stops after 900 s and its tests after 1500 s, so a
  hung mutant costs at most 40 minutes.
- The tests run under a memory watch (`scripts/mutants-memory-watch.sh`).
  A mutant that makes a loop grow a buffer without end (`index += 1` made
  `index *= 1`) once grew its test until the runner ran out of memory and
  shut down, which lost the shard in both of its runs. The watch kills the
  largest process cargo-nextest started once the runner has less than
  2 GiB available and that process holds more than 1 GiB; the test fails
  and the mutant is caught. nextest keeps a running test's output in
  memory, so when nextest itself holds more than 1 GiB the watch kills
  every test it started. The baseline runs under the same watch, and the
  plan job proves the watch on the runner.

## Running it yourself

Both halves are scripts, so a local run is the CI run. cargo-nextest must
be installed, at the version `mutants.yml` installs
(`cargo install cargo-nextest@<version> --locked`):

```bash
# How many mutants a filter selects, and how many shards that makes.
scripts/mutants-sweep.sh plan -f axess-cache/src/cache.rs

# Run shard 1 of 4 into out/mutants-shard-1.
scripts/mutants-sweep.sh shard 1 4 out -f axess-cache/src/cache.rs

# Merge every shard and refuse an incomplete sweep.
scripts/mutants-summary.py out --shards 4 --expected-total 39
```

`MUTANTS_PER_SHARD`, `MUTANTS_TEST_TIMEOUT`, `MUTANTS_BUILD_TIMEOUT`,
`MUTANTS_BASELINE`, `MUTANTS_MEMORY_FLOOR_MIB` and `MUTANTS_MEMORY_TEST_MIB`
override the defaults. The memory watch reads `/proc/meminfo`, so it needs
Linux: on macOS the scripts refuse to run unless `MUTANTS_MEMORY_WATCH=off`,
which runs the tests without it. For one file, plain
`cargo mutants -f <file>` works too; `scripts/mutants.sh` runs it in a
separate worktree.

## Invariants

- **A lost shard is run once more, and never counts as a missed
  mutant.** After the shards, a job lists every shard whose artifact
  holds no whole `outcomes.json` (`mutants-summary.py --lost`): cancelled
  at the job limit, its runner gone, or failed for another reason. Those
  shards run once more in the same run, under artifacts named
  `mutants-retry-K`, and a shard whose second run finished counts as
  finished. The summary states shards planned, finished (and how many on
  the second run) and lost, and mutants caught, missed, unviable and timed
  out; a shard lost in both runs fails the sweep by number, with a
  message that says the sweep did not finish, not that a mutant was missed.
- **A sweep that did not see everything fails.** The summary job fails
  the run, by name, when a shard is missing, was cancelled, did not
  finish (`end_time` is null in its `outcomes.json`), recorded fewer
  outcomes than it was assigned, or when the shards together tested a
  different number of mutants than the plan listed. The plan job runs
  `scripts/mutants-summary.py --self-test` first, which proves each of
  those refusals on fixtures.
- **`-f` narrows.** `.cargo/mutants.toml` carries no `examine_globs`,
  because cargo-mutants adds a command-line `--file` to that list
  instead of intersecting with it, so `-f` would select every mutant.
  The excludes there select the same set without it.
- **Every mutant is built with `--all-features`.** A narrower build
  would report false survivors in feature-gated code.
- **A mutant no test ran against is missed, not caught.** nextest exits
  with an error when it runs no test, and cargo-mutants counts every
  failing test run as a caught mutant, so the sweep passes
  `--no-tests=warn`. nextest does not run doctests: a behaviour that only
  a doctest pins shows as missed.

## Failure modes

| What you see | What it means |
|---|---|
| `mutation sweep is blind: mutants-shard-K: no outcomes.json` | Shard K did not run or its artifact was not uploaded. |
| `... the run did not finish (end_time is null)` | Shard K was cancelled or hit its step limit; resize the shards. |
| `... N outcomes for M assigned mutants` | Shard K stopped part-way. |
| `the shards tested N mutants; the plan listed M` | A shard's selection differs from the plan's; the config or the tree moved under the run. |
| `the sweep did not finish: shard(s) K lost in both runs` | Shard K did not finish in its run or in the second run the workflow gave it; its mutants were not judged. The summary page gives each run's reason. Not a missed mutant. |
| `The runner has received a shutdown signal` in a shard's log | The runner ran out of memory or was taken away. Find the mutant in progress: shard K's j-th mutant is mutant `K + shards * j` of the list, in order, and the shard's log names the last ones it finished. |
| `memory watch: killed test process ...` in a shard's log | A test grew past 1 GiB with less than 2 GiB left on the runner; its mutant counts as caught. In the baseline job it fails the sweep: a test of the unmutated suite needs that much. |
| `self-test FAILED: ...` from the memory watch in the plan job | The watch does not work on the runner, so no shard runs. |
| `the lost job ended '...'` | The job that lists the lost shards did not run to its end, so no shard could be judged. |
| `N mutant(s) were missed or timed out: a test is weak, every shard finished` | On a pull request: write the test that catches them. |
| `error: ... over the 512 that two matrix jobs of 256 hold` | The workspace outgrew the two shard jobs; cut the per-mutant cost, and measure it, before raising the per-shard count ([Why it is sharded](#why-it-is-sharded)). |

## Equivalent mutants

A mutant that no test can catch because it changes nothing observable
is removed at its source where the code allows it, rather than excluded
by name, because an exclusion regex also hides the next real mutant with
the same name. For example, an `if count > 0` guard around adding `count`
to an atomic counter is removed: adding zero is a no-op, so no test can
tell `>` from `>=` there.
