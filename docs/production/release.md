# Release runbook

How to cut an axess release. The 10 library crates share one version,
`[workspace.package].version`, and are published to crates.io bottom-up.

## Prerequisites

- The flow in [the publishing runbook](../project/publishing.md): the
  release is prepared on `release/next` (or a patch line `release/X.Y.x`),
  reaches `main` by a squashed pull request, and the release workflow
  publishes it through crates.io trusted publishing. No crates.io token
  is stored.
- A clean working tree on the release branch.
- The current stable toolchain (`rustup update`). `rust-toolchain.toml`
  names the stable channel and pins no release. The preflight prints the
  release it ran with on its first line. The release workflow resolves one
  stable release per run and builds, packages and publishes with it (the
  publishing runbook, The release workflow, step 2).
- A crates.io account that owns every published crate, for the
  trusted-publishing check.

## 1. Pick the version

The workspace is pre-1.0 (`0.x`):

- **`0.x.y` → `0.x.y+1`**: bug fixes only, no public-API change.
  `./scripts/check-semver.sh` detects a change and requires every break it
  finds to be named on the release's migration page.
- **`0.x.y` → `0.x+1.0`**: any public-API change (breaking or additive),
  any MSRV bump, any default-feature change.

The bump changes these manifests:

- [`Cargo.toml`](../../Cargo.toml): `[workspace.package].version` and
  every internal `axess-*` entry of `[workspace.dependencies]`, each an
  exact `=0.NEW.0`:

  ```toml
  [workspace.package]
  version = "0.NEW.0"

  [workspace.dependencies]
  axess-cache    = { path = "axess-cache",    version = "=0.NEW.0" }
  # ...one exact "=0.NEW.0" per internal entry (find-and-replace works)
  ```

- `examples/{authz,fapi,fido2,oauth,sqlite,workload-identity}/Cargo.toml`:
  their `version` and the `=0.NEW.0` pin on each `axess*` path
  dependency. `examples/minimal/Cargo.toml` takes the workspace version
  but pins its path dependencies the same way.
- [`fuzz/Cargo.toml`](../../fuzz/Cargo.toml): its `version`. The fuzz
  crate is a workspace of its own and takes the library crates by path.

This search lists every line the bump changes. After the bump it must find
none:

```sh
git grep -n -e '"=0\.OLD\.0"' -e '^version = "0\.OLD\.0"' -- '*Cargo.toml'
```

Then refresh both lock files with the cargo of the channel
`rust-toolchain.toml` names, as `scripts/check-fuzz-lock.sh` describes:

```sh
cargo update --workspace
cp Cargo.lock fuzz/Cargo.lock
(cd fuzz && cargo metadata --format-version 1 > /dev/null)
(cd fuzz && cargo update --workspace --offline)
./scripts/check-fuzz-lock.sh
./scripts/check-lock-age.sh
```

`cargo update --workspace` moves only the workspace's own packages. The
preflight step "Fuzz lock agrees with the workspace's" and CI's Lockfile
Drift job refuse a fuzz lock left at the old version.

Last, `./scripts/check-doc-versions.sh` lists each dependency snippet in
the READMEs and the book (`axess = { version = "0.OLD.0", .. }`) that the
bump left behind.

## 2. Regenerate the version badge

The repository README uses SVG badges under
[`.github/badges/`](../../.github/badges/). Crate READMEs link to the same
files by absolute GitHub raw URLs, because `.github/` is not in the
published crates. The coverage badge is measured during release
preparation (the publishing runbook, Release preparation). The other
badges change only when their value does. Regenerate the version badge,
and the status badge if the life-cycle stage moves:

```sh
./scripts/generate-badge.sh version "0.NEW.0" blue .github/badges/version.svg
# Only when leaving pre-release:
# ./scripts/generate-badge.sh status "v1.x stable" brightgreen .github/badges/status.svg
```

Commit the SVG with the version bump.

## 3. Update the changelog

[`CHANGELOG.md`](../../CHANGELOG.md) follows [Keep a
Changelog](https://keepachangelog.com/en/1.1.0/). Once the version is
known, move every entry from `[Unreleased]` under a new
`## [0.NEW.0] - unreleased` heading and keep its `###` headings:
`Upgrade` first (what an operator must do before upgrading), then
`Security`, `Changed (breaking)`, `Removed`, `Added`, `Fixed`, `Changed`
and `Dependencies` as needed. On release day replace `unreleased` with
the date (`YYYY-MM-DD`); `./scripts/check-release-version.sh` refuses the
release until then.

Add an empty `## [Unreleased]` heading above the cut section, so the next
change does not land in a released section.

An entry is one sentence on one line, at most 300 characters.
`./scripts/check-changelog.sh` checks the form; its header lists every
rule. By convention an entry opens with its area (`Sessions:`). A breaking
change is taught, with its **Migrating:** step, on the release's migration
page. Reasoning and measurements go in the commit message.

## 4. Local preflight

```sh
./scripts/release-preflight.sh
```

The preflight is the pass/fail gate for a release. It runs the checks
below, among others, and stops at the first failure. Its live-store step
needs `VALKEY_URL`, `VALKEY_CLUSTER_URL`, `POSTGRES_URL`, `MYSQL_URL` and
`KEYCLOAK_URL` set to running servers, and refuses when one is missing.
Keycloak serves the `private_key_jwt` login test against the FAPI
example's realm. `scripts/check-live-stores.sh` has the container recipe.

The preflight leaves out the SPIRE Workload API suite and says so. The
suite needs a SPIRE agent on the test host, and SPIRE publishes Linux
binaries only. CI's SPIRE Workload API job runs it
(`scripts/spire-live.sh`), and Release Gate needs that job.

The checks:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --all-features
./scripts/check-live-stores.sh          # the ignored tests against Valkey, a Valkey cluster, PostgreSQL, MySQL and Keycloak
./scripts/walk-session-orders.sh        # every order in which two or three requests of a browser can cross, optimised
./scripts/check-doc-links.sh            # rustdoc for every member, warnings denied
./scripts/check-docsrs-build.sh         # each published crate as docs.rs builds it, on the pinned nightly
./scripts/check-msrv.sh                 # the rust-version build and library tests
./scripts/check-feature-matrix.sh       # the feature legs of ci.yml
./scripts/check-workflow-pins.sh        # actions pinned to commits, images and downloads to digests
./scripts/check-shellcheck.sh           # every shell script read by the pinned ShellCheck
./scripts/check-lock-age.sh             # no lockfile entry younger than seven days without an advisory or a verified yanked trailer (reads index.crates.io)
./scripts/check-publish-age.sh          # each crate's publish reads the internal crates published before it past the cooldown, and nothing else (reads index.crates.io)
./scripts/check-scheduled-runs.sh --report   # newest Hardening and Mutants runs on main (reports, judges nothing)
./scripts/supply-chain.sh               # audit, cargo-deny's version floor, deny with each advisory ignore held to the crates it names, advisory databases fetched within a day, duplicates, release-build features
cargo test -p axess --test testing_unreachable   # axess::testing absent without the feature
./scripts/check-semver.sh               # semver against the last tag as a minor release; every break named on the migration page
# Leaf crates can dry-run end-to-end:
for c in axess-strings axess-clock axess-rng axess-testing; do
  cargo publish --dry-run -p "$c"
done
# Non-leaf crates: see "Why cargo package --list" below.
for c in axess-identity axess-events axess-cache axess-factors axess-core axess; do
  cargo package --list -p "$c" >/dev/null
done
```

CI and the Hardening workflow run the same steps on the release pull
request; the publishing runbook lists the required checks by name. The
exception is `check-scheduled-runs.sh --report`. It only reports the
newest ended Hardening and Mutants runs on `main` (date, jobs that did not
pass, address) and exits 0. It needs gh signed in with read access to the
repository's Actions, and says so when it cannot read.

The release workflow checks the release commit itself before publishing.
Its Hardening run must have ended in success. Its Mutants run is reported
but does not stop the publish.

Hardening runs on the release pull request into `main` and on a push to
`release/X.Y.x`. A full mutation sweep runs on a push to `release/X.Y.x`
or on a dispatch with `full_sweep`. A push to `release/next` starts none,
so its shards do not hold the runners the release pull request needs. A
push runs 16 shards at a time (`MUTANTS_WIDTH_RELEASE` in `mutants.yml`),
a dispatch 10 (`MUTANTS_WIDTH_SWEEP`), with 36 mutants per shard
(`MUTANTS_PER_SHARD` in `scripts/mutants-sweep.sh`). A shard takes up to
about four hours, so a full sweep takes days. The release workflow does not wait
for it (`scripts/check-scheduled-runs.sh --mutants-report-only`): no full
sweep has yet passed at this shard size.

Start the sweep early, so its result or progress is known when the
deployment is approved. For a patch release, push the release commit
early. For a release from `release/next`, dispatch it:
`gh workflow run mutants.yml --ref release/next -f full_sweep=true`.

## 5. Pull request, tag and publish

1. The maintainer runs `./scripts/check-trusted-publishing.sh` before the
   pull request merges, and again before approving the deployment. The
   publishing runbook's Release preparation, step 5, names the token it
   reads.
2. The maintainer pushes the release branch, opens its pull request into
   `main` and squash-merges it once the required checks pass.
3. The push of the merge to `main` runs
   [`tag.yml`](../../.github/workflows/tag.yml), which creates the tag
   `v0.NEW.0` on the merge commit. It fails by name when that tag already
   points at another commit. Once the tag ruleset of the publishing
   runbook's settings step 8 is in force, it refuses the tag unless the
   tagging app of the same step is set up; without the app the maintainer
   tags the merge by hand. [The release
   workflow](../project/publishing.md#the-release-workflow) section of
   that runbook gives each case and its commands.
4. A tag pushed by hand or by the tagging app starts
   [`release.yml`](../../.github/workflows/release.yml); otherwise
   `tag.yml` dispatches it. The workflow verifies the tag, resolves the
   stable release it builds with, re-runs CI, requires a successful
   Hardening run on the release commit, reports its Mutants run, waits for
   approval in the `crates-io` environment and publishes.
5. Before approving, the maintainer reads the Mutants line in the log of
   the job "Hardening and Mutants runs on the release commit".
   [The publishing runbook](../project/publishing.md) describes each step
   and how to re-run a tag.

## Why `cargo package --list` for non-leaf crates

Before the first publish of a version, `cargo publish --dry-run` works
only for leaf crates. For the others, Cargo resolves `axess-* = 0.NEW.0`
from the live crates.io index and fails, because those versions do not
exist yet.

`cargo package --list` prepares the package, validates the manifest and
lists the shipped files without that resolution. Resolution against the
registry is exercised in `release.yml`, which publishes bottom-up, and by
`scripts/check-publish-age.sh` against the last release. That script
packages each crate alone under a minimum publish age that makes every
version too new, checks that it is refused without the exemption the
release workflow sets, and packages it with the exemption.
