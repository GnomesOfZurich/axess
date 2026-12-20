#!/usr/bin/env bash
# axess: crafted cases for scripts/check-publish-age.sh.
#
# The static half runs on a throwaway repository root per case (a release
# workflow, sometimes a local action, a second workflow or a runbook)
# through `--root`, with the cargo configuration of the case beside it
# through `--cargo-config` (scripts/check-workflow-pins.sh refuses a script
# that writes a .cargo/config.toml), and each case asserts the
# exit status and a fragment of the output. The probe's judges in
# scripts/lib/publish_age.py run on crafted logs, lockfiles, packages and
# metadata. The probe itself runs on a copy of the check in a throwaway git
# repository that holds a release tag, with a recorded cargo first on the
# path: it refuses a crate as too new as cargo 1.100 does, or as a cargo
# that no longer honours the exemption or no longer reads the age would, so
# every way the probe refuses is reached. Nothing here runs cargo or reaches
# the network: the probe against crates.io runs where the check runs in full
# (CI's Lockfile Drift job, the release preflight).
#
# Usage: ./scripts/check-publish-age-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$SCRIPT_DIR/check-publish-age.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-publish-age.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"

passed=0
failed=0
EX='CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow'
COOLDOWN='[registry]
global-min-publish-age = "7 days"'

# The publish step's commands as the release workflow writes them.
GOOD_PACKAGE="$EX cargo package --locked --no-verify -p \"\$crate\""
GOOD_PUBLISH="CARGO_REGISTRY_TOKEN=\"\$token\" $EX cargo publish --locked --no-verify -p \"\$crate\""

# workflow LINE...: a release workflow whose publish step runs the LINEs.
workflow() {
  printf 'name: Release\non: push\npermissions:\n  contents: read\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n'
  printf '      - name: The crates packaged here are the attested crates\n        run: cargo package --workspace --exclude "axess-example-*" --locked --no-verify\n'
  printf '      - name: Publish crates\n        run: |\n'
  local line
  for line in "$@"; do printf '          %s\n' "$line"; done
}

# root [CONFIG]: a fresh repository root into $ROOT, and CONFIG (the
# cooldown by default) as the cargo configuration the case reads, beside it.
root() {
  ROOT="$WORK/root-$passed-$failed"
  rm -rf "$ROOT"
  mkdir -p "$ROOT/.github/workflows" "$ROOT/docs/project" "$ROOT/docs/production"
  printf '%s\n' "${1-$COOLDOWN}" >"$ROOT.toml"
}

# put PATH CONTENT: a file of the root.
put() {
  mkdir -p "$(dirname "$ROOT/$1")"
  printf '%s\n' "$2" >"$ROOT/$1"
}

# verdict NAME EXIT FRAGMENT [UNWANTED]: run the static half on $ROOT.
verdict() {
  local out status
  out="$("$CHECK" --root "$ROOT" --cargo-config "$ROOT.toml" 2>"$WORK/stderr")"; status=$?
  judge "$1" "$2" "$3" "$status" "$out" "${4:-}"
}

# ── Passing ───────────────────────────────────────────────────────
root; put .github/workflows/release.yml "$(workflow "$GOOD_PACKAGE" "$GOOD_PUBLISH")"
verdict "the per-crate package and publish carry the exemption, the workspace package none" 0 \
  "each of the 2 crate-by-crate cargo package and cargo publish commands of the workflows carries"
root
for f in .github/workflows/release.yml .github/workflows/ci.yml docs/project/publishing.md docs/production/release.md; do
  put "$f" "$(cat "$SCRIPT_DIR/../$f")"
done
verdict "this repository's release workflow, CI and runbooks pass" 0 "registry.global-min-publish-age = 7 days"
root '[net]
retry = 3'; put .github/workflows/release.yml "$(workflow 'cargo publish --locked --no-verify -p "$crate"')"
verdict "a configuration with no minimum publish age needs no exemption" 0 "sets no minimum publish age"
root '[registry]
global-min-publish-age = "0"'; put .github/workflows/release.yml "$(workflow 'cargo publish --locked -p "$crate"')"
verdict "an age of 0 needs no exemption" 0 "sets no minimum publish age"
root; put .github/workflows/release.yml "$(workflow "$GOOD_PUBLISH" 'cargo publish --dry-run -p "$c"' 'cargo publish -n -p "$c"' 'cargo package --list -p "$c"' 'cargo package -l -p x')"
verdict "a dry run and a file list need no exemption" 0 "each of the 1 crate-by-crate"
root; put .github/workflows/release.yml "$(workflow "# $EX goes on the two commands below" "$GOOD_PUBLISH")"
verdict "a comment naming the exemption is no setting" 0 "each of the 1 crate-by-crate"
root; put .github/workflows/release.yml "$(workflow "$EX cargo +1.100.0 --color never publish --locked -p x")"
verdict "cargo's own options and a toolchain before the subcommand are read past" 0 "each of the 1 crate-by-crate"
root; put .github/workflows/release.yml "$(workflow "$GOOD_PUBLISH")"
put docs/project/publishing.md "$(printf '```bash\ngh api -X DELETE orgs/x/actions/secrets/T/repositories/<id>\n```\n\n```console\n$ cargo publish --dry-run -p axess-core\n```')"
verdict "a runbook block with a placeholder and no cargo, and a dry run, pass" 0 "each of the 1 crate-by-crate"

# ── Refusing ──────────────────────────────────────────────────────
root; put .github/workflows/release.yml "$(workflow 'CARGO_REGISTRY_TOKEN="$token" cargo publish --locked --no-verify -p "$crate" > "$RUNNER_TEMP/cargo.out" 2>&1 &')"
verdict "the 0.20.0 publish line is refused" 1 \
  ".github/workflows/release.yml:13: cargo publish packages a crate alone, reading the workspace crates it depends on from crates.io, without $EX before cargo"
root; put .github/workflows/release.yml "$(workflow 'cargo package --locked --no-verify -p "$crate"' "$GOOD_PUBLISH")"
verdict "a per-crate package without the exemption is refused" 1 "cargo package packages a crate alone"
for value in deny fallback '"$x"' "'allow'"; do
  root; put .github/workflows/release.yml "$(workflow "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=$value cargo publish --locked -p x")"
  verdict "the exemption as $value is refused" 1 "without $EX before cargo"
done
root; put .github/workflows/release.yml "$(workflow "\"$EX\" cargo publish --locked -p x")"
verdict "a quoted assignment is a command name, not the exemption" 1 "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE is set outside"
root; put .github/workflows/release.yml "$(workflow "$EX cargo publish --no-verify -p x")"
verdict "the exemption without --locked is refused" 1 "without --locked"
root; put .github/workflows/release.yml "$(workflow "$EX cargo package --workspace --locked" "$GOOD_PUBLISH")"
verdict "the exemption on a --workspace package is refused" 1 "cargo package --workspace carries $EX"
root; put .github/workflows/release.yml "$(workflow "$EX cargo publish --all --locked")"
verdict "the exemption on --all is refused" 1 "carries $EX"
root; put .github/workflows/release.yml "$(workflow "$EX cargo publish --dry-run -p x" "$GOOD_PUBLISH")"
verdict "the exemption on a dry run is refused" 1 "is set outside the crate-by-crate cargo package and cargo publish"
for command in "cargo update -p serde" "cargo build --locked" "curl --url https://crates.io"; do
  root; put .github/workflows/release.yml "$(workflow "$EX $command" "$GOOD_PUBLISH")"
  verdict "the exemption before $command is refused" 1 "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE is set outside"
done
for line in "export $EX" "$EX" "export CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE" "env $EX cargo publish --locked -p x" \
    "echo \"$EX\" >> \"\$GITHUB_ENV\"" "declare -x $EX"; do
  root; put .github/workflows/release.yml "$(workflow "$line" "$GOOD_PUBLISH")"
  verdict "the exemption set by '$line' is refused" 1 "is set outside the crate-by-crate"
done
root; put .github/workflows/release.yml "$(workflow "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE=0 $GOOD_PUBLISH")"
verdict "the age set to 0 before a publish is refused" 1 "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE is set outside"
for config in "--config resolver.incompatible-publish-age=\"allow\"" "--config=registry.global-min-publish-age=\"0\"" \
    "--config 'registries.crates-io.min-publish-age=\"0\"'"; do
  root; put .github/workflows/release.yml "$(workflow "$EX cargo $config publish --locked -p x")"
  verdict "a publish age in $config is refused" 1 "a --config value sets the publish age or its exemption"
done
env_at() {
  root; put .github/workflows/release.yml "$1"
  verdict "$2" 1 "is set in an env: mapping"
}
env_at "$(printf 'on: push\nenv:\n  %s: allow\njobs:\n  p:\n    runs-on: ubuntu-latest\n    steps:\n      - run: %s\n' CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE "$GOOD_PUBLISH")" "the exemption in the workflow's env is refused"
env_at "$(printf 'on: push\njobs:\n  p:\n    runs-on: ubuntu-latest\n    env:\n      %s: allow\n    steps:\n      - run: %s\n' CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE "$GOOD_PUBLISH")" "the exemption in a job's env is refused"
env_at "$(printf 'on: push\njobs:\n  p:\n    runs-on: ubuntu-latest\n    steps:\n      - run: %s\n        env:\n          %s: "0"\n' "$GOOD_PUBLISH" CARGO_REGISTRIES_CRATES_IO_MIN_PUBLISH_AGE)" "an age in a step's env is refused"
root; put .github/workflows/release.yml "$(workflow "$GOOD_PUBLISH")"
put .github/actions/publish/action.yml "$(printf 'name: x\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      env:\n        %s: allow\n      run: cargo build --locked\n' CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE)"
verdict "the exemption in a local action's env is refused" 1 ".github/actions/publish/action.yml:7: CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE is set in an env: mapping"
root; put .github/workflows/release.yml "$(workflow "$GOOD_PUBLISH")"
put docs/project/publishing.md "$(printf 'By hand:\n\n```bash\ncargo publish -p axess-core\n```')"
verdict "a hand publish in a runbook without the exemption is refused" 1 "docs/project/publishing.md:4: cargo publish packages a crate alone"
root; put .github/workflows/release.yml "$(workflow "$GOOD_PUBLISH")"
put docs/production/release.md "$(printf '```console\n$ %s cargo package --workspace --locked\n```' "$EX")"
verdict "the exemption on a --workspace package in a runbook is refused" 1 "docs/production/release.md:2: cargo package --workspace carries"
root; put .github/workflows/release.yml "$(workflow "$GOOD_PUBLISH")"
put docs/project/publishing.md "$(printf '```bash\ncargo publish --locked -p x\n')"
verdict "a runbook fence that does not close is refused" 1 "docs/project/publishing.md:1: a fenced block that does not close"
root; put .github/workflows/release.yml "$(workflow 'cargo publish --dry-run -p x')"
verdict "no workflow that publishes is refused" 1 "no workflow publishes a crate, so the check held nothing"
root; put .github/workflows/release.yml "$(workflow "$GOOD_PUBLISH")"; put .github/workflows/broken.yml "$(printf 'jobs:\n  a: [unclosed\n')"
verdict "a workflow the reader cannot read is refused" 1 ".github/workflows/broken.yml"
root; put .github/workflows/release.yml "$(workflow "$GOOD_PUBLISH" 'echo "unclosed')"
verdict "a script the reader cannot read is refused" 1 "a script this check cannot read"
root 'registry = ['; put .github/workflows/release.yml "$(workflow "$GOOD_PUBLISH")"
verdict "a configuration that cannot be read is refused" 1 ".toml cannot be read"
out="$("$CHECK" --bogus 2>"$WORK/stderr")"; status=$?
judge "an unknown argument is a usage error" 2 "usage:" "$status" "$out"
out="$("$CHECK" --root "$WORK" --tag v1.0.0 2>"$WORK/stderr")"; status=$?
judge "--root runs no probe, so it takes no --tag" 2 "usage:" "$status" "$out"
out="$("$CHECK" --cargo-config "$WORK/x.toml" --tag v1.0.0 2>"$WORK/stderr")"; status=$?
judge "--cargo-config is read only with --root" 2 "usage:" "$status" "$out"

# ── The probe's judges ────────────────────────────────────────────
: >"$WORK/stderr"
one() { # one NAME EXIT FRAGMENT SUBCOMMAND ARGS...: a judge of the probe.
  local name="$1" want="$2" fragment="$3" out status
  shift 3
  out="$(python3 -I -B "$SCRIPT_DIR/lib/publish_age.py" "$@" 2>"$WORK/stderr")"; status=$?
  judge "$name" "$want" "$fragment" "$status" "$out"
}
printf '\033[1m\033[91merror\033[0m: failed to prepare local package for uploading\n\nCaused by:\n  failed to select a version for the requirement `axess-rng = "=0.20.0"`\n    version 0.20.0 is too new (published 16 minutes ago, minimum age 7 days)\n  location searched: crates.io index\n' >"$WORK/too-new.log"
one "0.20.0's refusal names the crate that was too new" 0 "axess-rng" too-new "$WORK/too-new.log" axess-rng axess-core
one "a crate the release does not publish is not named" 1 "" too-new "$WORK/too-new.log" axess-core
printf 'error: no matching package named `axess-rng` found\n  location searched: crates.io index\n' >"$WORK/missing.log"
one "a crate missing from the index is no cooldown refusal" 1 "" too-new "$WORK/missing.log" axess-rng

REG='registry+https://github.com/rust-lang/crates.io-index'
lockfile() { # lockfile FILE ENTRY...: each ENTRY name:version:source:checksum
  local file="$1" entry name version source sum
  shift
  printf 'version = 4\n' >"$file"
  for entry in "$@"; do
    IFS=: read -r name version source sum <<<"$entry"
    printf '\n[[package]]\nname = "%s"\nversion = "%s"\n' "$name" "$version" >>"$file"
    if [ -n "$source" ]; then printf 'source = "%s"\nchecksum = "%s"\n' "$REG" "$sum" >>"$file"; fi
  done
}
package() { # package CRATE_FILE ENTRY...: a .crate holding a lock of the ENTRYs
  lockfile "$WORK/Cargo.lock" "${@:2}"
  python3 -I -B -c 'import sys, tarfile; t = tarfile.open(sys.argv[1], "w:gz"); t.add(sys.argv[2], "demo-1.0.0/Cargo.lock"); t.close()' "$1" "$WORK/Cargo.lock"
}
lockfile "$WORK/workspace.lock" "demo::" "demo-core::" "serde:1.0.0:r:aa" "libc:0.2.0:r:bb"
package "$WORK/ok.crate" "demo:1.0.0::" "demo-core:1.0.0:r:cc" "serde:1.0.0:r:aa"
one "a packaged lock of the crate, a member from crates.io and a locked entry passes" 0 "" lock-subset "$WORK/ok.crate" "$WORK/workspace.lock" demo 1.0.0 demo demo-core
one "and the member it holds is named" 0 "demo-core" held "$WORK/ok.crate" demo 1.0.0 demo demo-core
package "$WORK/bumped.crate" "demo:1.0.0::" "serde:1.0.9:r:aa"
one "an entry at another version is refused" 1 "serde 1.0.9" lock-subset "$WORK/bumped.crate" "$WORK/workspace.lock" demo 1.0.0 demo demo-core
package "$WORK/new.crate" "demo:1.0.0::" "rand:0.8.0:r:dd"
one "an entry the workspace lock lacks is refused" 1 "rand 0.8.0" lock-subset "$WORK/new.crate" "$WORK/workspace.lock" demo 1.0.0 demo demo-core
package "$WORK/sum.crate" "demo:1.0.0::" "libc:0.2.0:r:ee"
one "a third-party entry with another checksum is refused" 1 "libc 0.2.0" lock-subset "$WORK/sum.crate" "$WORK/workspace.lock" demo 1.0.0 demo demo-core
package "$WORK/old.crate" "demo:1.0.0::" "demo-core:0.9.0:r:cc"
one "a member at another version is refused" 1 "demo-core 0.9.0" lock-subset "$WORK/old.crate" "$WORK/workspace.lock" demo 1.0.0 demo demo-core
package "$WORK/path.crate" "demo:1.0.0::" "demo-core:1.0.0::"
one "a member from another source is refused" 1 "a workspace crate at another version or from another source" lock-subset "$WORK/path.crate" "$WORK/workspace.lock" demo 1.0.0 demo demo-core
printf 'not a package\n' >"$WORK/garbage.crate"
one "a package that cannot be read is refused" 1 "the packaged lock cannot be read" lock-subset "$WORK/garbage.crate" "$WORK/workspace.lock" demo 1.0.0 demo
printf '%s\n' '{"workspace_members":["a 1","b 1","c 1"],"packages":[{"id":"a 1","name":"demo","version":"1.0.0","publish":null},{"id":"b 1","name":"demo-example","version":"1.0.0","publish":[]},{"id":"c 1","name":"demo-core","version":"1.0.0","publish":["crates-io"]},{"id":"d 1","name":"serde","version":"1.0.0","publish":null}]}' >"$WORK/metadata.json"
one "the published members are listed, an example with publish = false and a dependency are not" 0 "demo 1.0.0
demo-core 1.0.0" members "$WORK/metadata.json"
out="$(python3 -I -B "$SCRIPT_DIR/lib/publish_age.py" members "$WORK/metadata.json")"
if grep -qE 'demo-example|serde' <<<"$out"; then
  failed=$((failed + 1)); echo "FAIL: members lists a crate the workspace does not publish: $out" >&2
else passed=$((passed + 1)); fi

# ── The probe ─────────────────────────────────────────────────────
# A workspace of two crates at 1.0.0: demo-core, and demo, which depends on
# it. Packaged alone, demo reads demo-core from crates.io, so its packaged
# lock holds demo-core from the registry. The recorded cargo answers
# `cargo -V` as $PROBE_CARGO says, `cargo metadata` with the case's
# metadata, and `cargo package -p CRATE` as cargo 1.100 does: with the age
# in force (the probe's --config) and without the exemption, it refuses
# demo, naming demo-core as too new. PROBE_HONOURS changes that: `no-env`
# is a cargo that ignores the exemption, `no-age` one that ignores the age.
# PROBE_<crate> changes one crate's answer: `extra` packages a lock with an
# entry the workspace lock lacks, `fail` fails every package, `fail-without`
# fails only without the exemption, and `other-error` refuses without the
# exemption, but not as too new. Each call is recorded in $PROBE_LOG.
mkdir -p "$WORK/bin"
cat >"$WORK/bin/cargo" <<'CARGO'
#!/usr/bin/env bash
set -u
if [ "$*" = "-V" ]; then echo "${PROBE_CARGO:-cargo 1.100.0 (3acc79c0f 2026-10-27)}"; exit 0; fi
configs=""; crate=""; target=""; sub=""
while [ $# -gt 0 ]; do
  case "$1" in
    --config) configs="$configs $2"; shift ;;
    --manifest-path|--format-version) shift ;;
    -p) crate="$2"; shift ;;
    --target-dir) target="$2"; shift ;;
    package|metadata) sub="$1" ;;
    --locked|--no-verify|--no-deps) ;;
    *) echo "recorded cargo: $1 is not an argument the probe is known to pass" >&2; exit 2 ;;
  esac
  shift
done
age="${CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE-unset}"
echo "cargo $sub${crate:+ -p $crate} age=[$age] config=[${configs# }]" >>"$PROBE_LOG"
if [ "$sub" = metadata ]; then
  if [ "${PROBE_METADATA:-ok}" = fail ]; then echo "error: failed to load manifest for workspace member" >&2; exit 101; fi
  cat "$PROBE_WORK/metadata.json"; exit 0
fi
[ "$sub" = package ] || { echo "recorded cargo: no answer for $sub" >&2; exit 2; }
mode_var="PROBE_$(printf '%s' "$crate" | tr '-' '_')"; mode="${!mode_var:-}"
honours="${PROBE_HONOURS:-all}"
in_force=no
case "$configs" in *'registry.global-min-publish-age="520 weeks"'*) in_force=yes ;; esac
[ "$honours" = no-age ] && in_force=no
exempt=no
[ "$age" = allow ] && [ "$honours" != no-env ] && exempt=yes
case "$configs" in *'resolver.incompatible-publish-age="deny"'*) exempt=no ;; esac
if [ "$mode" = fail ]; then echo "error: failed to prepare local package for uploading" >&2; exit 101; fi
if [ "$exempt" = no ]; then
  case "$mode" in
    fail-without) echo "error: failed to get \`serde\` as a dependency of package \`$crate v1.0.0\`" >&2; exit 101 ;;
    other-error) echo "error: failed to select a version for the requirement \`demo-core = \"=1.0.0\"\`" >&2; exit 101 ;;
  esac
fi
entries="$crate:1.0.0::"
if [ "$crate" = demo ]; then
  if [ "$in_force" = yes ] && [ "$exempt" = no ]; then
    printf 'error: failed to prepare local package for uploading\n\nCaused by:\n  failed to select a version for the requirement `demo-core = "=1.0.0"`\n    version 1.0.0 is too new (published 16 minutes ago, minimum age 520 weeks)\n  location searched: crates.io index\n' >&2
    exit 101
  fi
  entries="$entries demo-core:1.0.0:r:cc"
fi
entries="$entries serde:1.0.0:r:aa"
[ "$mode" = extra ] && entries="$entries rand:0.8.0:r:dd"
mkdir -p "$target/package"
python3 -I -B - "$target/package/$crate-1.0.0.crate" "$crate" $entries <<'PY'
import io, sys, tarfile
out = ["version = 4"]
for entry in sys.argv[3:]:
    name, version, source, checksum = entry.split(":")
    out.append('\n[[package]]\nname = "%s"\nversion = "%s"' % (name, version))
    if source:
        out.append('source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%s"' % checksum)
data = ("\n".join(out) + "\n").encode()
with tarfile.open(sys.argv[1], "w:gz") as archive:
    info = tarfile.TarInfo("%s-1.0.0/Cargo.lock" % sys.argv[2])
    info.size = len(data)
    archive.addfile(info, io.BytesIO(data))
PY
echo "   Packaged $crate v1.0.0"
CARGO
chmod +x "$WORK/bin/cargo"

DEMO_METADATA='{"workspace_members":["c 1","d 1","e 1"],"packages":[{"id":"c 1","name":"demo-core","version":"1.0.0","publish":null},{"id":"d 1","name":"demo","version":"1.0.0","publish":null},{"id":"e 1","name":"demo-example","version":"1.0.0","publish":[]}]}'

# probe_repo [METADATA] [tag|untagged]: a throwaway repository with a copy of
# the check, a workspace lock, a release tag v1.0.0 and a commit after it,
# and the metadata the recorded cargo answers with.
probe_repo() {
  PROBE="$WORK/probe-$passed-$failed"
  rm -rf "$PROBE"
  mkdir -p "$PROBE/repo/scripts/lib" "$PROBE/work"
  cp "$CHECK" "$PROBE/repo/scripts/check-publish-age.sh"
  cp "$SCRIPT_DIR"/lib/*.py "$PROBE/repo/scripts/lib/"
  printf '[workspace]\nmembers = ["demo", "demo-core"]\n' >"$PROBE/repo/Cargo.toml"
  printf 'version = 4\n\n[[package]]\nname = "demo"\nversion = "1.0.0"\n\n[[package]]\nname = "demo-core"\nversion = "1.0.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "%s"\nchecksum = "aa"\n' "$REG" >"$PROBE/repo/Cargo.lock"
  printf '%s\n' "${1:-$DEMO_METADATA}" >"$PROBE/work/metadata.json"
  git init -q -b main "$PROBE/repo"
  git -C "$PROBE/repo" config user.name cases
  git -C "$PROBE/repo" config user.email cases@example.org
  git -C "$PROBE/repo" config commit.gpgsign false
  git -C "$PROBE/repo" config tag.gpgsign false
  git -C "$PROBE/repo" add -A
  git -C "$PROBE/repo" commit -q -m "release"
  if [ "${2:-tag}" = tag ]; then git -C "$PROBE/repo" tag v1.0.0; fi
  git -C "$PROBE/repo" commit -q --allow-empty -m "after the release"
  unset PROBE_CARGO PROBE_HONOURS PROBE_METADATA PROBE_demo PROBE_demo_core PROBE_TAG
}

# shadow_tag: a local branch named v1.0.0 on a commit after the release
# whose Cargo.lock lacks serde, which the release's lock holds. Packaged from
# that commit, every crate's lock takes serde from outside the lock it is
# judged against, so the probe of the wrong commit is refused.
shadow_tag() {
  local lock tree commit
  printf 'version = 4\n\n[[package]]\nname = "demo"\nversion = "1.0.0"\n\n[[package]]\nname = "demo-core"\nversion = "1.0.0"\n' >"$PROBE/lock"
  lock="$(git -C "$PROBE/repo" hash-object -w "$PROBE/lock")"
  git -C "$PROBE/repo" ls-tree HEAD >"$PROBE/tree"
  awk -v lock="$lock" -F '\t' '$2 == "Cargo.lock" { $0 = "100644 blob " lock "\tCargo.lock" } { print }' "$PROBE/tree" >"$PROBE/tree.new"
  tree="$(git -C "$PROBE/repo" mktree <"$PROBE/tree.new")"
  commit="$(git -C "$PROBE/repo" commit-tree "$tree" -p HEAD -m "a branch named like the release tag")"
  git -C "$PROBE/repo" update-ref refs/heads/v1.0.0 "$commit"
}

# probe NAME EXIT FRAGMENT [UNWANTED]: run the copy in full, the recorded
# cargo first on the path.
probe() {
  local out status
  out="$(cd "$PROBE/repo" && PATH="$WORK/bin:$PATH" PROBE_LOG="$PROBE/cargo.log" PROBE_WORK="$PROBE/work" \
    CARGO_TARGET_DIR="$PROBE/target" ./scripts/check-publish-age.sh ${PROBE_TAG:+--tag "$PROBE_TAG"} 2>"$WORK/stderr")"; status=$?
  judge "$1" "$2" "$3" "$status" "$out" "${4:-}"
}

# called NAME FRAGMENT [COUNT]: the recorded cargo was called so (COUNT times).
called() {
  local count
  count=0
  [ ! -f "$PROBE/cargo.log" ] || count=$(grep -cF -- "$2" "$PROBE/cargo.log")
  if { [ $# -eq 3 ] && [ "$count" -eq "$3" ]; } || { [ $# -eq 2 ] && [ "$count" -gt 0 ]; }; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $1: '$2' called $count time(s)${3:+, wanted $3}:" >&2
    [ ! -f "$PROBE/cargo.log" ] || sed 's/^/    /' "$PROBE/cargo.log" >&2
  fi
}

AGE="registry.global-min-publish-age=\"520 weeks\""
DENY="resolver.incompatible-publish-age=\"deny\""
: >"$WORK/stderr"
probe_repo
probe "a crate refused as too new without the exemption and packaged with it passes" 0 \
  "OK: 1 of 2 crates of v1.0.0 are refused as too new without the exemption and package with it"
called "each crate is packaged with the exemption and the age the probe sets" "age=[allow] config=[$AGE]" 2
called "and again without the exemption, denied" "age=[unset] config=[$AGE $DENY]" 2
called "the crate the workspace does not publish is not packaged" "demo-example" 0
probe_repo; export PROBE_HONOURS=no-env
probe "a cargo that no longer honours the exemption is refused" 1 \
  "REFUSED: demo: cargo did not package it with the exemption: "
probe_repo; export PROBE_HONOURS=no-env
probe "and the refusal is counted" 1 "ERROR: the publish-age probe refused 1 crate(s) of v1.0.0."
probe_repo; export PROBE_HONOURS=no-age
probe "a cargo that no longer reads the age is refused" 1 \
  "REFUSED: demo: cargo packaged it without the exemption although its lock holds demo-core, which the age refuses"
probe_repo; export PROBE_demo=extra
probe "a lock packaged with the exemption that takes more than the release's lock is refused" 1 \
  "REFUSED: demo: the lock packaged with the exemption took what the release's lock does not hold:"
probe_repo; export PROBE_demo=extra
probe "and the entry is named" 1 "rand 0.8.0 from registry+https://github.com/rust-lang/crates.io-index: not an entry of the workspace's Cargo.lock"
probe_repo; export PROBE_demo_core=fail-without
probe "a crate with no workspace crate in its lock refused without the exemption is refused" 1 \
  "REFUSED: demo-core: cargo refused it without the exemption, and its lock holds no workspace crate"
probe_repo; export PROBE_demo=other-error
probe "a crate refused without the exemption, but not as too new, is refused" 1 \
  "REFUSED: demo: cargo refused it without the exemption, but not as too new"
probe_repo; export PROBE_demo_core=fail
probe "a crate cargo cannot package at all is refused" 1 "REFUSED: demo-core: cargo did not package it with the exemption"
probe_repo '{"workspace_members":["c 1"],"packages":[{"id":"c 1","name":"demo-core","version":"1.0.0","publish":null}]}'
probe "a release in which no crate reads a workspace crate shows nothing and is refused" 1 \
  "REFUSED: the probe met no crate packaged against a workspace crate, so it showed nothing."
probe_repo '{"workspace_members":["e 1"],"packages":[{"id":"e 1","name":"demo-example","version":"1.0.0","publish":[]}]}'
probe "a release that publishes no crate is refused" 1 "REFUSED: v1.0.0 publishes no crate, so the probe packaged nothing."
probe_repo; export PROBE_METADATA=fail
probe "metadata cargo cannot read is refused" 1 "REFUSED: cargo metadata of v1.0.0 failed: error: failed to load manifest"
probe_repo; export PROBE_CARGO="cargo 1.99.0 (cc8f8b5b3 2026-09-15)"
probe "a cargo before 1.100 is refused before it packages" 1 "REFUSED: the probe needs cargo 1.100 or later, which reads a minimum publish age; this is cargo 1.99.0"
called "nothing is packaged" "cargo package" 0
probe_repo "" untagged
probe "a repository with no release tag below HEAD is refused" 1 "REFUSED: no release tag v* is an ancestor of HEAD"
# The release is read by the tag's full name: `git clone --branch v1.0.0`
# takes a local branch of that name before the tag.
probe_repo; shadow_tag
probe "a local branch named like the release tag does not stand for the release" 0 \
  "OK: 1 of 2 crates of v1.0.0 are refused as too new without the exemption and package with it"
probe_repo; shadow_tag; export PROBE_TAG=v1.0.0
probe "nor does it when the tag is named" 0 \
  "OK: 1 of 2 crates of v1.0.0 are refused as too new without the exemption and package with it"
probe_repo; export PROBE_TAG=main
probe "a --tag that names a branch, not a tag, is refused" 1 "REFUSED: no tag main in this repository"
called "and nothing is packaged" "cargo package" 0
probe_repo; export PROBE_TAG="v1.0.0~1"
probe "a --tag with revision syntax is refused, not read as another commit" 1 "REFUSED: no tag v1.0.0~1 in this repository"

echo "check-publish-age crafted cases: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
