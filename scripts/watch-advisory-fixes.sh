#!/usr/bin/env bash
# axess: has an upstream moved to the release that fixes an accepted advisory?
#
# .cargo/audit.toml and deny.toml accept an advisory because a crate axess
# depends on still requires the affected release line. The fixed release
# exists; what axess waits for is the dependent's next release. The other
# accepted advisory, RUSTSEC-2026-0543, says chrono is unmaintained: no
# chrono release fixes it, so its watches wait for each dependent's release
# that no longer depends on chrono. One watch more is for the pre-release
# the lockfiles hold, whose fixed release is not out.
#
#   openidconnect-rsa            RUSTSEC-2023-0071: openidconnect requires
#                                rsa 0.9, with which it verifies an identity
#                                provider's signatures; the fix is rsa
#                                0.10.0.
#   crypto-glue-kbkdf            No advisory: crypto-glue (under
#                                webauthn-rs) requires a kbkdf 0.1.0
#                                pre-release, the one the lockfiles may
#                                hold. Its fixed release, kbkdf 0.1.0, is
#                                not published yet, so this watch also reads
#                                kbkdf's newest stable release and waits
#                                while it is older.
#   cedar-policy-core-chrono     RUSTSEC-2026-0543: cedar-policy-core,
#   oauth2-chrono                oauth2 and openidconnect require chrono,
#   openidconnect-chrono         which no release fixes. Each watch is a
#                                hit when its dependent's newest stable
#                                release no longer depends on chrono, and
#                                waiting while any requirement on it is
#                                left.
#
# For the watch named, this reads crates.io for the dependent's newest stable
# release and its requirement on the pinned crate, and reports `hit=true`
# when that requirement admits the fixed release (or the dependency is gone)
# and `hit=false` while it stays below it. Both go to stdout and to the step
# outputs ($GITHUB_OUTPUT, or the file `--output` names) as `hit` and
# `summary`.
# With `--all` it runs every watch and writes one output, `hits`: a JSON list
# of `{"watch", "kind", "summary"}` for each watch that is a hit, where kind
# is `advisory`, `dropped` for the chrono watches, or `pre-release` for the
# kbkdf watch. An advisory's hit means the bump can be made and the ignore
# dropped, a dropped dependency's that the dependent can be bumped and taken
# off the advisory's `allow` list, a pre-release's that the lockfiles can
# move to the release; the weekly `advisory-fix-watch` workflow opens an
# issue that says which.
#
# It FAILS (exit 1) on a failed request, an answer without what it reads or
# a requirement it cannot read, so a broken query is a red run and never a
# silent "no change"; under `--all`, after the hits of the other watches are
# written, whatever the failure of the one watch was. It needs python3 and
# nothing else.
#
# Usage: scripts/watch-advisory-fixes.sh NAME|--all [--answers DIR] [--output FILE]
#   --answers DIR  read the answers recorded under DIR instead of crates.io
#                  (DIR/crates/CRATE.json and
#                  DIR/crates/CRATE/VERSION/dependencies.json), as
#                  scripts/watch-advisory-fixes-tests.sh does
#   --output FILE  append the step outputs to FILE instead of $GITHUB_OUTPUT

set -euo pipefail

AXESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 -I -B "$AXESS_DIR/scripts/lib/upstream_watch.py" "$@"
