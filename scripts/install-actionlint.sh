#!/usr/bin/env bash
# axess: install the pinned actionlint release binary.
#
# The one place the actionlint version is pinned. The Hardening workflow's
# "actionlint" job runs this, and scripts/install-shellcheck.sh before it:
# actionlint reads every workflow (its syntax, its expressions and their
# types, the needs between jobs, the inputs of the actions it knows) and
# hands each `run:` script to the ShellCheck it finds on the path, so the
# job runs the ShellCheck the repository pins.
#
# The archive is checked against the SHA-256 pinned below before anything is
# extracted, so a release asset replaced after the version was pinned stops
# here instead of running. To move the version: change it, download the new
# archive and the release's `actionlint_<version>_checksums.txt`, and pin the
# digest only when the line of the checksums file and `sha256sum` of the
# file agree.
#
# Linux x86_64 only (the GitHub runners); locally, install the same version
# from the release page or a package manager that ships it.
#
# Usage: ./scripts/install-actionlint.sh [BIN_DIR]   (default: ~/.cargo/bin,
#        which is on the runners' PATH)

set -euo pipefail

ACTIONLINT_VERSION=1.7.12

# SHA-256 of actionlint_<ACTIONLINT_VERSION>_linux_amd64.tar.gz: the line of
# the release's checksums file and the SHA-256 of a separate download of the
# file agreed.
ACTIONLINT_SHA256=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8

BIN_DIR="${1:-$HOME/.cargo/bin}"
mkdir -p "$BIN_DIR"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Download, check (with -e set, a mismatch stops the script here, before
# anything is extracted), then extract and install the one binary. Written
# out in this order so that scripts/check-workflow-pins.sh reads the check
# beside the download.
curl -fsSL -o "$WORK/actionlint.tar.gz" \
  "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz"
echo "$ACTIONLINT_SHA256  $WORK/actionlint.tar.gz" | sha256sum --check --strict -
tar -xz -C "$BIN_DIR" -f "$WORK/actionlint.tar.gz" actionlint
chmod +x "$BIN_DIR/actionlint"

echo "Installed actionlint ${ACTIONLINT_VERSION} into ${BIN_DIR}."
