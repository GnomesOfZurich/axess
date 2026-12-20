#!/usr/bin/env bash
# axess: install the pinned PyYAML source, the reference YAML parser the
# workflow reader is compared with.
#
# The one place the PyYAML version is pinned. The Hardening workflow's
# supply-chain job runs this before scripts/lib/workflow_yaml_differential_tests.py,
# which it then points at the directory this fills (`--pyyaml DIR`): the
# comparison reads with the same PyYAML on every runner image, whatever
# Python packages the image carries.
#
# Only the pure-Python parser is taken, from the source archive: no build,
# no compiled extension and no package installer, so the files that run
# are the files the digest below covers. The archive is checked against
# that SHA-256 before anything is extracted, so an archive replaced after
# the version was pinned stops here instead of running. To move the
# version: change it, download the new source archive, and pin the digest
# only when the SHA-256 PyPI lists for the file and `sha256sum` of the
# file agree.
#
# Usage: ./scripts/install-pyyaml.sh DIR   (DIR/yaml is the package)

set -euo pipefail

PYYAML_VERSION=6.0.4

# SHA-256 of pyyaml-<PYYAML_VERSION>.tar.gz: the digest PyPI lists for the
# file and the SHA-256 of a separate download of it agreed.
PYYAML_SHA256=e24bf71af8a432d7808fabff134d38dfe16d3cbb41f2873bb4b1e42422de0a1a

if [[ $# -ne 1 ]]; then
  echo "usage: $0 DIR" >&2
  exit 2
fi
DIR="$1"
mkdir -p "$DIR"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Download, check (with -e set, a mismatch stops the script here, before
# anything is extracted), then extract the one package directory. Written
# out in this order so that scripts/check-workflow-pins.sh reads the check
# beside the download.
curl -fsSL -o "$WORK/pyyaml.tar.gz" \
  "https://files.pythonhosted.org/packages/source/p/pyyaml/pyyaml-${PYYAML_VERSION}.tar.gz"
echo "$PYYAML_SHA256  $WORK/pyyaml.tar.gz" | sha256sum --check --strict -
tar -xz -C "$DIR" --strip-components=2 -f "$WORK/pyyaml.tar.gz" "pyyaml-${PYYAML_VERSION}/lib/yaml"

echo "Installed the PyYAML ${PYYAML_VERSION} parser into ${DIR}/yaml."
