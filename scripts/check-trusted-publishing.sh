#!/usr/bin/env bash
# axess: every crate the release publishes trusts only the release job on
# crates.io.
#
# The publish job of .github/workflows/release.yml publishes by crates.io
# trusted publishing. crates.io issues its token only for crates whose
# settings name this repository, release.yml and the crates-io environment,
# and the exchange names no crate, so a crate left out stops the release at
# its own upload. At 0.20.0 no crate had the entry at first, and one crate was
# missed after that; the publish stopped part-way twice. The publish job now
# asks crates.io before its first upload, but only the maintainer can read the
# settings themselves: this check lists, for every crate the workspace
# publishes, whether crates.io holds exactly the entry settings step 5 of
# docs/project/publishing.md describes, and refuses by crate name a crate
# that lacks it, holds another entry, is not on crates.io, or still accepts
# API tokens. scripts/lib/trusted_publishing.py has the rule and how it is
# read.
#
# The entries are readable only with a crates.io API token of an owner of
# the crates. Its endpoint scope is trusted-publishing alone: no narrower
# endpoint scope reads the entries, and that one can also add and remove
# them, so within its crates the token is as strong as one that publishes.
# Its crate scopes name the crates the workspace publishes, which both list
# endpoints honour, so it reaches no other crate of the account. It is read
# from CRATES_IO_TRUSTED_PUBLISHING_TOKEN and from nowhere else, never echoed
# or written, and sent only to the two list endpoints. Create it expiring
# the next day, read it without echo, and revoke it after the release:
#
#   read -rs CRATES_IO_TRUSTED_PUBLISHING_TOKEN && export CRATES_IO_TRUSTED_PUBLISHING_TOKEN
#   ./scripts/check-trusted-publishing.sh
#   unset CRATES_IO_TRUSTED_PUBLISHING_TOKEN
#
# It is not a CI job and not a step of the release preflight: CI would have
# to store the token, and a contributor owns no crate. Its crafted cases
# (scripts/check-trusted-publishing-tests.sh) run offline against a server on
# this host, in CI and in the preflight.
#
# Usage: ./scripts/check-trusted-publishing.sh [--root DIR] [--api URL] [--github URL] [--pace SECONDS]
#   --root DIR      the repository to read (default: this checkout)
#   --api URL       crates.io (default https://crates.io); only that, or
#                   http://127.0.0.1:PORT for the crafted cases
#   --github URL    GitHub's API (default https://api.github.com); the same rule
#   --pace SECONDS  the wait between crates.io requests (default 1, as its
#                   data access policy asks)
#
# Exit 0 when every crate is as settings step 5 says, 1 with every refusal by
# crate, 2 for a usage error, an address outside the rule, a repository not
# on GitHub, or no token.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -I -B "$SCRIPT_DIR/lib/trusted_publishing.py" "$@"
