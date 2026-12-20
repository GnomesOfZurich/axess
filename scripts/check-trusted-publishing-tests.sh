#!/usr/bin/env bash
# axess: crafted cases for scripts/check-trusted-publishing.sh.
#
# A fixture repository (a workspace of three published crates and an example
# that is not, a release workflow whose publish job names them) and a server
# on 127.0.0.1 that answers as crates.io and GitHub would, from files: each
# path answers the JSON of `<path>.json` with the status of `<path>.status`
# (200 when there is none), or a redirect to a second server when
# `<path>.redirect` exists. Both servers log every request: its path and
# query, its user agent, and whether it carried the case's token, never the
# token itself. Each case sets the answers it is about and asserts the exit
# status, a fragment of the output and that the token was printed nowhere.
# Nothing here reaches the network.
#
# Usage: ./scripts/check-trusted-publishing-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$SCRIPT_DIR/check-trusted-publishing.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-trusted-publishing.XXXXXX")"
servers=()
cleanup() {
  local pid
  for pid in "${servers[@]}"; do kill "$pid" 2>/dev/null; done
  rm -rf "$WORK"
}
trap cleanup EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"

passed=0
failed=0
TOKEN='cio-sentinel-token-7f3a'
CRATES="demo-leaf demo-core demo"
REPO="$WORK/repo"

# serve DIR LOG PORTFILE OTHER: a server on 127.0.0.1 answering from DIR,
# redirecting to the port in OTHER when a path has a .redirect file.
serve() {
  python3 -I -B - "$@" "$TOKEN" <<'PY' &
import http.server, os, socketserver, sys, urllib.parse
root, log, portfile, other, token = sys.argv[1:6]

class Answer(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parts.query)
        key = parts.path.strip("/")
        if "crate" in query:
            key = key + "/" + query["crate"][0]
        auth = self.headers.get("Authorization")
        seen = "none" if auth is None else ("token" if auth == "Bearer " + token else "other")
        with open(log, "a") as out:
            out.write("GET %s ua=[%s] auth=%s\n" % (self.path, self.headers.get("User-Agent", ""), seen))
        base = os.path.join(root, key)
        if os.path.exists(base + ".redirect"):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%s/%s" % (open(other).read().strip(), parts.path.strip("/")))
            self.end_headers()
            return
        status = int(open(base + ".status").read()) if os.path.exists(base + ".status") else 200
        body = open(base + ".json", "rb").read() if os.path.exists(base + ".json") else b'{"errors":[{"detail":"Not Found"}]}'
        if not os.path.exists(base + ".json") and not os.path.exists(base + ".status"):
            status = 404
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

class Server(http.server.HTTPServer):
    # HTTPServer names itself by a reverse lookup of its address, which can
    # wait on a resolver; the cases need no name.
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", self.server_address[1]

server = Server(("127.0.0.1", 0), Answer)
open(portfile + ".tmp", "w").write(str(server.server_address[1]))
os.rename(portfile + ".tmp", portfile)
server.serve_forever()
PY
  servers+=("$!")
  # Stopped by the trap, without the shell's notice of a job it ended.
  disown "$!"
}
mkdir -p "$WORK/api" "$WORK/elsewhere"
serve "$WORK/api" "$WORK/api.log" "$WORK/api.port" "$WORK/elsewhere.port"
serve "$WORK/elsewhere" "$WORK/elsewhere.log" "$WORK/elsewhere.port" "$WORK/api.port"
for _ in $(seq 1 100); do [ -s "$WORK/api.port" ] && [ -s "$WORK/elsewhere.port" ] && break; sleep 0.1; done
if [ ! -s "$WORK/api.port" ] || [ ! -s "$WORK/elsewhere.port" ]; then
  echo "FAIL: the fixture servers did not start" >&2
  exit 1
fi
API="http://127.0.0.1:$(cat "$WORK/api.port")"

# The fixture repository, as settings step 5 leaves it.
repo() {
  rm -rf "$REPO"
  mkdir -p "$REPO/.github/workflows"
  printf '[workspace]\nmembers = ["demo-leaf", "demo-core", "demo", "examples/*"]\n\n[workspace.package]\nversion = "1.0.0"\nrepository = "%s"\n' \
    "${1:-https://github.com/example-org/demo}" >"$REPO/Cargo.toml"
  local c
  for c in $CRATES; do mkdir -p "$REPO/$c"; printf '[package]\nname = "%s"\nversion = "1.0.0"\n' "$c" >"$REPO/$c/Cargo.toml"; done
  mkdir -p "$REPO/examples/site"
  printf '[package]\nname = "demo-example-site"\nversion = "1.0.0"\npublish = false\n' >"$REPO/examples/site/Cargo.toml"
  workflow "${2:-$CRATES}" "${3-    environment:\n      name: crates-io\n}"
}
workflow() {
  printf 'name: Release\non: push\njobs:\n  publish:\n    runs-on: ubuntu-latest\n%b    permissions:\n      id-token: write\n    steps:\n      - name: Publish crates by trusted publishing\n        run: |\n          crates="%s"\n          for c in $crates; do echo "$c"; done\n' \
    "$2" "$1" >"$REPO/.github/workflows/release.yml"
}

# entry CRATE [FIELD=VALUE...]: a GitHub entry as settings step 5 makes it.
entry() {
  python3 -I -B - "$@" <<'PY'
import json, sys
e = {"id": 1, "crate": sys.argv[1], "repository_owner": "example-org", "repository_owner_id": 4242,
     "repository_name": "demo", "workflow_filename": "release.yml", "environment": "crates-io",
     "created_at": "2026-11-21T10:00:00Z"}
for pair in sys.argv[2:]:
    k, v = pair.split("=", 1)
    e[k] = None if v == "null" else (int(v) if v.isdigit() else v)
print(json.dumps(e))
PY
}
# answer PATH STATUS JSON: what the server answers at PATH.
answer() {
  mkdir -p "$(dirname "$WORK/api/$1")"
  printf '%s' "$3" >"$WORK/api/$1.json"
  printf '%s' "$2" >"$WORK/api/$1.status"
}
# list CRATE ENTRY...: the GitHub entries of a crate.
list() {
  local crate="$1" joined
  shift
  joined="$(IFS=,; printf '%s' "$*")"
  answer "api/v1/trusted_publishing/github_configs/$crate" 200 "{\"github_configs\":[$joined],\"meta\":{\"total\":$#,\"next_page\":null}}"
}
# reset: every answer as settings step 5 leaves them.
reset() {
  rm -rf "${WORK:?}/api"/* "${WORK:?}/elsewhere"/*
  : >"$WORK/api.log"; : >"$WORK/elsewhere.log"
  repo
  answer users/example-org 200 '{"login":"example-org","id":4242,"type":"Organization"}'
  local c
  for c in $CRATES; do
    answer "api/v1/crates/$c" 200 "{\"crate\":{\"name\":\"$c\",\"trustpub_only\":true}}"
    list "$c" "$(entry "$c")"
    answer "api/v1/trusted_publishing/gitlab_configs/$c" 200 '{"gitlab_configs":[],"meta":{"total":0,"next_page":null}}'
  done
}

# tp NAME EXIT FRAGMENT [ARG...]: run the check on the fixture with the token.
tp() {
  local name="$1" want="$2" fragment="$3" out status
  shift 3
  out="$(CRATES_IO_TRUSTED_PUBLISHING_TOKEN="$TOKEN" "$CHECK" --root "$REPO" --api "$API" --github "$API" --pace 0 "$@" 2>"$WORK/stderr")"
  status=$?
  judge "$name" "$want" "$fragment" "$status" "$out" "$TOKEN"
}
# requests NAME FRAGMENT COUNT [LOG]: the server logged FRAGMENT COUNT times.
requests() {
  local count
  count=$(grep -cF -- "$2" "${4:-$WORK/api.log}")
  if [ "$count" -eq "$3" ]; then passed=$((passed + 1)); else
    failed=$((failed + 1)); echo "FAIL: $1: '$2' logged $count time(s), wanted $3:" >&2; sed 's/^/    /' "${4:-$WORK/api.log}" >&2
  fi
}

# ── Passing ───────────────────────────────────────────────────────
reset
tp "every crate as settings step 5 leaves it passes" 0 \
  "OK: every crate the release publishes (3) trusts only the release job in the crates-io environment, and refuses API tokens."
requests "the token goes with each trusted-publishing read" "trusted_publishing" 6
requests "and with nothing else" "auth=token" 6
requests "the crate reads carry none" "GET /api/v1/crates/demo-core ua=[axess scripts/check-trusted-publishing.sh (https://github.com/example-org/demo)] auth=none" 1
requests "nor does GitHub's" "GET /users/example-org ua=[axess scripts/check-trusted-publishing.sh (https://github.com/example-org/demo)] auth=none" 1
requests "every request says who asks" "ua=[axess scripts/check-trusted-publishing.sh (https://github.com/example-org/demo)]" 10
requests "the entries are asked by crate, a page of a hundred" "GET /api/v1/trusted_publishing/github_configs?crate=demo&per_page=100" 1
reset; list demo "$(entry demo environment=Crates-IO)"
tp "an environment that differs only in case passes" 0 "OK: every crate"
reset; list demo "$(entry demo repository_owner=Example-Org repository_name=DEMO)"
tp "an owner and name that differ only in case pass" 0 "OK: every crate"

# ── Refusing ──────────────────────────────────────────────────────
reset; list demo-core
tp "a crate with no entry is refused by name" 1 "REFUSED  demo-core  no trusted publisher names example-org/demo, release.yml and the crates-io environment"
out="$(CRATES_IO_TRUSTED_PUBLISHING_TOKEN="$TOKEN" "$CHECK" --root "$REPO" --api "$API" --github "$API" --pace 0 2>/dev/null)"
if grep -qF "OK       demo-leaf" <<<"$out" && grep -qF "OK       demo " <<<"$out"; then passed=$((passed + 1)); else
  failed=$((failed + 1)); echo "FAIL: the other crates are still judged and listed: $out" >&2; fi
reset; list demo "$(entry demo environment=null)"
tp "an entry with no environment is refused" 1 "a publisher with no environment"
reset; list demo "$(entry demo environment=release)"
tp "another environment is refused" 1 "no publisher names release.yml and the crates-io environment exactly"
reset; list demo "$(entry demo workflow_filename=Release.yml)"
tp "a workflow name in another case is refused" 1 "no publisher names release.yml and the crates-io environment exactly"
reset; list demo "$(entry demo)" "$(entry demo workflow_filename=ci.yml id=2)"
tp "a second publisher is refused" 1 "a second publisher (example-org/demo ci.yml, environment crates-io)"
reset; answer api/v1/trusted_publishing/gitlab_configs/demo 200 '{"gitlab_configs":[{"namespace":"else","project":"demo"}],"meta":{"total":1,"next_page":null}}'
tp "a GitLab publisher is refused" 1 "a GitLab publisher (else/demo)"
reset; list demo "$(entry demo repository_owner_id=99)"
tp "an owner id other than GitHub's is refused" 1 "a publisher whose owner id is 99, where GitHub gives 4242"
reset; list demo "$(entry demo repository_owner=someone-else)"
tp "a publisher of another repository is refused" 1 "a publisher of another repository (someone-else/demo"
reset; answer api/v1/crates/demo 200 '{"crate":{"name":"demo","trustpub_only":false}}'
tp "a crate that still takes API tokens is refused" 1 "a crates.io API token can still publish a version"
reset; rm "$WORK/api/api/v1/crates/demo.json" "$WORK/api/api/v1/crates/demo.status"
tp "a crate not on crates.io is refused" 1 "REFUSED  demo  not on crates.io"
reset; answer api/v1/trusted_publishing/github_configs/demo 403 '{"errors":[{"detail":"this token does not have the required permissions to perform this action"}]}'
tp "a token without the scope is refused, with the scope it needs" 1 "(the token needs the trusted-publishing scope and this crate in its crate scopes)"
reset; answer api/v1/trusted_publishing/github_configs/demo 400 '{"errors":[{"detail":"You are not an owner of this crate"}]}'
tp "an account that does not own the crate is refused" 1 "You are not an owner of this crate (the token's account must be an owner of this crate)"
reset; answer api/v1/trusted_publishing/github_configs/demo 200 "{\"github_configs\":[$(entry demo)],\"meta\":{\"total\":101,\"next_page\":\"?seek=abc\"}}"
tp "a list over more than one page is refused" 1 "over more than one page"
reset
out="$(CRATES_IO_TRUSTED_PUBLISHING_TOKEN="$TOKEN" "$CHECK" --root "$REPO" --api http://127.0.0.1:9 --github "$API" --pace 0 2>"$WORK/stderr")"; status=$?
judge "crates.io out of reach is refused, never passed" 1 "cannot be reached" "$status" "$out" "$TOKEN"
reset; answer users/example-org 200 '{"login":"example-org","id":"4242"}'
tp "a GitHub answer without an integer id is refused" 1 "GitHub did not give the id of example-org"
reset; answer users/example-org 500 '<html>'
tp "a GitHub answer that cannot be read is refused" 1 "GitHub did not give the id of example-org (status 500)"
reset; touch "$WORK/api/api/v1/trusted_publishing/github_configs/demo.redirect"
tp "a redirect is refused" 1 "a redirect, which this check does not follow"
requests "and the server it points at was asked nothing" "GET" 0 "$WORK/elsewhere.log"
reset; answer api/v1/trusted_publishing/github_configs/demo 500 '{"errors":[{"detail":"no\n::add-mask::x\u001b[31m"}]}'
tp "a reason is printed as one line of printable text" 1 "status 500): no ::add-mask::x [31m"
reset; answer api/v1/trusted_publishing/github_configs/demo 500 "{\"errors\":[{\"detail\":\"echo $TOKEN back\"}]}"
tp "an answer that echoes the token does not print it" 1 "echo [token] back"
reset; repo "" "demo-leaf demo-core demo demo-extra"
tp "release.yml publishing a crate the workspace does not is refused" 1 "release.yml publishes demo-extra, which the workspace does not"
reset; repo "" "demo-leaf demo"
tp "release.yml leaving out a crate the workspace publishes is refused" 1 "release.yml leaves out demo-core, which the workspace publishes"
reset; repo "" "$CRATES" ""
tp "a publish job with no environment is refused" 1 "runs in no environment"
reset; repo "https://gitlab.com/example-org/demo"
tp "a repository not on GitHub is a usage error" 2 "not a GitHub repository address"
reset
tp "crates.io at another address is a usage error" 2 "--api must be https://crates.io or http://127.0.0.1:PORT" --api https://example.org
reset
out="$(CRATES_IO_TRUSTED_PUBLISHING_TOKEN="$TOKEN" "$CHECK" --root "$REPO" --api http://10.0.0.1:1 2>"$WORK/stderr")"; status=$?
judge "an address on another host is a usage error" 2 "--api must be" "$status" "$out" "$TOKEN"
for value in unset empty; do
  reset
  if [ "$value" = unset ]; then
    out="$(env -u CRATES_IO_TRUSTED_PUBLISHING_TOKEN "$CHECK" --root "$REPO" --api "$API" --github "$API" 2>"$WORK/stderr")"; status=$?
  else
    out="$(CRATES_IO_TRUSTED_PUBLISHING_TOKEN='' "$CHECK" --root "$REPO" --api "$API" --github "$API" 2>"$WORK/stderr")"; status=$?
  fi
  judge "the token $value is a usage error that says how to make one" 2 "with the trusted-publishing scope alone" "$status" "$out"
  requests "and nothing is asked ($value)" "GET" 0
done
out="$(CRATES_IO_TRUSTED_PUBLISHING_TOKEN="$TOKEN" "$CHECK" --bogus 2>"$WORK/stderr")"; status=$?
judge "an unknown argument is a usage error" 2 "unknown or incomplete argument" "$status" "$out" "$TOKEN"

echo "check-trusted-publishing crafted cases: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
