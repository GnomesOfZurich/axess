"""Whether every crate the release publishes trusts only the release job on
crates.io: what scripts/check-trusted-publishing.sh runs.

From the repository it reads the crates the workspace publishes (members of
Cargo.toml whose `publish` is neither false nor empty), which must be the
crates the publish job of .github/workflows/release.yml publishes (its
`crates="..."` line), the repository's owner and name
([workspace.package].repository, a GitHub address), the workflow file's name
and the publish job's environment. GitHub's users API gives the owner's
numeric id, which crates.io records with each entry and compares with the
job's token.

From crates.io it reads, per crate and a request a second (its data access
policy): the crate itself, without a token (`trustpub_only`, and whether the
crate is there at all), and its GitHub and GitLab trusted-publishing entries,
with the maintainer's token (GET /api/v1/trusted_publishing/github_configs and
gitlab_configs, by crate, which need a token with the trusted-publishing
scope from an owner of the crate). The rule a crate must meet mirrors
crates.io's token exchange: exactly one GitHub entry and no GitLab entry; its
owner and name equal this repository's, ignoring case; its owner id equal to
GitHub's; its workflow file `release.yml` exactly; its environment set and
equal to the job's, ignoring case (an entry without one is matched by any job
of the workflow, so the environment's approval would not gate it); and the
crate refuses API tokens (`trustpub_only`). Every crate is judged before the
verdict, and each refusal names its crate.

The token comes from CRATES_IO_TRUSTED_PUBLISHING_TOKEN only. It is sent to
the two list endpoints alone, as a header that is not carried across a
redirect, and every redirect is refused. Nothing printed holds it: every text
taken from an answer is cut to one printable line with the token's value
replaced.

Exit 0 when every crate is as the rule says, 1 with every refusal, 2 for a
usage error, an address outside the rule, a repository not on GitHub, or no
token.
"""

import glob
import json
import os
import re
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import workflow_yaml as yaml  # noqa: E402

TOKEN_VARIABLE = "CRATES_IO_TRUSTED_PUBLISHING_TOKEN"
CRATES_IO = "https://crates.io"
GITHUB = "https://api.github.com"
LOOPBACK = re.compile(r"http://127\.0\.0\.1:[0-9]{1,5}")
WORKFLOW = ".github/workflows/release.yml"
SECRET = []


class Refused(Exception):
    pass


class Usage(Exception):
    pass


def printable(text, limit=300):
    """One line of printable ASCII, cut at `limit`, with the token's value
    replaced should an answer ever hold it."""
    text = str(text)
    for secret in SECRET:
        text = text.replace(secret, "[token]")
    return re.sub(r"[^\x20-\x7e]", " ", text)[:limit]


# The repository.

def published(root):
    """The crates the workspace publishes, by name."""
    try:
        manifest = tomllib.load(open(os.path.join(root, "Cargo.toml"), "rb"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise Refused("Cargo.toml cannot be read: %s" % printable(error))
    workspace = manifest.get("workspace", {})
    default = workspace.get("package", {}).get("publish")
    names = []
    for pattern in workspace.get("members", []):
        for member in sorted(glob.glob(os.path.join(root, pattern))):
            path = os.path.join(member, "Cargo.toml")
            if not os.path.isfile(path):
                continue
            package = tomllib.load(open(path, "rb")).get("package", {})
            publish = package.get("publish")
            if isinstance(publish, dict) and publish.get("workspace"):
                publish = default
            if publish is False or publish == []:
                continue
            names.append(package.get("name"))
    return names, workspace.get("package", {}).get("repository")


def release_job(root):
    """(the crates the publish step publishes, the job's environment)."""
    try:
        doc = yaml.read(open(os.path.join(root, WORKFLOW), encoding="utf-8").read())
    except (OSError, yaml.Refusal) as error:
        raise Refused("%s cannot be read: %s" % (WORKFLOW, printable(getattr(error, "message", error))))
    jobs = doc.get("jobs") if isinstance(doc, yaml.Mapping) else None
    job = jobs.get("publish") if isinstance(jobs, yaml.Mapping) else None
    if not isinstance(job, yaml.Mapping):
        raise Refused("%s has no publish job" % WORKFLOW)
    permissions = job.get("permissions")
    oidc = permissions.get("id-token") if isinstance(permissions, yaml.Mapping) else None
    if not (isinstance(oidc, yaml.Scalar) and oidc.value == "write"):
        raise Refused("the publish job of %s may not ask for an OIDC token (permissions: id-token: write)" % WORKFLOW)
    environment = job.get("environment")
    if isinstance(environment, yaml.Mapping):
        environment = environment.get("name")
    if not (isinstance(environment, yaml.Scalar) and environment.value):
        raise Refused("the publish job of %s runs in no environment, so no approval gates what crates.io "
                      "issues to it" % WORKFLOW)
    steps = job.get("steps")
    found = None
    for step in steps.items if isinstance(steps, yaml.Sequence) else []:
        name = step.get("name") if isinstance(step, yaml.Mapping) else None
        run = step.get("run") if isinstance(step, yaml.Mapping) else None
        if isinstance(name, yaml.Scalar) and name.value.startswith("Publish crates") and isinstance(run, yaml.Scalar):
            lines = re.findall(r'^\s*crates="([^"$`]*)"\s*$', run.value, re.M)
            if len(lines) != 1:
                raise Refused("the publish step of %s holds %d crates=\"...\" lines, not one" % (WORKFLOW, len(lines)))
            found = lines[0].split()
    if found is None:
        raise Refused("%s has no step named 'Publish crates...' in its publish job" % WORKFLOW)
    return found, environment.value


def expected(root):
    """The facts the entries are judged against, from the repository."""
    names, repository = published(root)
    m = re.fullmatch(r"https://github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9._-]+?)(\.git)?/?", repository or "")
    if not m:
        raise Usage("Cargo.toml's [workspace.package].repository is %s, not a GitHub repository address"
                    % printable(repository or "unset"))
    crates, environment = release_job(root)
    extra = [c for c in crates if c not in names]
    missing = [n for n in names if n not in crates]
    if extra or missing:
        raise Refused("%s and the workspace disagree on the crates published:%s%s" % (
            WORKFLOW,
            " release.yml publishes %s, which the workspace does not;" % " ".join(extra) if extra else "",
            " release.yml leaves out %s, which the workspace publishes;" % " ".join(missing) if missing else ""))
    return {"owner": m.group(1), "name": m.group(2), "workflow": os.path.basename(WORKFLOW),
            "environment": environment, "crates": crates, "repository": repository}


# HTTP.

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "a redirect, which this check does not follow", headers, fp)


OPENER = urllib.request.build_opener(NoRedirect)


def fetch(url, agent, token=None):
    """(status, decoded JSON or None) of one GET, or Refused."""
    request = urllib.request.Request(url, headers={"User-Agent": agent, "Accept": "application/json"})
    if token is not None:
        request.add_unredirected_header("Authorization", "Bearer " + token)
    try:
        with OPENER.open(request, timeout=30) as answer:
            status, body = answer.status, answer.read(1048576)
    except urllib.error.HTTPError as error:
        if 300 <= error.code < 400:
            raise Refused("%s answered %d, a redirect, which this check does not follow" % (shown(url), error.code))
        status, body = error.code, error.read(1048576) if error.fp else b""
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise Refused("%s cannot be reached: %s" % (shown(url), printable(getattr(error, "reason", error))))
    try:
        return status, json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return status, None


def shown(url):
    parts = urllib.parse.urlsplit(url)
    return printable(parts.scheme + "://" + parts.netloc + parts.path)


def detail(data):
    """The reason crates.io gives in an error answer."""
    if isinstance(data, dict) and isinstance(data.get("errors"), list):
        return "; ".join(printable(e.get("detail", "")) for e in data["errors"] if isinstance(e, dict))
    return "no reason given"


def owner_id(github, owner, agent):
    status, data = fetch("%s/users/%s" % (github, urllib.parse.quote(owner)), agent)
    if status != 200 or not isinstance(data, dict) or not isinstance(data.get("id"), int) or isinstance(data.get("id"), bool):
        raise Refused("GitHub did not give the id of %s (status %d)" % (printable(owner), status))
    return data["id"]


def configs(api, kind, crate, token, agent):
    """The entries of one kind of a crate, or Refused."""
    url = "%s/api/v1/trusted_publishing/%s_configs?crate=%s&per_page=100" % (api, kind, urllib.parse.quote(crate))
    status, data = fetch(url, agent, token)
    if status != 200:
        reason = detail(data)
        hint = ""
        if status == 403 and "permission" in reason:
            hint = " (the token needs the trusted-publishing scope and this crate in its crate scopes)"
        elif status == 400 and "owner" in reason:
            hint = " (the token's account must be an owner of this crate)"
        raise Refused("crates.io refused the %s entries (status %d): %s%s" % (kind, status, reason, hint))
    entries = data.get("%s_configs" % kind) if isinstance(data, dict) else None
    meta = data.get("meta") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not isinstance(meta, dict):
        raise Refused("crates.io's answer about the %s entries is not one this check reads" % kind)
    if meta.get("next_page") is not None:
        raise Refused("crates.io lists the %s entries over more than one page, which this check does not judge "
                      "in part" % kind)
    return entries


def crate_facts(api, crate, token, agent, pace):
    """(trustpub_only, GitHub entries, GitLab entries) of a crate, or Refused."""
    status, data = fetch("%s/api/v1/crates/%s" % (api, urllib.parse.quote(crate)), agent)
    if status == 404:
        raise Refused("not on crates.io: a trusted-publishing token cannot create a crate, so its placeholder "
                      "is published by hand first (settings step 5)")
    krate = data.get("crate") if isinstance(data, dict) else None
    if status != 200 or not isinstance(krate, dict):
        raise Refused("crates.io did not describe the crate (status %d): %s" % (status, detail(data)))
    time.sleep(pace)
    github = configs(api, "github", crate, token, agent)
    time.sleep(pace)
    gitlab = configs(api, "gitlab", crate, token, agent)
    time.sleep(pace)
    return krate.get("trustpub_only") is True, github, gitlab


# The rule.

def same(a, b):
    return isinstance(a, str) and isinstance(b, str) and a.lower() == b.lower()


def described(entry):
    return "%s/%s %s, %s" % (
        printable(entry.get("repository_owner", "?"), 60), printable(entry.get("repository_name", "?"), 60),
        printable(entry.get("workflow_filename", "?"), 60),
        "environment %s" % printable(entry["environment"], 60) if entry.get("environment") else "no environment")


def judge(want, github_id, facts):
    """(ok, reasons) of one crate's facts against the rule."""
    trustpub_only, github, gitlab = facts
    reasons = []
    ours = [e for e in github if isinstance(e, dict) and same(e.get("repository_owner"), want["owner"])
            and same(e.get("repository_name"), want["name"])]
    exact = [e for e in ours if e.get("workflow_filename") == want["workflow"]
             and e.get("repository_owner_id") == github_id and e.get("environment")
             and same(e.get("environment"), want["environment"])]
    gate = "the %s approval" % want["environment"]
    if not exact:
        if not ours:
            reasons.append("no trusted publisher names %s/%s, %s and the %s environment"
                           % (want["owner"], want["name"], want["workflow"], want["environment"]))
        for e in ours:
            if not e.get("environment"):
                reasons.append("a publisher with no environment (%s): crates.io issues its token to a job of %s "
                               "in any environment, so %s does not gate it" % (described(e), e.get("workflow_filename"), gate))
            elif e.get("repository_owner_id") != github_id:
                reasons.append("a publisher whose owner id is %s, where GitHub gives %d (%s)"
                               % (printable(e.get("repository_owner_id"), 20), github_id, described(e)))
            else:
                reasons.append("no publisher names %s and the %s environment exactly: %s"
                               % (want["workflow"], want["environment"], described(e)))
        for e in github:
            if not any(e is x for x in ours):
                reasons.append("a publisher of another repository (%s): a way to publish this crate that %s does "
                               "not gate" % (described(e) if isinstance(e, dict) else "unreadable", gate))
    others = [e for e in github if not any(e is x for x in exact[:1])]
    if exact:
        for e in others:
            reasons.append("a second publisher (%s): each entry is a way to publish this crate that %s does not gate"
                           % (described(e) if isinstance(e, dict) else "unreadable", gate))
    for e in gitlab:
        reasons.append("a GitLab publisher (%s/%s): a way to publish this crate that %s does not gate" % (
            printable(e.get("namespace", "?"), 60) if isinstance(e, dict) else "?",
            printable(e.get("project", "?"), 60) if isinstance(e, dict) else "?", gate))
    if not trustpub_only:
        reasons.append("a crates.io API token can still publish a version (tick Require trusted publishing for all "
                       "new versions, settings step 5)")
    return not reasons, reasons


# The command.

def address(value, default, what):
    if value is None:
        return default
    if value == default or LOOPBACK.fullmatch(value):
        return value
    raise Usage("--%s must be %s or http://127.0.0.1:PORT, not %s" % (what, default, printable(value)))


def options(argv):
    out = {"root": os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
           "api": None, "github": None, "pace": "1"}
    k = 0
    while k < len(argv):
        name = argv[k][2:] if argv[k].startswith("--") else None
        if name not in out or k + 1 >= len(argv):
            raise Usage("unknown or incomplete argument: %s" % printable(argv[k], 60))
        out[name] = argv[k + 1]
        k += 2
    out["api"] = address(out["api"], CRATES_IO, "api")
    out["github"] = address(out["github"], GITHUB, "github")
    try:
        out["pace"] = float(out["pace"])
    except ValueError:
        raise Usage("--pace takes a number of seconds")
    return out


def run(argv):
    opts = options(argv)
    token = os.environ.get(TOKEN_VARIABLE, "")
    if not token:
        raise Usage("%s is not set. Create a crates.io API token with the trusted-publishing scope alone, its crate "
                    "scopes the crates the workspace publishes, from an account that owns every one, expiring the "
                    "next day; read it without echo into that variable, and revoke it after the release "
                    "(docs/project/publishing.md, Release preparation, step 5)." % TOKEN_VARIABLE)
    SECRET.append(token)
    want = expected(opts["root"])
    agent = "axess scripts/check-trusted-publishing.sh (%s)" % want["repository"]
    github_id = owner_id(opts["github"], want["owner"], agent)
    print("Trusted publishers on crates.io for %s/%s, %s, environment %s (owner id %d):"
          % (want["owner"], want["name"], want["workflow"], want["environment"], github_id))
    refused = []
    for crate in want["crates"]:
        try:
            ok, reasons = judge(want, github_id, crate_facts(opts["api"], crate, token, agent, opts["pace"]))
        except Refused as error:
            ok, reasons = False, [str(error)]
        if ok:
            print("  OK       %s  the one publisher is the release job; API tokens refused" % crate)
        else:
            refused.append(crate)
            for reason in reasons:
                print("  REFUSED  %s  %s" % (crate, printable(reason, 400)))
    if refused:
        print("refused: %d of %d crates (%s); settings step 5 of docs/project/publishing.md says what each needs."
              % (len(refused), len(want["crates"]), ", ".join(refused)))
        return 1
    print("OK: every crate the release publishes (%d) trusts only the release job in the %s environment, and "
          "refuses API tokens." % (len(want["crates"]), want["environment"]))
    return 0


def main(argv):
    try:
        return run(argv)
    except Usage as error:
        print("ERROR: " + printable(error, 600), file=sys.stderr)
        return 2
    except Refused as error:
        print("REFUSED: " + printable(error, 600), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
