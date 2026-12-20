"""The age of the registry entries a change adds to a lockfile, for
scripts/check-lock-age.sh.

.cargo/config.toml holds the resolver to versions published at least
`registry.global-min-publish-age` ago. The resolver is not the only way a
version enters a lockfile: a locked version is never re-judged, a lockfile can
be written by hand or by a bot, and a cargo older than 1.100 ignores the key.
So this reads the lockfiles themselves. A young version is the one a
compromised publisher account ships before anyone has read it; seven days is
the time the ecosystem's advisories usually take to name one.

What counts as added. Every lockfile git tracks (any path whose last part is
`Cargo.lock`, the fuzz crate's included) is read from the working tree, so
an uncommitted change is judged too. An entry is a [[package]] table whose
`source` is crates.io (`registry+https://github.com/rust-lang/crates.io-index`
or `sparse+https://index.crates.io/`); it is added when its name and version
are in the file and not in the same file at the base (a file new since the
base adds every entry). A path or git entry has no publish time and is not
read. An added entry from any other registry is refused: its publish time is
not on the index this reads.

The publish time. The sparse index of crates.io, the source cargo's own
publish-age rule reads, serves one file per crate at
https://index.crates.io/<prefix>/<name> (prefix `1`, `2`, `3/<first letter>`,
or the first two and the next two letters, lowercased), one JSON object per
line and per version. The field is `pubtime`, a string in RFC 3339 form at
UTC with second precision, as in `"pubtime":"2026-07-18T23:05:13Z"` (read
from https://index.crates.io/se/rd/serde: every one of its 316 lines held
it). An entry is refused, never passed, when the index cannot be reached,
answers with an error, lists no such crate or version, lists the version
twice, holds a line that is not a JSON object, or gives no `pubtime` or one
that is not such a time.

The first exception: an advisory. An added entry younger than the age is admitted only when a
commit between the base and HEAD that adds that very entry (its name and
version are in that commit's lockfile and in none of its parents') ends its
message with the trailer

    Cooldown-Exempt: <advisory id> <crate>

naming that crate, the id a RUSTSEC-YYYY-NNNN, GHSA-xxxx-xxxx-xxxx or
CVE-YYYY-NNNN id. git reads trailers from the last paragraph of a message
only, so an id in the subject or in prose admits nothing, and a trailer
admits the one crate it names, in the one commit that carries it: a later
bump of the same crate to another young version needs a trailer of its own.
A commit the history simplification of `git rev-list --full-history` leaves
out only takes an admission away, never adds one.

The second exception: a yanked series. When the release a lockfile holds and
every release after it are yanked, the lockfile can neither keep its release
(the advisory tools refuse a yanked one) nor move forward to an aged one, so
the cooldown has nothing to take. Such an entry is admitted by the trailer

    Cooldown-Exempt: yanked <crate>

on the commit that adds it, read as above, and only when this check itself
reads from the index that the lockfile could neither keep its release nor
move forward to an aged one. The releases it reads are those of the
entry's semver-compatible series (the same major version, or the same
minor version below 1.0.0, or the same patch below 0.1.0) that no
pre-release part marks, from the one the same lockfile held at the base up
to the admitted one, that one excluded; when the base held no release of
the series, every release of the series below the admitted one. Each must
be yanked. A release below the base's is not read: the rule never asks a
lockfile to move back. The entry is refused when there is no such release
at all (nothing was yanked to force it), when one of them is not yanked or
gives no yanked state, or when the base held a release of the series at
or above the admitted one (a move back that no yank forces). A trailer
that names `yanked` admits nothing on the strength of the message: the
verdict is read from the index each time the check runs.

The index offline. When the https index cannot be read (no answer, or an
answer other than 404), a crate's file is read from cargo's own index cache
instead: the directory `--cache` names, or, for https://index.crates.io/,
every `$CARGO_HOME/registry/index/index.crates.io-*/.cache` (`~/.cargo`
when CARGO_HOME is unset), the most recently written file of the crate
taken. Cargo writes there the index lines it last fetched: a cache version
byte (3), the index format version as four little-endian bytes (1 or 2),
the header cargo keeps, then each version and its line, every part ended
by a NUL. A file in any other form, or no file, is refused by name, never
guessed at. Publish times never change, so a cached one is as good as a
fetched one; a yanked state is the one cargo last fetched, and the output
says when the file was written.

Pre-releases. A lockfile may hold a semver pre-release of a registry entry
(a version with a `-` part, such as `0.10.0-rc.19`; a `+` part is build
metadata and no pre-release) only when PRE_RELEASES below names that crate
at that version, with the reason it is held. Every lockfile git lists is
read whole, not only what the change adds: a pre-release has promised
nothing about its interface or its review, the cooldown lets a new one in a
week after it is published, and cargo moves `^0.1.0-rc.1` to a later
release candidate on its own. So a later candidate of a named crate, a
second candidate beside the named one, and a pre-release of any other
crate are each refused by name. A name no lockfile holds any more is
reported, so the entry goes with the reason it gave.

The age is the one the repository's .cargo/config.toml sets: `N seconds|minutes|hours|days|
weeks`, singular or plural, N above zero. A missing key, "0" (no cooldown)
or a form cargo takes and this does not (months, whose length cargo fixes and
this would have to guess) is refused: the check holds the age the resolver
holds, and with none written there is nothing to hold.

Run with `python3 -I -B lock_age.py --repo DIR --base REF [--index URL|DIR]
[--cache DIR]`, or `--repo DIR --print-age` to print the age alone; `--config
FILE` reads the age from FILE instead of DIR/.cargo/config.toml (the crafted
cases). The index is https://index.crates.io/ unless another https URL or a
local directory laid out like it is named; the crafted cases use a
directory, and a `--cache` directory laid out like cargo's.
"""

import concurrent.futures
import datetime
import glob
import json
import os
import re
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request

CRATES_IO = {"registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"}
DEFAULT_INDEX = "https://index.crates.io/"
ADVISORY = r"(?:RUSTSEC-[0-9]{4}-[0-9]{4}|GHSA(?:-[0-9a-z]{4}){3}|CVE-[0-9]{4}-[0-9]{4,})"
TRAILER = re.compile(r"\s*(" + ADVISORY + r")\s+([A-Za-z0-9_-]+)\s*")
YANKED_TRAILER = re.compile(r"\s*yanked\s+([A-Za-z0-9_-]+)\s*")
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
VERSION = re.compile(r"[0-9A-Za-z.+-]{1,128}")
PUBTIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})")
AGE = re.compile(r"([1-9][0-9]{0,8}) (second|minute|hour|day|week)s?")
UNIT_SECONDS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 604800}
TIMEOUT_SECONDS = 30
SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
CACHE_VERSION = 3
INDEX_FORMATS = (1, 2)

# The pre-releases a lockfile may hold: (crate, version) and why. The one
# there is comes in through webauthn-rs 0.6.3 under the `fido2` feature, by
# way of crypto-glue 0.2.3; docs/project/dependencies/README.md has the
# account.
PRE_RELEASES = {
    ("kbkdf", "0.1.0-rc.1"): "crypto-glue 0.2.3 requires kbkdf ^0.1.0-rc.1, and kbkdf has published no 0.1.0",
}


class Refused(Exception):
    """A fact the check cannot establish, which it reports instead of passing."""


def printable(text):
    """Text from git, a file or a server as one line of plain ASCII, so that
    nothing it holds can start a workflow command or move the terminal."""
    return re.sub(r"[^\x20-\x7e]", "?", str(text))


def git(repo, *args, check=True):
    result = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    if check and result.returncode != 0:
        raise Refused("git %s failed: %s" % (" ".join(args), printable(result.stderr.decode("utf-8", "replace").strip())))
    return result


# The age.

def parse_age(text):
    """Seconds of a cargo publish-age setting, or Refused."""
    if not isinstance(text, str):
        raise Refused("registry.global-min-publish-age is not a string")
    m = AGE.fullmatch(text)
    if not m:
        raise Refused("registry.global-min-publish-age is %r, which this check does not read: "
                      "write N seconds, minutes, hours, days or weeks, N above zero" % printable(text))
    return int(m.group(1)) * UNIT_SECONDS[m.group(2)]


def read_age(path):
    """(the setting as written, its seconds) from a cargo configuration file."""
    try:
        with open(path, "rb") as handle:
            config = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise Refused("%s cannot be read: %s" % (printable(path), printable(error)))
    text = config.get("registry", {}).get("global-min-publish-age") if isinstance(config.get("registry"), dict) else None
    if text is None:
        raise Refused("%s sets no registry.global-min-publish-age, so there is no cooldown to hold" % printable(path))
    return text, parse_age(text)


# Lockfiles.

def entries(text, where):
    """(crates.io entries as a set of (name, version), entries of any other
    registry as a set of (name, version, source)) of a lockfile's text."""
    try:
        lock = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise Refused("%s is not a lockfile this check reads: %s" % (where, printable(error)))
    packages = lock.get("package", [])
    if not isinstance(packages, list):
        raise Refused("%s is not a lockfile this check reads: `package` is not a list of tables" % where)
    crates_io, other = set(), set()
    for package in packages:
        if not isinstance(package, dict):
            raise Refused("%s is not a lockfile this check reads: a package that is not a table" % where)
        source = package.get("source")
        if source is None or (isinstance(source, str) and (source.startswith("git+") or source.startswith("path+"))):
            continue
        name, version = package.get("name"), package.get("version")
        if not (isinstance(name, str) and NAME.fullmatch(name) and isinstance(version, str) and VERSION.fullmatch(version)):
            raise Refused("%s holds a registry entry whose name or version this check does not read: %s %s"
                          % (where, printable(name), printable(version)))
        if source in CRATES_IO:
            crates_io.add((name, version))
        else:
            other.add((name, version, printable(source)))
    return crates_io, other


def lock_at(repo, rev, path):
    """The text of PATH at REV, or "" when REV has no such file."""
    if git(repo, "cat-file", "-e", "%s:%s" % (rev, path), check=False).returncode != 0:
        return ""
    return git(repo, "show", "%s:%s" % (rev, path)).stdout.decode("utf-8", "replace")


def tracked_locks(repo):
    """The lockfiles git tracks, and the untracked ones it does not ignore,
    so a lockfile not yet added is judged as well."""
    out = git(repo, "ls-files", "--cached", "--others", "--exclude-standard", "--deduplicate",
              "-z").stdout.decode("utf-8", "replace")
    locks = sorted(p for p in out.split("\0") if p == "Cargo.lock" or p.endswith("/Cargo.lock"))
    if not locks:
        raise Refused("git lists no Cargo.lock under %s, tracked or untracked" % printable(repo))
    return locks


# The exception.

def trailer_crates(repo, commit):
    """({crate: kinds} named by well-formed Cooldown-Exempt trailers of
    COMMIT, a kind being "advisory" or "yanked", and the trailer values that
    are not well formed)."""
    out = git(repo, "log", "-1", "--format=%(trailers:key=Cooldown-Exempt,valueonly,unfold)", commit).stdout
    crates, malformed = {}, []
    for line in out.decode("utf-8", "replace").splitlines():
        if not line.strip():
            continue
        advisory, yanked = TRAILER.fullmatch(line), YANKED_TRAILER.fullmatch(line)
        if advisory:
            crates.setdefault(advisory.group(2), set()).add("advisory")
        elif yanked:
            crates.setdefault(yanked.group(1), set()).add("yanked")
        else:
            malformed.append(printable(line.strip()))
    return crates, malformed


def admissions(repo, base, path, notes):
    """{(name, version): kinds} for the entries of PATH that a commit in
    BASE..HEAD adds and names in a Cooldown-Exempt trailer."""
    admitted = {}
    commits = git(repo, "rev-list", "--full-history", "%s..HEAD" % base, "--", path).stdout.decode().split()
    for commit in commits:
        crates, malformed = trailer_crates(repo, commit)
        for value in malformed:
            notes.append("note: %s carries a Cooldown-Exempt trailer that admits nothing (not `<advisory id> <crate>` "
                         "or `yanked <crate>`): %s" % (commit[:12], value))
        if not crates:
            continue
        parents = git(repo, "rev-list", "--parents", "-n", "1", commit).stdout.decode().split()[1:]
        before = set()
        for parent in parents:
            before |= entries(lock_at(repo, parent, path), "%s at %s" % (path, parent[:12]))[0]
        after = entries(lock_at(repo, commit, path), "%s at %s" % (path, commit[:12]))[0]
        for name, version in after - before:
            if name in crates:
                admitted.setdefault((name, version), set()).update(crates[name])
    return admitted


# The index.

def index_path(name):
    """The path of a crate's file in the sparse index."""
    lower = name.lower()
    if len(lower) <= 2:
        return "%d/%s" % (len(lower), lower)
    if len(lower) == 3:
        return "3/%s/%s" % (lower[0], lower)
    return "%s/%s/%s" % (lower[:2], lower[2:4], lower)


def cache_dirs(index, cache):
    """(the cargo index cache directories to read when INDEX cannot be, and
    the words that name where they were looked for)."""
    if cache is not None:
        return [cache], printable(cache)
    if index.rstrip("/") + "/" != DEFAULT_INDEX:
        return [], None
    home = os.environ.get("CARGO_HOME") or os.path.join(os.path.expanduser("~"), ".cargo")
    pattern = os.path.join(home, "registry", "index", "index.crates.io-*", ".cache")
    return sorted(glob.glob(pattern)), printable(pattern)


def from_cache(index, cache, name, failure):
    """(the text of a crate's file in cargo's index cache, a note naming the
    file), or Refused, which FAILURE (why the index was not read) opens."""
    dirs, where = cache_dirs(index, cache)
    if where is None:
        raise Refused("%s, and no cargo index cache is named for %s" % (failure, printable(index)))
    paths = [os.path.join(d, *index_path(name).split("/")) for d in dirs]
    found = [p for p in paths if os.path.isfile(p)]
    if not found:
        raise Refused("%s, and cargo's index cache holds no file for %s (%s)" % (failure, name, where))
    path = max(found, key=os.path.getmtime)
    try:
        with open(path, "rb") as handle:
            data = handle.read()
        written = datetime.datetime.fromtimestamp(os.path.getmtime(path), datetime.timezone.utc)
    except OSError as error:
        raise Refused("%s, and cargo's index cache file %s cannot be read: %s" % (failure, printable(path), printable(error)))
    if len(data) < 5 or data[0] != CACHE_VERSION:
        raise Refused("%s, and cargo's index cache file %s is in a form this check does not read (cache version %s)"
                      % (failure, printable(path), data[0] if data else "none"))
    form = int.from_bytes(data[1:5], "little")
    if form not in INDEX_FORMATS:
        raise Refused("%s, and cargo's index cache file %s is in a form this check does not read (index format %d)"
                      % (failure, printable(path), form))
    parts = data[5:].split(b"\0")
    if len(parts) < 2 or parts[-1] != b"" or (len(parts) - 2) % 2:
        raise Refused("%s, and cargo's index cache file %s is in a form this check does not read (its records do not "
                      "pair a version with a line)" % (failure, printable(path)))
    try:
        lines = [part.decode("utf-8") for part in parts[2:-1:2]]
    except UnicodeDecodeError:
        raise Refused("%s, and cargo's index cache file %s is not UTF-8" % (failure, printable(path)))
    note = "note: %s is read from cargo's index cache %s, written %s, because %s" % (
        name, printable(path), written.strftime("%Y-%m-%dT%H:%M:%SZ"), failure)
    return "\n".join(lines) + "\n", note


def fetch(index, name, cache=None):
    """(the text of a crate's index file, a note when cargo's index cache
    gave it in the index's place, else None), or Refused."""
    if index.startswith("https://"):
        url = index.rstrip("/") + "/" + index_path(name)
        request = urllib.request.Request(url, headers={"User-Agent": "axess scripts/check-lock-age.sh"})
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                return response.read().decode("utf-8"), None
        except urllib.error.HTTPError as error:
            if error.code == 404:
                raise Refused("the index lists no crate %s (%s answered 404)" % (name, url))
            failure = "the index cannot be read for %s: %s answered %d" % (name, url, error.code)
        except (urllib.error.URLError, OSError, UnicodeDecodeError, ValueError) as error:
            failure = "the index cannot be read for %s: %s: %s" % (name, url, printable(error))
        return from_cache(index, cache, name, failure)
    path = os.path.join(index, *index_path(name).split("/"))
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read(), None
    except FileNotFoundError:
        raise Refused("the index lists no crate %s (no file %s)" % (name, printable(path)))
    except (OSError, UnicodeDecodeError) as error:
        raise Refused("the index cannot be read for %s: %s" % (name, printable(error)))


def pubtime(text, name, version):
    """The publish time of NAME VERSION in a crate's index file, or Refused."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            record = None
        if not isinstance(record, dict):
            raise Refused("the index file of %s is not read: line %d is not a JSON object" % (name, number))
        if record.get("vers") == version:
            found.append(record)
    if not found:
        raise Refused("the index lists no version %s of %s" % (version, name))
    if len(found) > 1:
        raise Refused("the index lists version %s of %s %d times" % (version, name, len(found)))
    when = found[0].get("pubtime")
    if when is None:
        raise Refused("the index gives no publish time (pubtime) for %s %s" % (name, version))
    if not isinstance(when, str) or not PUBTIME.fullmatch(when):
        raise Refused("the publish time the index gives for %s %s is not a time: %s" % (name, version, printable(when)))
    try:
        return datetime.datetime.fromisoformat(when.replace("Z", "+00:00"))
    except ValueError:
        raise Refused("the publish time the index gives for %s %s is not a time: %s" % (name, version, printable(when)))


def read_files(index, cache, names, files):
    """Add to FILES {name: (text, note) or Refused} each of NAMES it lacks,
    one request per crate."""
    wanted = sorted(set(names) - set(files))

    def one(name):
        try:
            return name, fetch(index, name, cache)
        except Refused as refusal:
            return name, refusal

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        files.update(pool.map(one, wanted))
    return files


def publish_times(files, wanted):
    """{(name, version): datetime or Refused} for every wanted entry, from
    the index files read."""
    times = {}
    for name, version in wanted:
        text = files[name]
        if isinstance(text, Refused):
            times[(name, version)] = text
            continue
        try:
            times[(name, version)] = pubtime(text[0], name, version)
        except Refused as refusal:
            times[(name, version)] = refusal
    return times


# The yanked series.

def records(text):
    """The JSON objects of an index file that pubtime() has read whole."""
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def release(version):
    """(major, minor, patch) of a version with no pre-release part, else None."""
    m = SEMVER.fullmatch(version) if isinstance(version, str) else None
    if not m or m.group(4) is not None:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def series(core):
    """The semver-compatible series of (major, minor, patch), as cargo's
    caret requirement reads it."""
    major, minor, patch = core
    if major:
        return (major,)
    if minor:
        return (0, minor)
    return (0, 0, patch)


def yanked_series(files, name, version, based):
    """The words that say why NAME VERSION is admitted under a `yanked`
    trailer, or Refused: every release of its series from the one the base
    lockfile held (BASED, the versions of NAME there) up to it is yanked,
    or every release of the series below it when the base held none, and
    there is at least one."""
    target = release(version)
    if target is None:
        raise Refused("a `yanked` trailer admits a release, and %s is not one" % version)
    same = sorted(core for core in (release(v) for v in based) if core is not None and series(core) == series(target))
    floor = None
    if same:
        if same[0] >= target:
            raise Refused("the base lockfile held %s %s, which is not below %s, so no yank forces the move"
                          % (name, ".".join(map(str, same[0])), version))
        floor = same[0]
    between = []
    for record in records(files[name][0]):
        core = release(record.get("vers"))
        if core is None:
            if not (isinstance(record.get("vers"), str) and SEMVER.fullmatch(record["vers"])):
                raise Refused("the index lists a version of %s this check does not read: %s"
                              % (name, printable(record.get("vers"))))
            continue
        if series(core) == series(target) and core < target and (floor is None or core >= floor):
            between.append((core, record))
    if floor is None:
        span = "every release of its series below it"
    else:
        span = "every release of its series from %s %s, the one the base lockfile held, up to it" % (
            name, ".".join(map(str, floor)))
    if not between:
        raise Refused("the index lists no release of %s below %s in its series%s, so no yank holds it"
                      % (name, version, "" if floor is None else " from the base's %s" % ".".join(map(str, floor))))
    between.sort(key=lambda pair: pair[0])
    for _, record in between:
        if not isinstance(record.get("yanked"), bool):
            raise Refused("the index gives no yanked state for %s %s" % (name, printable(record.get("vers"))))
    open_ = [record["vers"] for _, record in between if not record["yanked"]]
    if open_:
        raise Refused("the index lists %s %s unyanked, one of %s" % (name, ", ".join(open_), span))
    return "%s is yanked: %s" % (span, ", ".join(record["vers"] for _, record in between))


# Pre-releases.

def pre_releases(held):
    """(lines, refused) for the registry entries of every lockfile, given as
    {path: set of (name, version)}: each pre-release must be named in
    PRE_RELEASES, and each name there must still be held somewhere."""
    lines, refused, seen = [], False, set()
    for path in sorted(held):
        for name, version in sorted(held[path]):
            m = SEMVER.fullmatch(version)
            if not m:
                lines.append("REFUSED %s: %s %s is not a semver version, so this check cannot tell whether it is a "
                             "pre-release" % (path, name, version))
                refused = True
            elif m.group(4) is None:
                continue
            elif (name, version) in PRE_RELEASES:
                seen.add((name, version))
                lines.append("pre-release %s: %s %s, held because %s" % (path, name, version, PRE_RELEASES[(name, version)]))
            else:
                lines.append("REFUSED %s: %s %s is a pre-release, and PRE_RELEASES in scripts/lib/lock_age.py does not "
                             "name it with the reason it is held" % (path, name, version))
                refused = True
    notes = ["note: PRE_RELEASES names %s %s, which no lockfile holds; take it out" % entry
             for entry in sorted(set(PRE_RELEASES) - seen)]
    return notes + lines, refused


# The verdict.

def judge(repo, config, base, index, now, cache=None):
    """(lines to print, refused) for every lockfile git lists (tracked, or
    untracked and not ignored) against BASE."""
    setting, age = read_age(config)
    cutoff = now - datetime.timedelta(seconds=age)
    lines, notes, added, others, admitted, held, based = [], [], {}, [], {}, {}, {}
    for path in tracked_locks(repo):
        try:
            with open(os.path.join(repo, path), encoding="utf-8") as handle:
                current = handle.read()
        except (OSError, UnicodeDecodeError) as error:
            raise Refused("%s cannot be read: %s" % (path, printable(error)))
        now_crates, now_other = entries(current, path)
        held[path] = now_crates | {(name, version) for name, version, _ in now_other}
        base_crates, base_other = entries(lock_at(repo, base, path), "%s at %s" % (path, base))
        added[path] = sorted(now_crates - base_crates)
        based[path] = base_crates
        others += [(path, entry) for entry in sorted(now_other - base_other)]
        admitted[path] = admissions(repo, base, path, notes) if added[path] else {}
    wanted = {entry for entries_ in added.values() for entry in entries_}
    files = read_files(index, cache, {name for name, _ in wanted}, {})
    times = publish_times(files, wanted)
    for text in files.values():
        if not isinstance(text, Refused) and text[1] and text[1] not in notes:
            notes.append(text[1])
    refused = False
    for path, entry in others:
        lines.append("REFUSED %s: %s %s comes from %s, not crates.io, whose index is the only one this check reads"
                     % (path, entry[0], entry[1], entry[2]))
        refused = True
    count = 0
    for path in sorted(added):
        for name, version in added[path]:
            count += 1
            when = times[(name, version)]
            if isinstance(when, Refused):
                lines.append("REFUSED %s: %s %s: %s" % (path, name, version, when))
                refused = True
            elif when > cutoff:
                stamp = when.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                kinds = admitted[path].get((name, version), set())
                if "advisory" in kinds:
                    lines.append("admitted %s: %s %s, published %s, younger than %s; a Cooldown-Exempt trailer of the commit that adds it names %s"
                                 % (path, name, version, stamp, setting, name))
                elif "yanked" in kinds:
                    try:
                        why = yanked_series(files, name, version, [v for n, v in based[path] if n == name])
                    except Refused as refusal:
                        lines.append("REFUSED %s: %s %s, published %s, is younger than %s; %s, so the `Cooldown-Exempt: "
                                     "yanked %s` trailer of the commit that adds it admits nothing"
                                     % (path, name, version, stamp, setting, refusal, name))
                        refused = True
                    else:
                        lines.append("admitted %s: %s %s, published %s, younger than %s; a `Cooldown-Exempt: yanked %s` "
                                     "trailer of the commit that adds it names it, and %s"
                                     % (path, name, version, stamp, setting, name, why))
                else:
                    lines.append("REFUSED %s: %s %s, published %s, is younger than %s, and no commit that adds it ends with a trailer "
                                 "`Cooldown-Exempt: <advisory id> %s` or `Cooldown-Exempt: yanked %s`"
                                 % (path, name, version, stamp, setting, name, name))
                    refused = True
            else:
                lines.append("ok %s: %s %s" % (path, name, version))
    pre_lines, pre_refused = pre_releases(held)
    lines = notes + lines + pre_lines
    if refused:
        lines.append("ERROR: the lockfiles hold entries the cooldown of %s refuses (base %s). Wait until the version is old "
                     "enough, or take it to fix an advisory or because every release of its series from the base's "
                     "up to it is yanked: see .cargo/config.toml." % (setting, base))
    if pre_refused:
        lines.append("ERROR: the lockfiles hold a pre-release this check does not name. Hold the crate at a release, or "
                     "name the version in PRE_RELEASES in scripts/lib/lock_age.py with the reason it is held.")
    if refused or pre_refused:
        return lines, True
    if count == 0:
        lines.append("OK: no lockfile gained a crates.io entry since %s." % base)
    else:
        lines.append("OK: %d crates.io entries added since %s, each published at least %s ago or admitted by a "
                     "Cooldown-Exempt trailer." % (count, base, setting))
    return lines, False


def main(argv):
    usage = "usage: lock_age.py --repo DIR [--config FILE] (--base REF [--index URL|DIR] [--cache DIR] | --print-age)"
    args, rest = {}, list(argv)
    while rest:
        flag = rest.pop(0)
        if flag == "--print-age":
            args[flag] = True
        elif flag in ("--repo", "--config", "--base", "--index", "--cache") and rest:
            args[flag] = rest.pop(0)
        else:
            print(usage, file=sys.stderr)
            return 2
    if "--repo" not in args or ("--base" in args) == ("--print-age" in args):
        print(usage, file=sys.stderr)
        return 2
    repo = args["--repo"]
    config = args.get("--config", os.path.join(repo, ".cargo", "config.toml"))
    try:
        if "--print-age" in args:
            setting, seconds = read_age(config)
            print("%s (%d seconds)" % (setting, seconds))
            return 0
        index = args.get("--index", DEFAULT_INDEX)
        if "://" in index and not index.startswith("https://"):
            raise Refused("the index %s is not read: name an https URL or a directory" % printable(index))
        lines, refused = judge(repo, config, args["--base"], index, datetime.datetime.now(datetime.timezone.utc),
                               args.get("--cache"))
    except Refused as refusal:
        print("ERROR: %s" % refusal, file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
