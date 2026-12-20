"""The rule of scripts/check-facade-features.sh: with no feature chosen, the
facade turns on nothing that its own features turn on.

`rule` reads the facade's manifest as `cargo metadata --no-deps` gives it
and the tree that `cargo tree -p axess -e normal,features
--no-default-features --prefix none` prints, prints what it refuses and
returns the exit status. The header of the script says why.
"""

import json
import re
import sys

FACADE = "axess"

# A feature line: `axess-core feature "serde"`, with ` (*)` after a repeat.
FEATURE = re.compile(r'^(\S+) feature "([^"]+)"')
# A package line: `cedar-policy v4.15.0`, with a path, `(proc-macro)` or
# ` (*)` after it.
PACKAGE = re.compile(r"^(\S+) v\d")


def facade(metadata):
    """The facade's package entry in `cargo metadata`'s answer."""
    for package in metadata.get("packages", []):
        if package.get("name") == FACADE:
            return package
    return None


def normal(dependency):
    """Whether a dependency entry is a normal one, on every target."""
    return dependency.get("kind") is None and dependency.get("target") is None


def turned_on_by_features(package):
    """What the package's own features turn on beneath it, as two maps to
    the features that name each: `crate/feature` and `crate?/feature` as
    (package, feature), and `dep:crate` as the package. A name in a feature
    is the dependency's name in the manifest, which a rename makes differ
    from the package's, so each is read through the dependency entries."""
    packages = {}
    for dependency in package.get("dependencies", []):
        if dependency.get("kind") is None:
            packages[dependency.get("rename") or dependency["name"]] = dependency["name"]
    forwarded, optional = {}, {}
    for feature, items in sorted(package.get("features", {}).items()):
        for item in items:
            if item.startswith("dep:"):
                name = packages.get(item[len("dep:"):])
                if name:
                    optional.setdefault(name, []).append(feature)
            elif "/" in item:
                name, sub = item.split("/", 1)
                name = packages.get(name.rstrip("?"))
                if name:
                    forwarded.setdefault((name, sub), []).append(feature)
    return forwarded, optional


def named_on_lines(package):
    """The (package, feature) pairs the package's own normal, unconditional
    dependency lines name: on in every build, so in every tree of it."""
    return {
        (dependency["name"], feature)
        for dependency in package.get("dependencies", [])
        if normal(dependency) and not dependency.get("optional")
        for feature in dependency.get("features", [])
    }


def read_tree(text):
    """(features on, packages present) in a `--prefix none` tree."""
    on, present = set(), set()
    for line in text.splitlines():
        feature = FEATURE.match(line)
        if feature:
            on.add((feature.group(1), feature.group(2)))
            continue
        package = PACKAGE.match(line)
        if package:
            present.add(package.group(1))
    return on, present


def judge(metadata, tree):
    """(refusals, errors, counts) for the facade's manifest and its tree."""
    package = facade(metadata)
    if package is None:
        return [], [f"cargo metadata names no package `{FACADE}`"], (0, 0)
    forwarded, optional = turned_on_by_features(package)
    on, present = read_tree(tree)
    unread = sorted(named_on_lines(package) - on)
    if FACADE not in present or unread:
        missing = ", ".join(f"{name}/{feature}" for name, feature in unread) or f"the `{FACADE}` line itself"
        return [], [f"the tree does not show what the facade's own dependency lines turn on ({missing}), "
                    "so it was not read as this check expects"], (0, 0)
    refusals = []
    for (name, feature), by in sorted(forwarded.items()):
        if (name, feature) in on:
            refusals.append(f"{name}/{feature} is on, which {named_by(by)} on")
    for name, by in sorted(optional.items()):
        if name in present:
            refusals.append(f"{name} is in the tree, an optional dependency {named_by(by)} on")
    return refusals, [], (len(forwarded), len(optional))


def named_by(features):
    """`the facade's feature `a` turns`, or `features `a` and `b` turn`."""
    names = " and ".join(f"`{feature}`" for feature in features)
    if len(features) == 1:
        return f"the facade's feature {names} turns"
    return f"the facade's features {names} turn"


def counted(number, one, many):
    """`1 feature`, `2 features`."""
    return f"{number} {one if number == 1 else many}"


def rule(metadata_path, tree_path):
    """Print what `judge` finds and return the exit status."""
    with open(metadata_path, encoding="utf-8") as f:
        metadata = json.load(f)
    with open(tree_path, encoding="utf-8") as f:
        tree = f.read()
    refusals, errors, (features, dependencies) = judge(metadata, tree)
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if errors:
        return 1
    if refusals:
        print(f"REFUSED: `{FACADE}` with no feature chosen turns on what its own features turn on:", file=sys.stderr)
        for refusal in refusals:
            print(f"  {refusal}", file=sys.stderr)
        print("A dependency line names it, so it is on whatever an adopter chooses. "
              f"`cargo tree -p {FACADE} -e normal,features --no-default-features -i <crate>` "
              "shows which line.", file=sys.stderr)
        return 1
    print(f"ok: with no feature chosen, `{FACADE}` turns on nothing its own features turn on: "
          f"{counted(features, 'feature', 'features')} of the crates beneath it and "
          f"{counted(dependencies, 'optional dependency', 'optional dependencies')} checked")
    return 0
