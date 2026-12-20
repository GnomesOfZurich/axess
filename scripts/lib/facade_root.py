"""The names the facade's crate root exports, and the root imports a page makes.

Read by scripts/check-doc-identifiers.sh. Its name scan confirms that an
imported name exists somewhere in the workspace, not that the path to it
resolves: `use axess::{App, AuthnService}` passed while the facade exports
`AuthnService` only as `axess::authn::AuthnService`, and an adopter who
copied the block got an unresolved import. So the gate holds every name a
Rust block imports from the root of `axess` to the names that root exports.

`root_names(text)` answers the names the crate root of a `lib.rs` declares or
re-exports, or None when a glob re-export at the root leaves them open.
`root_imports(body)` answers, for a Rust block, each name it imports from the
root of `axess`, with the 0-based line of its `use` in the block.
"""

import re

ROOT_ITEM = re.compile(
    r"^pub\s+(?:(?:async|const|unsafe)\s+)*(?:mod|struct|enum|trait|type|fn|const|static|union)\s+(\w+)"
)
ROOT_USE = re.compile(r"\buse\s+axess::")
NAME = re.compile(r"^[A-Za-z_]\w*$")


def _code(line):
    """A line without its comment; the re-exports hold no strings."""
    return line.split("//", 1)[0]


def _split_top(text):
    """Split at the commas outside any brace."""
    depth, parts, cur = 0, [], ""
    for ch in text:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def _braced(tree):
    """The text of a use tree's outer braces, or None when it has none."""
    start = tree.find("{")
    if start < 0:
        return None
    depth = 0
    for i in range(start, len(tree)):
        if tree[i] == "{":
            depth += 1
        elif tree[i] == "}":
            depth -= 1
            if depth == 0:
                return tree[start + 1 : i]
    return tree[start + 1 :]


def _leaves(tree, prefix=""):
    """The names a use tree brings into scope; `*` for a glob."""
    tree = " ".join(tree.split())
    inner = _braced(tree)
    if inner is not None:
        head = tree[: tree.find("{")].rstrip(":").strip()
        out = []
        for part in _split_top(inner):
            out += _leaves(part, head or prefix)
        return out
    if " as " in tree:
        return [tree.rsplit(" as ", 1)[1].strip()]
    last = tree.split("::")[-1].strip()
    if last == "self":
        return [prefix.split("::")[-1]]
    return [last]


def root_names(text):
    """The names the crate root declares or re-exports, None past a root glob."""
    names, depth, stmt = set(), 0, None
    for raw in text.splitlines():
        line = _code(raw)
        if stmt is not None:
            stmt += " " + line
        elif depth == 0 and re.match(r"^pub\s+use\b", line):
            stmt = line
        elif depth == 0:
            item = ROOT_ITEM.match(line)
            if item:
                names.add(item.group(1))
        if stmt is not None and ";" in stmt:
            leaves = _leaves(re.sub(r"^pub\s+use\s+", "", stmt.split(";", 1)[0]))
            if "*" in leaves:
                return None
            names |= set(leaves)
            stmt = None
        depth += line.count("{") - line.count("}")
    return names


def root_imports(body):
    """(line, name) for each name a Rust block imports from the root of `axess`."""
    lines = [_code(line) for line in body.splitlines()]
    code = "\n".join(lines)
    out = []
    for m in ROOT_USE.finditer(code):
        line = code.count("\n", 0, m.start())
        tree = code[m.end() :].split(";", 1)[0]
        inner = _braced(tree) if tree.lstrip().startswith("{") else None
        items = _split_top(inner) if inner is not None else [tree.strip()]
        for item in items:
            item = " ".join(item.split())
            # A path through a module (`authn::AuthnService`) is the module's
            # to answer; only a name taken from the root itself is judged.
            if "::" in item or "{" in item or item in ("self", "*"):
                continue
            name = item.split(" as ", 1)[0].strip()
            if NAME.match(name):
                out.append((line, name))
    return out
