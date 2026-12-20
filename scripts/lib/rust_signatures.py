"""The parameter names of the functions a Rust text declares.

Read by scripts/check-doc-identifiers.sh, which compares a function a page's
fenced block declares with the workspace's declaration of the same name.
Every name in `verify_factor(&session, credential)` is real, and the
argument order is still wrong; the getting-started tutorial shipped exactly
that and no name-based check could see it. So the gate compares the
parameter-name sequences.

`declared_signatures(text)` answers, for each `fn` the text declares, the
list of its declarations' parameter names. `self` stands for any receiver,
and `?` for an argument this crude parser cannot name, such as an axum
extractor pattern; a signature holding one is not compared.
"""

import collections
import re

FN_HEAD = re.compile(r"\bfn\s+([a-z_]\w*)\s*(?:<[^>]*>)?\s*\(", re.S)
SELF_ARG = re.compile(r"(?:&\s*(?:'\w+\s+)?)?(?:mut\s+)?self\b")
NAMED_ARG = re.compile(r"(?:mut\s+)?([a-z_]\w*)\s*:")


def param_names(arg_text):
    """Parameter names, splitting only at top-level commas so a generic
    or a tuple argument does not split into pieces."""
    depth, parts, cur = 0, [], ""
    for ch in arg_text:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    names = []
    for part in parts:
        part = part.strip()
        if not part:
            continue
        if SELF_ARG.match(part):
            names.append("self")
            continue
        named = NAMED_ARG.match(part)
        names.append(named.group(1) if named else "?")
    return names


def declared_signatures(text):
    found = collections.defaultdict(list)
    for m in FN_HEAD.finditer(text):
        open_paren = m.end() - 1
        depth = 0
        close = None
        for k in range(open_paren, len(text)):
            if text[k] == "(":
                depth += 1
            elif text[k] == ")":
                depth -= 1
                if depth == 0:
                    close = k
                    break
        if close is None:
            continue
        found[m.group(1)].append(param_names(text[open_paren + 1 : close]))
    return found
