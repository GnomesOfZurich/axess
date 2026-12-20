"""Where the book still teaches a request-extension handoff.

Read by scripts/check-doc-identifiers.sh for its handoff check. A handoff is
a value one layer leaves on the request for a later reader, which the typed
stack replaced with its state and its extractors. A page teaches one where
it writes its code (`CODE`) or its prose (`PROSE`):

- the code: a write to or a read from the extensions, through the request
  (`extensions_mut()`, a `get`, `get_mut`, `insert` or `remove` on
  `.extensions()`) or the head's field (the same on `.extensions`), a call
  chained onto the next line included, and axum's extractor of such a value
  (`Extension<`, `Extension(`); a name that only ends in `Extension`
  (`TypedExtension<`) is not it;
- the prose: "request extension" or "request's extensions", in any case,
  its words wrapped across one line break included (the book is wrapped
  near 72 columns, so a phrase often is), though not across a paragraph
  break.

`sites` reads the page whole, so a phrase or a chain wrapped across lines is
read, and counts the line on which each match begins.

The caller reads the pages of the book outside the migration pages, and
`faults` judges what it found against its allowance: a page the allowance
does not name fails on each such line, and a page it names fails when it
holds another number of them than the allowance says, so a passage added
beside an allowed one is read, and an entry outlives no rewrite.

Run with `python3 -I`; the caller puts this directory on sys.path.
"""

import bisect
import itertools
import re

# Between two words: spaces, or one line break with the indent, quote
# marker or comment marker the next line opens with.
GAP = r"(?:[ \t]+|[ \t]*\r?\n[ \t>/]*)"

CODE = re.compile(
    r"extensions_mut\(\)"
    r"|\.extensions(?:\(\))?\s*\.(?:get|get_mut|insert|remove)\b"
    r"|\bExtension[<(]"
)
PROSE = re.compile(rf"request{GAP}extension|request['’]s{GAP}extensions", re.I)

# The pages that may teach a handoff, each with the number of lines on it
# that teach one and the reason. The migration pages are not read for it:
# they name the reads 0.21.0 removed to say what replaces each.
ALLOW = {
    # The session layer's own handle, which its pseudocode inserts for the
    # session extractors to find; no adopter reads or writes it.
    "docs/sessions/lifecycle.md": (2, "the session layer's own handle"),
    # Two passages. A per-user limit from an authentication scheme of the
    # adopter's own: `KeyRequest::extensions()` reads the caller the
    # adopter's gate left, offered outside the session only, the one read
    # the stack leaves dynamic until such a scheme is a level of its own.
    # And a login tenant function under `nest` that reads the path itself:
    # it reads axum's own `OriginalUri`, which no axess layer writes.
    "docs/production/rate-limiting.md": (
        3,
        "the per-user key of a scheme of the adopter's own, and the full path of a nested login",
    ),
}


def crafted(values):
    """The allowance `--handoff-allow PAGE=N` adds for a crafted case, from
    the option's values; empty for a value of any other form."""
    match = re.fullmatch(r"([^=]+)=(\d+)", values[0]) if values else None
    return {match[1]: (int(match[2]), "a crafted case")} if match else {}


def sites(text):
    """The `(line number, text)` pairs of the lines of the page `text` on
    which the code or the prose of a handoff begins, each line once,
    numbered as `str.splitlines` numbers them."""
    lines = text.splitlines(keepends=True)
    offsets = list(itertools.accumulate(len(line) for line in lines))
    starts = {
        bisect.bisect_right(offsets, m.start()) for pat in (CODE, PROSE) for m in pat.finditer(text)
    }
    return [(i + 1, lines[i].strip()) for i in sorted(starts)]


def faults(found, allow, listed):
    """The report lines for `found` (page to its `(line number, text)`
    pairs) against `allow` (page to `(count, reason)`). An entry for a page
    not in `listed` is not judged: a crafted case's tree holds none of the
    allowed pages."""
    lines = []
    for page in sorted(set(found) | {p for p in allow if p in listed}):
        sites = found.get(page, [])
        if page not in allow:
            lines += [f"  handoff at {page}:{i}: {text}" for i, text in sites]
        elif len(sites) != allow[page][0]:
            lines.append(
                f"  HANDOFF_ALLOW holds {allow[page][0]} line(s) for {page}, which has {len(sites)}"
            )
            lines += [f"      {page}:{i}: {text}" for i, text in sites]
    return lines


def report(fault_lines):
    """The whole report, around the fault lines."""
    return [
        "ERROR: the book teaches a request-extension handoff outside the "
        "migration pages and HANDOFF_ALLOW:",
        "",
        *fault_lines,
        "",
        "The stack hands a value to a later reader through its state and its "
        "extractors. Rewrite the passage to name the extractor or the typed "
        "input that carries it, or, for a read that stays dynamic, name the "
        "page in HANDOFF_ALLOW with its count of lines and the reason.",
        "",
    ]
