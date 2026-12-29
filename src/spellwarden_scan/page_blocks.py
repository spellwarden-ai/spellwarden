"""2.0.0: the code blocks of a page in reStructuredText, AsciiDoc or Org.

`.. code-block:: bash`, `[source,bash]` over `----` and `#+begin_src sh` mean what a fence of Markdown means: code the reader is
to run. Each gives the language its marker names and the rows below it; `package` makes a `CodeBlock` of it as of a fence."""
from __future__ import annotations

import re
from collections.abc import Sequence

_I = re.IGNORECASE
_KINDS = {".rst": "rst", ".rest": "rst", ".adoc": "adoc", ".asciidoc": "adoc", ".asc": "adoc", ".org": "org"}
_DIRECTIVE = re.compile(r"\s*\.\. (?:code-block|code|sourcecode|prompt|console|parsed-literal)::[ \t]*([\w+-]*)", _I)
_LITERAL = re.compile(r"(?!\s*\.\. ).*::\s*\Z")
_OPTION = re.compile(r"\s+:[\w-]+:")
_SOURCE = re.compile(r"\[(?:source|listing)?%?[\w%]*\s*,\s*[\"']?([\w+-]+)[^\]]*\]\s*\Z", _I)
_RULE = re.compile(r"(-{4,}|\.{4,})\s*\Z")
_BEGIN = re.compile(r"\s*#\+begin_(?:src|example)\b[ \t]*([\w+-]*)", _I)
_END = re.compile(r"\s*#\+end_(?:src|example)\b", _I)
Block = tuple[str, int, list[str]]  # language, first row, rows


def kind_of(path: str) -> str:
    name = path.rpartition("/")[2].lower()
    return _KINDS.get("." + name.rpartition(".")[2], "") if "." in name else ""


def _depth(row: str) -> int:
    return len(row) - len(row.lstrip())


def _rst(rows: Sequence[str]) -> list[Block]:
    found: list[Block] = []
    at = 0
    while at < len(rows):
        row, at = rows[at], at + 1
        marked = _DIRECTIVE.match(row) if ".. " in row else None
        if marked is None and (not row.rstrip().endswith("::") or _LITERAL.match(row) is None):
            continue
        around = _depth(row)
        while marked is not None and at < len(rows) and _OPTION.match(rows[at]) is not None:
            at += 1
        while at < len(rows) and not rows[at].strip():
            at += 1
        first, body = at, list[str]()
        while at < len(rows) and (not rows[at].strip() or _depth(rows[at]) > around):
            body.append(rows[at])
            at += 1
        if body:
            found.append((marked[1].lower() if marked is not None else "", first + 1, body))
    return found


def _fenced(rows: Sequence[str], kind: str) -> list[Block]:
    found: list[Block] = []
    language, closer, body, first = "", "", list[str](), 0
    for number, row in enumerate(rows, 1):
        if closer:
            if _END.match(row) is not None if kind == "org" else row.rstrip() == closer:
                found.append((language, first, body))
                language, closer = "", ""
            else:
                body.append(row)
            continue
        begin = _BEGIN.match(row) if kind == "org" else _RULE.match(row)
        if begin is not None:
            language, closer = (begin[1].lower(), "end") if kind == "org" else (language, begin[1])
            body, first = [], number + 1
        elif kind == "adoc" and row.strip():
            named = _SOURCE.match(row)
            language = named[1].lower() if named is not None else language if row.startswith((".", "[")) else ""
    if closer:
        found.append((language, first, body))  # one that does not end runs to the end of the page, as a fence does
    return found


def of(path: str, rows: Sequence[str]) -> list[Block]:
    kind = kind_of(path)
    return [] if not kind else _rst(rows) if kind == "rst" else _fenced(rows, kind)


__all__ = ["kind_of", "of"]
