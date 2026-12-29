"""2.0.0: the code blocks of a page in reStructuredText, AsciiDoc or Org.

`.. code-block:: bash`, `[source,bash]` over `----` and `#+begin_src sh` mean what a fence of Markdown means: code the reader is
to run. Each gives the language its marker names and the rows below it; `package` makes a `CodeBlock` of it as of a fence."""
from __future__ import annotations

import re
from collections.abc import Sequence

_I = re.IGNORECASE
_KINDS = {".rst": "rst", ".rest": "rst", ".adoc": "adoc", ".asciidoc": "adoc", ".asc": "adoc", ".org": "org"}
_DIRECTIVE = re.compile(r"\s*\.\.[ \t]+(?:code-block|code|sourcecode|prompt|console|parsed-literal)[ \t]?::[ \t]*([\w+-]*)", _I)
_LITERAL = re.compile(r"(?!\s*\.\.[ \t]).*::\s*\Z")
_OPTION = re.compile(r"\s+:[\w-]+:")
_SOURCE = re.compile(r"\[(?:source|listing)?%?[\w%]*\s*,\s*[\"']?([\w+-]+)[^\]]*\]\s*\Z", _I)
_RULE = re.compile(r"(-{4,}|\.{4,})\s*\Z")
_BEGIN = re.compile(r"\s*#\+begin_(src|example)\b[ \t]*([\w+-]*)", _I)
_END = re.compile(r"\s*#\+end_(src|example)\b", _I)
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
        marked = _DIRECTIVE.match(row) if ".." in row else None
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


def _closes(row: str, kind: str) -> str:
    """The block that a row can end: its line of dashes or dots, or the word behind `#+end_`."""
    if kind == "org":
        end = _END.match(row)
        return end[1].lower() if end is not None else ""
    return row.rstrip()


def _named(row: str, language: str) -> str:
    """The language that the next block has after this row of AsciiDoc: `[source,sh]`, then perhaps its title or an empty row."""
    if not row.strip():
        return language
    named = _SOURCE.match(row)
    return named[1].lower() if named is not None else language if row.startswith((".", "[")) else ""


def _by_a_title(rows: Sequence[str], at: int) -> bool:
    """Whether the dashes on a row can be the line below a title: AsciiDoc takes them for it if both are of about one length."""
    above = rows[at - 1].rstrip() if at else ""
    return rows[at].startswith("-") and re.search(r"[^\W_]", above) is not None and abs(len(above) - len(rows[at].rstrip())) < 2


def _fenced(rows: Sequence[str], kind: str) -> list[Block]:
    """The blocks between two marks. Where a mark can be the line below a title too, which of the marks behind it begin a block
    and which end one is open, so from there on each stretch between two marks is read as a block."""
    found: list[Block] = []
    last = {closer: at for at, row in enumerate(rows) if (closer := _closes(row, kind))}
    language, open_to_the_end, each_stretch, at = "", False, False, 0
    while at < len(rows):
        row, at = rows[at], at + 1
        begin = _BEGIN.match(row) if kind == "org" else _RULE.match(row)
        if begin is None:
            language = _named(row, language) if kind == "adoc" else ""
            continue
        closer, said = (begin[1].lower(), begin[2].lower()) if kind == "org" else (begin[1], language)
        language, first, ends = "", at, last.get(closer, -1) >= at
        title = kind == "adoc" and _by_a_title(rows, at - 1)
        each_stretch = each_stretch or title and ends
        if each_stretch:
            while at < len(rows) and _RULE.match(rows[at]) is None:
                language, at = _named(rows[at], language), at + 1
            found.append((said, first + 1, list(rows[first:at])))
        elif ends:
            while _closes(rows[at], kind) != closer:
                at += 1
            found.append((said, first + 1, list(rows[first:at])))
            at += 1
        elif not title or rows[at - 2].startswith((".", "[", "//")):
            if not open_to_the_end:  # it never ends: it runs to the end of the page, and the blocks in it are read too
                found.append((said, at + 1, list(rows[at:])))
            open_to_the_end = True
    return found


_TICKS = re.compile(r"(`{3,})[ \t]*([\w+-]*)[^`]*\Z")
_ANY_SOURCE = re.compile(r"\[(?:source|listing)\b[^\]]*\]\s*\Z", _I)


def _without_rules(rows: Sequence[str]) -> list[Block]:
    """The other two forms of AsciiDoc: a fence of backticks, and the paragraph right below `[source,sh]`. They are read
    beside the blocks between two marks."""
    found: list[Block] = []
    at = 0
    while at < len(rows):
        row, at = rows[at], at + 1
        ticks = _TICKS.match(row)
        if ticks is not None:
            first = at
            while at < len(rows) and rows[at].rstrip() != ticks[1]:
                at += 1
            found.append((ticks[2].lower(), first + 1, list(rows[first:at])))
            at += 1
        elif _SOURCE.match(row) is not None or _ANY_SOURCE.match(row) is not None:
            named = _SOURCE.match(row)
            while at < len(rows) and (not rows[at].strip() or rows[at].startswith((".", "[")) and _RULE.match(rows[at]) is None):
                named, at = _SOURCE.match(rows[at]) or named, at + 1
            first = at
            while at < len(rows) and rows[at].strip() and _RULE.match(rows[at]) is None and _TICKS.match(rows[at]) is None:
                at += 1
            if at > first:
                found.append((named[1].lower() if named is not None else "", first + 1, list(rows[first:at])))
    return found


def of(path: str, rows: Sequence[str]) -> list[Block]:
    kind = kind_of(path)
    if kind == "adoc":
        return [*_fenced(rows, kind), *_without_rules(rows)]
    return [] if not kind else _rst(rows) if kind == "rst" else _fenced(rows, kind)


__all__ = ["kind_of", "of"]
