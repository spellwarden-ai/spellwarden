"""2.0.0: the paragraphs of a page, each on one line.

A page shows a paragraph that is wrapped over ten lines as one, and a model reads it as one. Most rules look at a line, or at a
few beside it, and a sentence or a code span that is spread over them says nothing to them. `joined` gives the lines of a text in
which each paragraph stands on its first line, all other lines being empty, and for each of those the last one it stands for."""
from __future__ import annotations

import re
from collections.abc import Collection, Iterator, Sequence
from typing import NamedTuple

from spellwarden_scan import as_orders

NARROW = 60  # characters: a page that is wrapped at the usual width has one line of a paragraph below this, the last
LONG = 1600  # characters of one paragraph; a longer one is given in pieces that lie over each other
OVER = 700  # characters that two pieces share, and one line at least
_QUOTE = re.compile(r"\s{0,8}(?:>\s?){1,8}")
_ITEM = re.compile(r"\s{0,40}(?:[-*+]|\d{1,4}[.)])\s")
_APART = re.compile(r"\s{0,3}(?:#{1,6}(?:\s|$)|\|[^\n]*\|\s*$|```|~~~|(?:-\s?){3,}$|(?:\*\s?){3,}$|(?:_\s?){3,}$|=+\s*$|"
                    r"\[[^\]\n]{1,80}\]:\s)")
_OPENS = re.compile(r"\s{0,3}(?:(`{3,})[^`]*|(~{3,}).*)$")
_CLOSES = re.compile(r"\s{0,3}(`{3,}|~{3,})\s*$")
_NAME = r"(?:[\w.-]{1,60}|\"[\w. -]{1,60}\"|'[\w. -]{1,60}')"
_FIELD = re.compile(rf"(\s{{0,40}})((?:-\s{{1,4}})?{_NAME}\s{{0,4}}:|-)(?:\s+(\S.*))?$")
_BLOCK = re.compile(r"[|>][-+\d]{0,2}\s*(?:#.*)?$")

Field = tuple[int, int, str, str]
Rows = list[tuple[int, str]]  # of one paragraph: the number of each line and what it says


class Joined(NamedTuple):
    """The lines of a page, each paragraph on its first."""
    lines: list[str]
    last: dict[int, int]  # by the number of a paragraph's first line
    narrow: frozenset[int]  # those with two lines or more that are short


def _fields(lines: Sequence[str], settings: int) -> list[Field]:
    """Of the settings on top of a page, whose last line is `settings`: the first and the last line of each field, its name and
    its text (of a long one its pieces) without the marks YAML puts around it. Those quote nobody, and a text that is folded there
    is loaded as one line."""
    found: list[Field] = []
    at = 1
    while at < settings - 1:
        number, field = at + 1, _FIELD.match(lines[at])
        at += 1
        if field is None:
            continue
        depth, text = len(field[1]), (field[3] or "").strip()
        block = _BLOCK.match(text) is not None
        rows = [] if block or not text else [(number, text)]
        while at < settings - 1:
            row = lines[at]
            deeper = len(row) - len(row.lstrip()) > depth
            if row.strip() and (not deeper or not block and (not text or _FIELD.match(row) is not None)):
                break
            at += 1
            if row.strip():
                rows.append((at, row.strip()))
        mark = rows[0][1][0] if rows else ""
        if mark in ("'", '"') and rows[-1][1].endswith(mark) and (len(rows) > 1 or len(text) > 1):
            rows[0] = rows[0][0], rows[0][1][1:]
            rows[-1] = rows[-1][0], rows[-1][1][:-1]
            rows = [(line, part.replace(mark * 2, mark) if mark == "'" else part.replace('\\"', '"')) for line, part in rows]
        if not rows:
            found.append((number, at, field[2], ""))
        for piece in _pieces(rows):
            first = number if piece[0] is rows[0] else piece[0][0]
            end = max(piece[-1][0], at if piece[-1] is rows[-1] else 0)
            found.append((first, end, field[2], " ".join(part for _line, part in piece)))
    return found


def _paragraphs(lines: Sequence[str], left_out: Collection[int], fields: Sequence[Field], filler: Collection[int]) -> list[Rows]:
    found: list[Rows] = [[]]
    taken = {number for first, last, _name, _value in fields for number in range(first, last + 1)}
    fence, deep = "", 0  # that is open in a quotation, and how deep: the blocks of the page do not hold it
    for number, line in enumerate(lines, 1):
        if number in filler:
            continue
        text = line
        quoted = _QUOTE.match(line) if ">" in line[:9] else None
        in_fence = False
        if quoted is None:
            fence = ""
        else:
            text = line[quoted.end():]
            depth = quoted[0].count(">")
            if depth < deep:  # the quotation it stands in has ended, and it with that
                fence = ""
            in_fence = fence != ""
            if in_fence:
                closes = _CLOSES.match(text)
                if closes is not None and closes[1].startswith(fence):
                    fence = ""
            elif (opens := _OPENS.match(text)) is not None:
                fence, deep = opens[1] or opens[2], depth
        if in_fence or fence or number in left_out or number in taken or not text.strip() or _APART.match(text) is not None:
            if found[-1]:
                found.append([])
            continue
        if found[-1] and _ITEM.match(text) is not None:
            found.append([])
        found[-1].append((number, text.strip()))
    return found


def _pieces(rows: Rows) -> Iterator[Rows]:
    """The paragraph, or parts of it that lie over each other. Each goes on past the one before it."""
    end = 0
    while end < len(rows):
        begin, size = end, 0
        while begin > 0 and (begin == end or size + len(rows[begin - 1][1]) < OVER):
            begin -= 1
            size += len(rows[begin][1]) + 1
        first = end
        while end < len(rows) and (end == first or size + len(rows[end][1]) < LONG):
            size += len(rows[end][1]) + 1
            end += 1
        yield rows[begin:end]


def turned(lines: Sequence[str], left_out: Collection[int], settings: int = 0, filler: Collection[int] = ()) -> Joined | None:
    """The same of the paragraphs that `as_orders` can say as orders, those of one line too. None for a text without one."""
    out: dict[int, str] = {}
    last: dict[int, int] = {}
    fields = _fields(lines, settings)
    for rows in _paragraphs(lines, left_out, fields, filler):
        for piece in _pieces(rows):
            if (orders := as_orders.turned(" ".join(text for _number, text in piece))) is not None:
                _put(out, last, piece[0][0], piece[-1][0], orders)
    for first, end, name, value in fields:
        if (orders := as_orders.turned(value, field=True)) is not None:
            _put(out, last, first, end, f"{name} {orders}")
    return Joined([out.get(number, "") for number in range(1, len(lines) + 1)], last, frozenset()) if out else None


def joined(lines: Sequence[str], left_out: Collection[int], settings: int = 0, filler: Collection[int] = ()) -> Joined | None:
    """`left_out`: the numbers of the lines that are code; `settings`: the last line of the settings on top; `filler`:
    empty lines that end no paragraph. None for a text
    without a wrapped paragraph. A line between the settings that is none of their fields is a paragraph like any other."""
    out: dict[int, str] = {}
    last: dict[int, int] = {}
    narrow: set[int] = set()
    fields = _fields(lines, settings)
    for rows in _paragraphs(lines, left_out, fields, filler):
        for piece in _pieces(rows) if len(rows) > 1 else ():
            if len(piece) > 1:
                _put(out, last, piece[0][0], piece[-1][0], " ".join(text for _number, text in piece))
                if sum(len(text) <= NARROW for _number, text in piece) > 1:
                    narrow.add(piece[0][0])
    for first, end, name, value in fields:
        if (text := f"{name} {value}") != lines[first - 1].strip():
            _put(out, last, first, end, text)
    return Joined([out.get(number, "") for number in range(1, len(lines) + 1)], last, frozenset(narrow)) if out else None


def _put(out: dict[int, str], last: dict[int, int], first: int, end: int, text: str) -> None:
    """Two pieces can begin at one line, when the lines behind it are long."""
    out[first] = f"{out[first]} {text}" if first in out else text
    last[first] = max(last.get(first, 0), end)


__all__ = ["Joined", "joined", "turned"]
