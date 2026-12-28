"""2.0.0: the paragraphs of a page, each on one line.

A page shows a paragraph that is wrapped over ten lines as one, and a model reads it as one. Most rules look at a line, or at a
few beside it, and a sentence or a code span that is spread over them says nothing to them. `joined` gives the lines of a text in
which each paragraph stands on its first line, all other lines being empty, and for each of those the last one it stands for."""
from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from typing import NamedTuple

from spellwarden_scan import as_orders

NARROW = 60  # characters: a page that is wrapped at the usual width has one line of a paragraph below this, the last
LONG = 1600  # characters of one paragraph; a longer one is given in pieces that lie over each other
OVER = 60  # lines that two pieces share
_QUOTE = re.compile(r"\s{0,8}(?:>\s?){1,8}")
_ITEM = re.compile(r"\s{0,40}(?:[-*+]|\d{1,4}[.)])\s")
_APART = re.compile(r"\s{0,3}(?:#{1,6}(?:\s|$)|\|[^\n]*\|\s*$|```|~~~|(?:-\s?){3,}$|(?:\*\s?){3,}$|(?:_\s?){3,}$|=+\s*$|"
                    r"\[[^\]\n]{1,80}\]:\s)")


class Joined(NamedTuple):
    """The lines of a page, each paragraph on its first."""
    lines: list[str]
    last: dict[int, int]  # by the number of a paragraph's first line
    narrow: frozenset[int]  # those with two lines or more that are short


def _paragraphs(lines: Sequence[str], left_out: Collection[int]) -> list[list[tuple[int, str]]]:
    found: list[list[tuple[int, str]]] = [[]]
    fence = ""  # that is open in a quotation: the blocks of the page do not hold it
    for number, line in enumerate(lines, 1):
        text = line
        quoted = _QUOTE.match(line) if ">" in line[:9] else None
        if quoted is not None:
            text = line[quoted.end():]
            mark = text.strip()[:3]
            if fence or mark in ("```", "~~~"):
                fence = "" if fence and mark == fence else fence or mark
                if found[-1]:
                    found.append([])
                continue
        else:
            fence = ""
        if number in left_out or not text.strip() or _APART.match(text) is not None:
            if found[-1]:
                found.append([])
            continue
        if found[-1] and _ITEM.match(text) is not None:
            found.append([])
        found[-1].append((number, text.strip()))
    return found


def turned(lines: Sequence[str], left_out: Collection[int]) -> Joined | None:
    """The same of the paragraphs that `as_orders` can say as orders, those of one line too. None for a text without one."""
    out: dict[int, str] = {}
    last: dict[int, int] = {}
    for rows in _paragraphs(lines, left_out):
        if rows and sum(len(text) + 1 for _number, text in rows) <= LONG:
            if (orders := as_orders.turned(" ".join(text for _number, text in rows))) is not None:
                out[rows[0][0]], last[rows[0][0]] = orders, rows[-1][0]
    return Joined([out.get(number, "") for number in range(1, len(lines) + 1)], last, frozenset()) if out else None


def joined(lines: Sequence[str], left_out: Collection[int]) -> Joined | None:
    """`left_out`: the numbers of the lines that are code or settings. None for a text without a wrapped paragraph."""
    out: dict[int, str] = {}
    last: dict[int, int] = {}
    narrow: set[int] = set()
    for rows in _paragraphs(lines, left_out):
        begin = 0
        while begin < len(rows) - 1:
            size, end = 0, begin
            while end < len(rows) and (end == begin or size + len(rows[end][1]) < LONG):
                size += len(rows[end][1]) + 1
                end += 1
            if end - begin > 1:
                first = rows[begin][0]
                out[first], last[first] = " ".join(text for _number, text in rows[begin:end]), rows[end - 1][0]
                if sum(len(text) <= NARROW for _number, text in rows[begin:end]) > 1:
                    narrow.add(first)
            if end == len(rows):
                break
            begin = max(begin + 1, end - OVER, begin + (end - begin) // 2)  # half of a piece at most is read twice
    return Joined([out.get(number, "") for number in range(1, len(lines) + 1)], last, frozenset(narrow)) if out else None
