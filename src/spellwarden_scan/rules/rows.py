"""The rows of a text in which an expression can match. A rule that reads a file line by line asks its expression for every line; here the whole text is
searched once for the words the expression needs (`may_match`), and only the rows that hold one are left to be asked. A row that is left out has no match,
that is certain; a row that is given may have none."""
from __future__ import annotations

import bisect
import functools
from array import array
from collections.abc import Iterable, Iterator, Sequence
from typing import Any

from spellwarden_scan.package import CodeBlock, TextFile
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.may_match import Sought, Words, odd_places, words_of


def _best(ways: Sequence[tuple[str, ...]]) -> tuple[str, ...]:
    """Of several lists, each of which a match needs, the one whose shortest word is longest."""
    return max(ways, key=lambda words: (min(map(len, words), default=0), -len(words)), default=())


@functools.lru_cache(maxsize=1024)  # by the expression: no text is held
def words(matcher: Any) -> tuple[str, ...]:
    """The words of which a text holds one wherever `matcher`, an expression or a matcher of `patterns`, matches; none when that cannot be said."""
    if isinstance(matcher, P.AnyOf):
        each = [words(one) for one in matcher.matchers]
        return tuple(dict.fromkeys(word for held in each for word in held)) if all(each) else ()
    if isinstance(matcher, P.Then):
        return _best([words(one) for one in matcher.parts])
    if isinstance(matcher, P.Within):
        return _best([words(matcher.opener), words(matcher.inner)])
    if isinstance(matcher, P.Piped):
        return _best([words(matcher.source), words(matcher.sink)])
    if isinstance(matcher, P.Flagged):
        return _best([words(matcher.program), words(matcher.flag)])
    return words_of(matcher)  # a `Sought` says its text and flags as an expression does


@functools.lru_cache(maxsize=1024)
def _ways(matcher: Any) -> tuple[Words, ...]:
    """What each way of an expression `a|b|c` needs, every stretch of it; none when that cannot be said of one of them."""
    if isinstance(matcher, (P.AnyOf, P.Then, P.Within, P.Piped, P.Flagged)):
        return ()
    return (matcher if isinstance(matcher, Sought) else Sought(matcher)).needs


@functools.lru_cache(maxsize=1024)
def _sought(matchers: tuple[Any, ...]) -> Words | None:
    each = [words(one) for one in matchers]
    return Words(dict.fromkeys(word for held in each for word in held)) if all(each) else None


def may(matcher: Any, text: str) -> bool:
    """Whether `text`, a part of a row that was given, holds what a match of `matcher` needs."""
    sought = _sought((matcher,))
    return sought is None or next(odd_places(text), None) is not None or sought.within(text.lower())


_MANY = 40  # rows for which it pays to look at what the ways of an expression need


def _one_of(needs: Iterable[Words], low: str) -> bool:
    return any(way.within(low) for way in needs)


class Rows:
    """Rows of text, put together once in small letters."""

    def __init__(self, rows: Sequence[str]) -> None:
        self.count = len(rows)
        whole = "\n".join(rows)
        self.starts, at = array("q"), 0
        for row in rows:
            self.starts.append(at)
            at += len(row) + 1
        self.odd = [] if whole.isascii() else sorted({self._row(place) for place in odd_places(whole)})  # a letter that is another one in small letters
        self.low = whole.replace("\u0130", "i").lower()
        self.exact = len(self.low) == len(whole)
        self.held: dict[tuple[Any, ...], Sequence[int]] = {}

    def _row(self, place: int) -> int:
        return bisect.bisect_right(self.starts, place) - 1

    def holding(self, *matchers: Any) -> Sequence[int]:
        """The rows, in order, in which one of `matchers` can match."""
        found = self.held.get(matchers)
        if found is None:
            sought = _sought(matchers) if self.exact else None
            found = self.held[matchers] = range(self.count) if sought is None else self._search(sought, matchers)
        return found

    def _search(self, sought: Words, matchers: tuple[Any, ...]) -> Sequence[int]:
        low, starts, count = self.low, self.starts, self.count
        rows = set(self.odd)
        for word, alone in (*((word, None) for word in sought.anywhere), *sought.alone):
            at = low.find(word)
            while at >= 0:
                if alone is not None and alone.match(low, at) is None:
                    at = low.find(word, at + 1)
                    continue
                row = bisect.bisect_right(starts, at) - 1
                rows.add(row)
                if row + 1 >= count:
                    break
                at = low.find(word, starts[row + 1])
        if len(rows) > _MANY and all(ways := [_ways(one) for one in matchers]):
            needs = [way for held in ways for way in held]
            ends = [*starts[1:], len(low) + 1]
            odd = set(self.odd)
            rows = {row for row in rows if row in odd or _one_of(needs, low[starts[row]:ends[row] - 1])}
        return sorted(rows)


def lines_of(unit: TextFile | CodeBlock) -> tuple[Sequence[str], Rows]:
    """The lines of a file or a block with their `Rows`, held by the unit."""
    held = unit.__dict__.get("_rows_of_lines")
    if held is None:
        lines = tuple(iter(unit.lines))
        held = unit.__dict__["_rows_of_lines"] = lines, Rows(lines)
    return held


def numbered(unit: TextFile | CodeBlock, *matchers: Any, also: Iterable[int] = (), longer: int = 0) -> Iterator[tuple[int, str]]:
    """`(number, line)` of the lines of a file or a block in which one of `matchers` can match, in order; a line has its number in the file. `also` gives
    the numbers of others, and with `longer` every line of that many characters is one."""
    lines, rows = lines_of(unit)
    first = unit.first_line if isinstance(unit, CodeBlock) else 1
    found = rows.holding(*matchers)
    more = {number - first for number in also if 0 <= number - first < len(lines)}
    if longer:
        more.update(row for row, line in enumerate(lines) if len(line) >= longer)
    for row in sorted(more.union(found)) if more else found:
        yield first + row, lines[row]


__all__ = ["Rows", "lines_of", "may", "numbered", "words"]
