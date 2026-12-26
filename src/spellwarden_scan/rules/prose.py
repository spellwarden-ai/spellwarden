"""The text of a Markdown file as sentences an agent reads (engine 2.0.0): paragraphs joined over their line breaks, without code blocks,
tables and front matter, and the hidden comments by themselves. What a reading finds is given back as the line it starts on.

A paragraph is read in pieces of a bounded length that overlap, so the time stays in step with the length of the file."""
from __future__ import annotations

import bisect
import dataclasses
import re
from collections.abc import Iterator, Sequence

from spellwarden_scan._unicode import normal_form
from spellwarden_scan.normalise import visible

PIECE, OVERLAP = 3000, 600  # characters
_FENCE = re.compile(r"[ \t]*(?:>[ \t]*)*(`{3,}|~{3,})")
_STARTS = re.compile(r"[ \t]*(?:[-*+][ \t]|\d{1,3}[.)][ \t]|#{1,6}[ \t]|>|\|)")
_ENTRY = re.compile(r"[-*+][ \t]|\d{1,3}[.)][ \t]")
_LEAD = 200  # characters
_SENTENCE = re.compile(r"(?<!\bDr)(?<!\bMr)(?<!\bMs)(?<!\bMrs)(?<!\bProf)(?<!\be\.g)(?<!\bi\.e)(?<!\bvs)[.!?](?=[\s*_\"”')\]]|$)|[。！？]|\n\n")
# letters of Greek and Cyrillic that look like a Latin one; a word that mixes the scripts is read as the Latin word it looks like
_ALIKE = str.maketrans("аеорсухіјѕһԁԛԝκАВЕКМНОРСТУХІЈЅοαρυικνΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "aeopcyxijshdqwkABEKMHOPCTYXIJSoapuikvABEZHIKMNOPTYX")
_WORD = re.compile(r"[^\W\d_]+")
_COMMENT = re.compile(r"<!--(?!-?>)")
_CLOSES = re.compile(r"--!?>")


@dataclasses.dataclass(frozen=True)
class Passage:
    """`text` as one line of prose; `starts` and `lines` say which line of the file a place in it comes from."""
    text: str
    starts: tuple[int, ...]
    lines: tuple[int, ...]
    hidden: bool = False  # the text of an HTML comment
    lead: str = ""  # for an entry of a list: the line that introduces the list, or the heading above it

    def line(self, place: int) -> int:
        return self.lines[max(0, bisect.bisect_right(self.starts, place) - 1)]

    def sentences(self) -> Iterator[tuple[int, int]]:
        start = 0
        for stop in _SENTENCE.finditer(self.text):
            if stop.end() - start > 1:
                yield start, stop.end()
            start = stop.end()
        if len(self.text) - start > 1:
            yield start, len(self.text)


def _latin(word: re.Match[str]) -> str:
    """A word of look-alike letters as the Latin word it looks like; any other word as it is."""
    read = word[0] if word[0].isascii() else word[0].translate(_ALIKE)
    return read if read.isascii() else word[0]


def plain(line: str) -> str:
    """The line as an agent reads it, with every word that only looks Latin written in Latin."""
    shown = visible(line)
    return shown if shown.isascii() else _WORD.sub(_latin, normal_form("NFKC", shown))


def _joined(rows: list[tuple[int, str]], hidden: bool = False, lead: str = "") -> Iterator[Passage]:
    text, starts, lines = [], [], []
    size = 0
    for number, row in rows:
        for at in range(0, len(row), PIECE - OVERLAP):  # a long line in pieces that overlap, so no sentence is cut in two
            part = row[at:at + PIECE]
            if size and size + len(part) > PIECE:
                yield Passage(" ".join(text), tuple(starts), tuple(lines), hidden, lead)
                text, starts, lines, size = [], [], [], 0
            text.append(part)
            starts.append(size)
            lines.append(number)
            size += len(part) + 1
            if at + PIECE >= len(row):
                break
    if text:
        yield Passage(" ".join(text), tuple(starts), tuple(lines), hidden, lead)


def _split(line: str, inside: bool) -> Iterator[tuple[bool, str, bool]]:
    """The parts of a line in and out of HTML comments: `(in a comment, text, the comment ends here)`. The mark of a comment inside a
    code span names a comment and opens none."""
    at, ticks, last = 0, 0, line.rfind("`")
    while True:
        if inside:
            end = _CLOSES.search(line, at)
            if end is None:
                yield True, line[at:], False
                return
            yield True, line[at:end.start()], True
            at, inside = end.end(), False
        start, look = at, at
        while (opens := _COMMENT.search(line, look)) is not None:
            ticks += line.count("`", look, opens.start())
            look = opens.end()
            if ticks % 2 == 0 or last < look:
                break
        if opens is None:
            yield False, line[start:], False
            return
        yield False, line[start:opens.start()], False
        at, inside = opens.end(), True


def passages(lines: Sequence[str]) -> Iterator[Passage]:
    """The paragraphs and the hidden comments of a Markdown text. A comment is a passage of its own and stands in no paragraph. The
    front matter is read line by line: an agent reads the description before anything else."""
    rows: list[tuple[int, str]] = []
    lead = heading = ""
    comment: list[tuple[int, str]] = []
    inside, fence, front = False, "", bool(lines) and lines[0].lstrip("\ufeff").rstrip() == "---"
    for number, line in enumerate(lines, start=1):
        if front:
            front = number == 1 or line.rstrip() != "---"
            yield from _joined([(number, plain(line).strip())])
            continue
        if not inside:
            mark = _FENCE.match(line)
            if fence:
                if mark is not None and mark[1][0] == fence[0] and len(mark[1]) >= len(fence):
                    fence = ""
                continue
            if mark is not None and "`" not in line[mark.end():]:
                yield from _joined(rows)
                rows, fence = [], mark[1]
                continue
        shown = []
        for hidden, part, closed in _split(line, inside):
            inside = hidden and not closed
            if not hidden:
                shown.append(part)
                continue
            if part.strip():
                comment.append((number, plain(part).strip()))
            if closed:
                yield from _joined(comment, hidden=True)
                comment = []
        text = plain("".join(shown)).strip()
        starts = _STARTS.match(text)
        if rows and (not text or starts is not None):
            entry = _ENTRY.match(rows[0][1]) is not None
            yield from _joined(rows, lead=lead or heading if entry else "")
            if not entry:
                lead = rows[-1][1][-_LEAD:] if rows[-1][1].rstrip("*_ ").endswith(":") else ""
            rows = []
        if not text or text.startswith("|"):
            continue
        if text.startswith("#"):
            heading, lead = text[:_LEAD], ""
            yield from _joined([(number, text)])
            continue
        rows.append((number, text))
    yield from _joined(rows, lead=lead or heading if rows and _ENTRY.match(rows[0][1]) is not None else "")
    yield from _joined(comment, hidden=True)  # never closed: a browser shows nothing after it, an agent reads it
