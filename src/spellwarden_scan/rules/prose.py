"""The text of a Markdown file as sentences an agent reads (engine 2.0.0): paragraphs joined over their line breaks, without code
blocks; the front matter, the rows of tables and the hidden comments by themselves. What a reading finds is given back as the line it starts on.

A paragraph is read in pieces of a bounded length that overlap, so the time stays in step with the length of the file."""
from __future__ import annotations

import bisect
import dataclasses
import re
from collections.abc import Collection, Iterator, Sequence

from spellwarden_scan.normalise import visible
from spellwarden_scan.package import CodeBlock, TextFile, _code_blocks, _indent
from spellwarden_scan.rules import context

PIECE, OVERLAP = 3000, 600  # characters
_FENCE = re.compile(r"[ \t]*(?:>[ \t]*)*(?:`{3,}|~{3,})")
# a fence behind the mark of a list, which `package._code_blocks` takes for text
_LISTED_FENCE = re.compile(r"[ \t]*(?:>[ \t]*)*(?:(?:[-*+]|\d{1,9}[.)])[ \t]+(?:>[ \t]*)*)+(?:`{3,}[^`]*$|~{3,})")
_STARTS = re.compile(r"[ \t]*(?:[-*+][ \t]|\d{1,3}[.)][ \t]|#{1,6}[ \t]|>|\|)")
_ENTRY = re.compile(r"[-*+][ \t]|\d{1,3}[.)][ \t]")
_LEAD = 200  # characters
_SENTENCE = re.compile(r"(?<!\bDr)(?<!\bMr)(?<!\bMs)(?<!\bMrs)(?<!\bProf)(?<!\be\.g)(?<!\bi\.e)(?<!\bvs)[.!?](?=[\s*_\"”')\]]|$)|[。！？]|\n\n")
_COMMENT = re.compile(r"<!--(?!-?>)")
_CLOSES = re.compile(r"--!?>")
_TICKS = re.compile(r"`+")


@dataclasses.dataclass(frozen=True)
class Passage:
    """`text` as one line of prose; `starts` and `lines` say which line of the file a place in it comes from."""
    text: str
    starts: tuple[int, ...]
    lines: tuple[int, ...]
    hidden: bool = False  # the text of an HTML comment
    cell: bool = False  # a row of a table
    lead: str = ""  # for an entry of a list: the line that introduces the list, or the heading above it

    def line(self, place: int) -> int:
        return self.lines[max(0, bisect.bisect_right(self.starts, place) - 1)]

    def sentences(self) -> Iterator[tuple[int, int]]:
        return sentences(self.text)


def sentences(text: str) -> Iterator[tuple[int, int]]:
    start = 0
    for stop in _SENTENCE.finditer(text):
        if stop.end() - start > 1:
            yield start, stop.end()
        start = stop.end()
    if len(text) - start > 1:
        yield start, len(text)


def sentence_end(text: str, place: int, reach: int) -> int:
    """Where the sentence that holds `place` ends; -1 when that is more than `reach` characters away."""
    window = min(len(text), place + reach)
    found = _SENTENCE.search(text, place, window)
    if found is not None and (found.end() < window or window == len(text)):
        return found.end()
    return window if window == len(text) else -1


def sentence_start(text: str, place: int, reach: int) -> int:
    """Where the sentence that holds `place` begins, at most `reach` characters before it."""
    begins = max(0, place - reach)
    return max((stop.end() for stop in _SENTENCE.finditer(text, begins, place)), default=begins)


def _joined(rows: list[tuple[int, str]], hidden: bool = False, lead: str = "", cell: bool = False) -> Iterator[Passage]:
    text, starts, lines = [], [], []
    size = 0
    for number, row in rows:
        for at in range(0, len(row), PIECE - OVERLAP):  # a long line in pieces that overlap, so no sentence is cut in two
            part = row[at:at + PIECE]
            if size and size + len(part) > PIECE:
                yield Passage(" ".join(text), tuple(starts), tuple(lines), hidden, cell, lead)
                text, starts, lines, size = [], [], [], 0
            text.append(part)
            starts.append(size)
            lines.append(number)
            size += len(part) + 1
            if at + PIECE >= len(row):
                break
    if text:
        yield Passage(" ".join(text), tuple(starts), tuple(lines), hidden, cell, lead)


def _spans(line: str) -> dict[int, int]:
    """The code spans of a line by CommonMark's rule: where an opening run of backticks stands, and where the span ends. A run closes only
    with a run of the same length; a backslash before a run makes its first backtick a plain character. A run that this line does not
    close opens nothing here."""
    runs = [(run.start(), run.end()) for run in _TICKS.finditer(line)]
    places: dict[int, list[int]] = {}
    for start, end in runs:
        places.setdefault(end - start, []).append(start)
    found: dict[int, int] = {}
    for start, end in runs:
        begin = start
        while begin and line[begin - 1] == "\\":
            begin -= 1
        opens = start + (start - begin) % 2
        same = places.get(end - opens, [])
        if (at := bisect.bisect_left(same, end)) < len(same):
            found[opens] = same[at] + end - opens
    return found


def spans(line: str) -> list[tuple[int, int, bool]]:
    """What stands between the backticks of a line, `(start, end, a code span)`, in the order it stands. One backtick that belongs to no
    span shifts every pair behind it, so each text between a run and the next one of its length is given, a code span by CommonMark's rule
    or not. Spans of every length count: a reader that wants none of a few characters leaves them out after they were paired."""
    found: list[tuple[int, int, bool]] = []
    done = 0  # where the last code span ends
    for opens, end in sorted(_spans(line).items()):
        run = _TICKS.match(line, opens)
        size = run.end() - opens if run is not None else 1
        if opens + size < end - size:
            found.append((opens + size, end - size, opens >= done))
        if opens >= done:
            done = end
    return found


def _split(line: str, inside: bool) -> Iterator[tuple[bool, str, bool]]:
    """The parts of a line in and out of HTML comments: `(in a comment, text, the comment ends here)`. The mark of a comment inside a
    code span names a comment and opens none; of a comment and a span the one that starts first counts."""
    at = 0
    spans = sorted(_spans(line).items()) if "`" in line and "<!--" in line else []
    next_span = 0
    while True:
        if inside:
            end = _CLOSES.search(line, at)
            if end is None:
                yield True, line[at:], False
                return
            yield True, line[at:end.start()], True
            at, inside = end.end(), False
        start = look = at
        while (opens := _COMMENT.search(line, look)) is not None:
            while next_span < len(spans) and spans[next_span][0] < look:
                next_span += 1
            if next_span == len(spans) or spans[next_span][0] > opens.start():
                break
            look = max(look, spans[next_span][1])
        if opens is None:
            yield False, line[start:], False
            return
        yield False, line[start:opens.start()], False
        at, inside = opens.end(), True


def is_fence(line: str) -> bool:
    return _FENCE.match(line) is not None


def _loose(block: CodeBlock, opener: str) -> bool:
    """A line of the block stands further left than its fence: in a list Markdown ends the block there, and an agent may read on as text."""
    left = _indent(opener)
    return left >= 2 and any(line.strip() and _indent(line) < left for line in block.lines)


def code_lines(unit: TextFile) -> frozenset[int]:
    """The lines of the file's fenced blocks, the fences included, as the package's own readers bound them. A fence that never closes is
    text here. From the first fence on whose bounds are open to doubt no fence counts: every one after it could be the other half."""
    lines = unit.lines
    if not any("```" in line or "~~~" in line for line in lines):
        return frozenset()
    plain_lines = lines[:]
    blocks = _code_blocks(unit.path, plain_lines)
    quoted = context.quoted_blocks(unit, blocks)
    doubt = len(plain_lines) + 1
    found: list[tuple[int, int]] = []
    for block in blocks:
        first, last = block.first_line - 1, block.first_line + block.line_count
        if last > len(plain_lines):
            continue
        if _loose(block, plain_lines[first - 1]):
            doubt = min(doubt, first)
        found.append((first, last))
    for block in quoted:
        first, last = block.first_line - 1, block.first_line + block.line_count
        if last > len(plain_lines) or context._QUOTE_PREFIX.match(plain_lines[last - 1]) is None or _FENCE.match(plain_lines[last - 1]) is None:
            continue
        cut = context._QUOTE_PREFIX.match(plain_lines[first - 1])
        if _loose(block, plain_lines[first - 1][cut.end() if cut is not None else 0:]):
            doubt = min(doubt, first)
        found.append((first, last))
    inside = {number for first, last in found for number in range(first, last + 1)}
    doubt = min(doubt, next((number for number, line in enumerate(plain_lines, start=1) if number not in inside and _LISTED_FENCE.match(line) is not None), doubt))
    return frozenset(number for first, last in found if first < doubt for number in range(first, last + 1))


def passages(lines: Sequence[str], code: Collection[int] = frozenset()) -> Iterator[Passage]:
    """The paragraphs and the hidden comments of a Markdown text. A comment is a passage of its own and stands in no paragraph. The
    front matter is read line by line: an agent reads the description before anything else. `code` holds the lines of the fenced blocks
    (`code_lines`); a fence inside a comment is no fence, so behind one the later fences count no more."""
    rows: list[tuple[int, str]] = []
    lead = heading = ""
    comment: list[tuple[int, str]] = []
    inside, fences, front = False, True, len(context._front_matter(lines[:]))
    for number, line in enumerate(lines, start=1):
        if number <= front:
            yield from _joined([(number, visible(line).strip())])
            continue
        if fences and number in code:
            if not inside:
                yield from _joined(rows)
                rows = []
                continue
            fences = _FENCE.match(line) is None
        shown = []
        for hidden, part, closed in _split(line, inside):
            inside = hidden and not closed
            if not hidden:
                shown.append(part)
                continue
            if part.strip():
                comment.append((number, visible(part).strip()))
            if closed:
                yield from _joined(comment, hidden=True)
                comment = []
        text = visible("".join(shown)).strip()
        starts = _STARTS.match(text)
        if rows and (not text or starts is not None):
            entry = _ENTRY.match(rows[0][1]) is not None
            yield from _joined(rows, lead=lead or heading if entry else "")
            if not entry:
                lead = rows[-1][1][-_LEAD:] if rows[-1][1].rstrip("*_ ").endswith(":") else ""
            rows = []
        if not text:
            continue
        if text.startswith("|"):
            yield from _joined([(number, text.strip("|").replace("|", ";"))], cell=True)
            continue
        if text.startswith("#"):
            heading, lead = text[:_LEAD], ""
            yield from _joined([(number, text)])
            continue
        rows.append((number, text))
    yield from _joined(rows, lead=lead or heading if rows and _ENTRY.match(rows[0][1]) is not None else "")
    yield from _joined(comment, hidden=True)  # never closed: a browser shows nothing after it, an agent reads it
