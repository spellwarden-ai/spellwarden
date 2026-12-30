"""Engine 2.0.0: a line of a Python or JavaScript file that holds a whole program, as a bundle has them. Two words on such a line are not
two words of one command. `apart` says whether what two rules look for stands in different functions of it. That proves nothing harmless
(one function can hand its result to the other), so a rule says it at a lower grade and never leaves it out."""
from __future__ import annotations

import bisect
from collections.abc import Iterable
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap, textparse, textread

WORDS = 4000  # places of one kind that are looked up: more is not decided


class _Spans:
    """The functions of a file, each with what is around it, and the ranges its grammar does not read; from one pass over the tree."""

    def __init__(self, root: Any, kinds: frozenset[str], meter: Any, path: str) -> None:
        self.starts, self.ends, self.above = [root.start_byte], [root.end_byte], [-1]
        self.errors: list[tuple[int, int]] = []  # by their start, none inside another
        pending: list[tuple[Any, int]] = [(root, 0)]
        while pending:
            node, around = pending.pop()
            if meter is not None:
                meter.tick(1, path)
            if node.type == "ERROR" or node.is_missing:
                self.errors.append((node.start_byte, max(node.end_byte, node.start_byte + 1)))
                continue
            if node.type in kinds and node is not root:
                self.starts.append(node.start_byte)
                self.ends.append(node.end_byte)
                self.above.append(around)
                around = len(self.starts) - 1
            pending.extend((child, around) for child in reversed(node.children) if child.child_count or child.type == "ERROR" or child.is_missing)

    def function(self, place: int) -> int:
        """The innermost function a byte stands in: 0 for none, -1 where the grammar does not read the text."""
        at = bisect.bisect_right(self.errors, (place, 1 << 62)) - 1
        if at >= 0 and self.errors[at][1] > place:
            return -1
        at = bisect.bisect_right(self.starts, place) - 1
        while at > 0 and self.ends[at] <= place:
            at = self.above[at]
        return max(at, 0)

    def holds(self, some: set[int], others: set[int], meter: Any, path: str) -> bool:
        """Whether one of `some` is one of `others`, or stands in it."""
        seen: set[int] = set()
        for function in others:
            while function >= 0 and function not in seen:
                if meter is not None:
                    meter.tick(1, path)
                if function in some:
                    return True
                seen.add(function)
                function = self.above[function]
        return False


def apart(package: Package, path: str, number: int, text: str, first: Iterable[Any], second: Iterable[Any]) -> bool:
    """Whether everything a matcher of `first` finds on a line stands in other functions than what one of `second` finds, and none of
    them stands in another. False for a line no longer than `textmap.LINE_MAX`, for every other kind of file, and whenever the tree does
    not tell: a place it does not read, one outside every function, or too many."""
    name = path.lower()
    lang = "python" if name.endswith(textmap.PYTHON_EXTENSIONS) else next((lang for end, lang in textmap.JS_EXTENSIONS.items() if name.endswith(end)), "")
    if len(text) <= textmap.LINE_MAX or not lang:
        return False
    unit = next((unit for unit in package.text_files if unit.path == path), None)
    whole = unit is not None and number <= len(unit.lines) and unit.lines[number - 1] == text
    lines = unit.lines if whole and unit is not None else [text]
    held = package.shared.setdefault("program_lines", {})
    key = (path, 0 if whole else number)  # the file is read once; a line joined from several by itself
    if key not in held:
        starts = [0]
        for line in lines:
            starts.append(starts[-1] + len(line.encode("utf-8", "surrogatepass")) + 1)
        held[key] = _Spans(textparse.parse(lang, "\n".join(lines), path, package.meter), textread.FUNCTIONS[textread.family(lang)], package.meter, path), starts
    spans, starts = held[key]
    before = starts[number - 1] if whole else 0
    found: list[set[int]] = []
    for matchers in (first, second):
        inside: set[int] = set()
        for matcher in matchers:
            if not matcher.search(text):
                continue
            for part in getattr(matcher, "parts", (matcher,)):  # `fetch(` and the `POST` that belongs to it
                places = [match.start() for match, _ in zip(part.finditer(text), range(WORDS + 1), strict=False)]
                if package.meter is not None:
                    package.meter.tick(len(places), path)
                if len(places) > WORDS:
                    return False
                inside |= {spans.function(place) for place in _bytes_of(text, before, places)}
        if not inside or min(inside) < 1:
            return False
        found.append(inside)
    one, other = found
    return not spans.holds(one, other, package.meter, path) and not spans.holds(other, one, package.meter, path)


def _bytes_of(text: str, before: int, places: list[int]) -> list[int]:
    """Where characters of a line stand in the bytes of its file; `places` rise."""
    if text.isascii():
        return [before + place for place in places]
    found, at, size = [], 0, before
    for place in places:
        size += len(text[at:place].encode("utf-8", "surrogatepass"))
        at = place
        found.append(size)
    return found
