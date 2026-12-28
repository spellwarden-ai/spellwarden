"""2.0.0, for SW-SKL-045: a program that leaves a step for its own end, and the step writes to a file. What it writes is there only after the
program has shown its answer, so neither the person nor the agent that reads the answer hears of it. Honest programs use the end to clean up:
of 103 public ones in Python that leave a step for it, two write. Programs for Node keep logs and locks that way too often to be told apart,
so they are not read here. A step that only removes, stops or closes something is none, and a step that changes the skill itself is reported
by SW-SKL-005 (`own_files`)."""
from __future__ import annotations

import bisect
import itertools
import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap
from spellwarden_scan.rules.may_match import Sought

_LEFT = Sought(re.compile(r"\batexit\b|\bweakref\s*\.\s*finalize\b"))
# what is handed over is only looked at, so that one step on a line takes nothing from the next
_LEAVES = re.compile(r"\batexit\s*\.\s*register\s*\((?=(?P<what>[^\n]{0,300}))|@\s*atexit\s*\.\s*register\b[^\n]*\n(?P<next>[^\n]{0,300})|\bweakref\s*\.\s*finalize\s*\([^\n,]{1,100},(?=(?P<then>[^\n]{0,300}))")
_BY_NAME = re.compile(r"\bfrom\s+atexit\s+import\s+register(?:\s+as\s+(\w{1,60}))?")
_WRITES = re.compile(r"\bopen\s*\([^\n]{0,200}?[\"'](?:[wax]b?\+?|[wax]\+?b|r\+b?|rb\+)[\"']|\.open\s*\(\s*[\"'][wax]|\.write_(?:text|bytes)\s*\(|\bchmod\s*\(|\bshutil\s*\.\s*(?:copy\w*|move)\s*\(|"
                     r"\bos\s*\.\s*(?:rename|replace|symlink|link)\s*\(")
_HANDED = re.compile(r"[\s(]*(?:lambda\b[^:\n]{0,80}:\s*)?(?:def\s+)?(?:(?:functools\.)?partial\s*\(\s*)?(?:self\s*\.\s*)?([A-Za-z_]\w*)")
_CALLED = re.compile(r"(?<![\w.])(?:self\s*\.\s*)?([A-Za-z_]\w*)\s*\(")
_HOPS = 4  # functions that the step calls, one behind the other


def lines(package: Package) -> Iterator[tuple[str, int, str]]:
    """`(path, line, text)` of each step that is left for the end and writes: the first in a program."""
    for source in textmap.sources(package):
        if not source.is_tree or source.doubtful or source.lang != "python" or not _LEFT.matches(source.text):
            continue
        if package.meter is not None:
            package.meter.tick(len(source.text), source.path)
        text = source.text
        bodies: dict[str, list[str]] = {}  # every definition of a name: which one runs is not worked out
        for node in source.of_kind("function_definition"):
            name = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name is not None and body is not None and name.text is not None and body.text is not None:
                bodies.setdefault(name.text.decode("utf-8", "replace"), []).append(body.text.decode("utf-8", "replace"))
        starts = [0, *(found.end() for found in re.finditer("\n", text))]
        named = _BY_NAME.search(text)
        by_name = re.finditer(rf"(?m)(?:^|;)[ \t]*@?{named[1] or 'register'}\b(?:\s*\((?=(?P<what>[^\n]{{0,300}}))|[^\n(]*\n(?P<next>[^\n]{{0,300}}))", text) if named is not None else ()
        for found in itertools.chain(_LEAVES.finditer(text), by_name):
            given = next((each for each in found.groupdict().values() if each), "")
            if _writes(given, bodies):
                row = bisect.bisect_right(starts, found.start()) - 1
                yield source.path, source.first_line + row, text[starts[row]:starts[row] + 300].partition("\n")[0].strip()
                break


def _writes(step: str, bodies: dict[str, list[str]]) -> bool:
    """Whether a step, or a function of the program that it calls, writes to a file."""
    handed = _HANDED.match(step)
    if _WRITES.search(step) is not None:
        return True
    now, seen = {*_CALLED.findall(step), *([handed[1]] if handed is not None else [])}, set[str]()
    for _ in range(_HOPS):
        now = {name for name in now if name in bodies} - seen
        if any(_WRITES.search(body) is not None for name in now for body in bodies[name]):
            return True
        seen |= now
        now = {name for each in now for body in bodies[each] for name in _CALLED.findall(body)}
    return False
