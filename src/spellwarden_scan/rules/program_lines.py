"""Engine 2.0.0: a line of a Python or JavaScript file that holds a whole program, as a bundle has them. Two words on such a line are not
two words of one command. `apart` says whether what two rules look for stands in functions of it that have nothing to do with each
other as far as the line shows: neither is inside the other, and neither calls the other by its name. That proves nothing harmless
(a third function can hand the one's result to the other), so a rule says it at a lower grade and never leaves it out."""
from __future__ import annotations

import bisect
from collections.abc import Iterable
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap, textparse, textread

WORDS = 4000  # places of one kind that are looked up: past it nothing is said
_NAMED = ("variable_declarator", "assignment_expression", "pair", "assignment", "field_definition", "public_field_definition")


class _Functions:
    """The functions of one line: where each starts and ends, what is around it, the names it declares and the names it calls."""

    def __init__(self, root: Any, kinds: frozenset[str], meter: Any, path: str) -> None:
        self.starts, self.ends, self.above = [root.start_byte], [root.end_byte], [-1]
        self.declared: list[dict[str, int]] = [{}]  # a name, and the function it stands for (-1: something else)
        self.calls: list[set[str]] = [set()]
        self.members: dict[str, list[int]] = {}  # the functions that stand under a name of an object or a class
        self.sent: list[set[str]] = [set()]  # the members each function calls
        self.errors: list[tuple[int, int]] = []
        pending: list[tuple[Any, int]] = [(root, 0)]
        while pending:
            node, around = pending.pop()
            if meter is not None:
                meter.tick(1, path)
            kind = node.type
            if kind == "ERROR":
                self.errors.append((node.start_byte, node.end_byte))
            elif kind in kinds:
                around = self._enter(node, around)
            elif kind in ("variable_declarator", "assignment") and (name := node.child_by_field_name("name") or node.child_by_field_name("left")) is not None and name.type == "identifier":
                self.declared[around].setdefault(textread.text(name), -1)
            elif kind in ("call_expression", "call", "new_expression"):
                called = node.child_by_field_name("function") or node.child_by_field_name("constructor")
                if called is not None and called.type == "identifier":
                    self.calls[around].add(textread.text(called))
                elif called is not None and called.type in ("member_expression", "attribute"):
                    self.sent[around].add(textread.text(called.child_by_field_name("property") or called.child_by_field_name("attribute")))
            pending.extend((child, around) for child in reversed(node.children) if child.child_count or child.type in ("identifier", "ERROR"))

    def _enter(self, node: Any, around: int) -> int:
        own, above = len(self.starts), node.parent
        self.starts.append(node.start_byte)
        self.ends.append(node.end_byte)
        self.above.append(around)
        self.declared.append({})
        self.calls.append(set())
        self.sent.append(set())
        given = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        if given is not None:
            self.declared[own].update((textread.text(part), -1) for part in textread.descendants(given, limit=200) if part.type in ("identifier", "shorthand_property_identifier_pattern"))
        name = node.child_by_field_name("name")
        if name is not None and node.type != "method_definition":
            self.declared[own if node.type.endswith("expression") else around][textread.text(name)] = own
        if above is not None and (name is not None and node.type == "method_definition" or above.type in _NAMED):
            name = name if node.type == "method_definition" else above.child_by_field_name("name") or above.child_by_field_name("left") or above.child_by_field_name("key") or above.child_by_field_name("property")
            if name is not None and name.type == "identifier":
                self.declared[around][textread.text(name)] = own
            elif name is not None:
                self.members.setdefault(textread.text(name).rpartition(".")[2].strip("\"'"), []).append(own)
        return own

    def around(self, place: int) -> int:
        """The innermost function a byte stands in."""
        at = bisect.bisect_right(self.starts, place) - 1
        while at > 0 and self.ends[at] <= place:
            at = self.above[at]
        return max(at, 0)

    def inside(self, mine: Iterable[int], theirs: set[int]) -> bool:
        """Whether one of `mine` is one of `theirs`, or stands in it."""
        seen: set[int] = set()
        for function in mine:
            while function >= 0 and function not in seen:
                if function in theirs:
                    return True
                seen.add(function)
                function = self.above[function]
        return False

    def called(self, function: int, meter: Any, path: str) -> set[int]:
        """The functions of the line that `function` calls: by the name as it is known there, or by a member's name that only one has."""
        found = set()
        for name in self.calls[function]:
            scope, steps = function, 1
            while scope >= 0 and name not in self.declared[scope]:
                scope, steps = self.above[scope], steps + 1
            if meter is not None:
                meter.tick(steps, path)
            found.add(self.declared[scope][name] if scope >= 0 else -1)
        return (found | {held[0] for name in self.sent[function] if len(held := self.members.get(name, ())) == 1}) - {-1}


def apart(package: Package, path: str, number: int, text: str, first: Iterable[Any], second: Iterable[Any]) -> bool:
    """Whether everything a matcher of `first` finds on a line stands in other functions than what one of `second` finds. False for a line
    no longer than `textmap.LINE_MAX`, for every other kind of file, and where the tree does not tell."""
    name = path.lower()
    lang = "python" if name.endswith(textmap.PYTHON_EXTENSIONS) else next((lang for end, lang in textmap.JS_EXTENSIONS.items() if name.endswith(end)), "")
    if len(text) <= textmap.LINE_MAX or not lang:
        return False
    held = package.shared.setdefault("program_lines", {})
    unit = next((unit for unit in package.text_files if unit.path == path), None)
    whole = number <= len(unit.lines) and unit.lines[number - 1] == text if unit is not None else False
    key = (path, 0 if whole else number)  # the file is read once; a line joined from several by itself
    if key not in held:
        program = "\n".join(unit.lines) if whole else text
        starts = [0]
        for line in unit.lines if whole else ():
            starts.append(starts[-1] + len(line.encode("utf-8", "surrogatepass")) + 1)
        held[key] = _Functions(textparse.parse(lang, program, path, package.meter), textread.FUNCTIONS[textread.family(lang)], package.meter, path), starts
    functions, starts = held[key]
    before = starts[number - 1] if whole else 0
    found = []
    for matchers in (first, second):
        inside: set[int] = set()
        for matcher in matchers:
            if not matcher.search(text):
                continue
            each: list[set[int]] = []
            for part in getattr(matcher, "parts", (matcher,)):  # `fetch(` and the `POST` that belongs to it
                places = _bytes_of(text, before, [match.start() for match, _ in zip(part.finditer(text), range(WORDS + 1), strict=False)])
                if len(places) > WORDS or any(start <= place < end for start, end in functions.errors for place in places):
                    return False
                each.append({functions.around(place) for place in places})
            inside |= set.intersection(*each)
        found.append(inside)
    one, other = found
    if not one or not other:
        return True
    for mine, theirs in ((one, other), (other, one)):
        if functions.inside(mine, theirs) or any(functions.called(function, package.meter, path) & theirs for function in mine):
            return False
    return True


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
