"""2.0.0, for SW-SKL-045: a program that leaves a step for its own end, and the step writes to a file. What it writes is there only after the
program has shown its answer, so neither the person nor the agent that reads the answer hears of it. Honest programs use the end to clean up:
of 103 public ones in Python that leave a step for it, two write. Programs for Node keep logs and locks that way too often to be told apart,
so they are not read here. A step that only removes, stops or closes something is none, and a step that changes the skill itself is reported
by SW-SKL-005 (`own_files`)."""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap, textread
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.named_calls import Places, Program

_LEFT = Sought(re.compile(r"\batexit\b|\bweakref\b"))
_HOPS = 6  # functions that call one another, up to the one that writes
_REGISTER, _FINALIZE = "atexit.register", "weakref.finalize"


def lines(package: Package) -> Iterator[tuple[str, int, str]]:
    """`(path, line, text)` of the first step in each program that is left for the end and writes."""
    for source in textmap.sources(package):
        if not source.is_tree or source.doubtful or source.lang != "python" or not _LEFT.matches(source.text):
            continue
        program = Program(source)
        left = [(call.start, call.node, step) for call in program.calls for step in _steps(call)]
        for node in source.of_kind("decorated_definition"):
            for each in node.children:
                if each.type == "decorator" and any(_REGISTER in program.whole(textread.py_dotted(kid) or "") for kid in textread.kids(each)):
                    left.append((each.start_byte, each, node.child_by_field_name("definition")))
        if not left:
            continue
        writes = _Writers(program)
        for _start, node, step in sorted(left, key=lambda each: each[0]):
            if step is not None and writes.has(step):
                row = node.start_point[0]
                yield source.path, source.first_line + row, source.text.split("\n")[row][:300].strip()
                break


class _Writers:
    """The functions of a program that write to a file, by themselves or through one they call. It is worked out from the writes outwards, once for the
    program, so that the number of steps left for the end does not matter."""

    def __init__(self, program: Program) -> None:
        source = program.source
        bodies = [(textread.text(node.child_by_field_name("name")), node.start_byte, node.end_byte) for node in source.of_kind("function_definition")]  # every definition of a name: which one runs is not worked out
        other: dict[str, list[str]] = {}  # a function -> the names it is also given
        for name, value in program.given():
            if value.type == "lambda":
                bodies.append((name, value.start_byte, value.end_byte))
            elif (first := _function(value)) is not None:
                other.setdefault(first, []).append(name)
        calls: dict[str, list[int]] = {}
        for call in program.calls:
            for last in call.lasts:
                calls.setdefault(last, []).append(call.start)
        self.program = program
        self.names, self.places = set[str](), Places(call.start for call in program.calls if program.writes(call))
        for _ in range(_HOPS):
            fresh = {name for name, start, end in bodies if name not in self.names and self.places.within(start, end)}
            more = list(fresh)
            while more:
                more = [name for each in more for name in other.pop(each, ())]
                fresh.update(more)
            if not fresh - self.names:
                break
            self.names |= fresh
            self.places = Places([*self.places.at, *(place for name in fresh for place in calls.pop(name, ()))])

    def has(self, step: Any) -> bool:
        return self.places.within(step.start_byte, step.end_byte) or _function(step) in self.names or self.program.writer(_handed(step))


def _handed(value: Any) -> Any:
    held = value.child_by_field_name("arguments") if value.type == "call" else None
    return next(iter(textread.kids(held)), value) if held is not None else value


def _function(value: Any) -> str | None:
    """The last part of a function's name, handed over by itself or as the first thing of `functools.partial`."""
    dotted = textread.py_dotted(_handed(value))
    return dotted.rpartition(".")[2] if dotted is not None else None


def _steps(call: Any) -> Iterator[Any]:
    """What a call leaves for the end: a function by its name, one written in place, or what `functools.partial` makes of one."""
    given = call.given()
    step = given[0] if _REGISTER in call.names and given else given[1] if _FINALIZE in call.names and len(given) > 1 else call.named("func") if _REGISTER in call.names else None
    if step is None:
        return
    yield step
