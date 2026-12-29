"""No regular expression of the scanner takes exponential time. A repetition such as `(?:a|a b?|b){0,30}` can read one text in many ways, and when the
rest of the expression then fails, every way is tried. For each long repetition the test makes texts out of the expression itself, repeats them and
adds an end that fits nothing. An expression that is hit needs steps that exclude each other, or an atomic step: `(?>...)`."""
from __future__ import annotations

import importlib
import pkgutil
import random
import re
import signal
import sys
from re import _constants as c, _parser

import pytest

import spellwarden_scan
from spellwarden_scan.rules.may_match import Later, Sought

TRIES, TEXT, SECONDS = 40, 1500, 3.0
CHARACTERS = "a1 -_,.\"'`/=(:|b"
KINDS = {c.CATEGORY_DIGIT: r"\d", c.CATEGORY_SPACE: r"\s", c.CATEGORY_WORD: r"\w", c.CATEGORY_NOT_DIGIT: r"\D", c.CATEGORY_NOT_SPACE: r"\S", c.CATEGORY_NOT_WORD: r"\W"}
SINGLE = (c.IN, c.LITERAL, c.ANY, c.NOT_LITERAL)


def _one_of(items, rng: random.Random) -> str:
    def holds(char: str) -> bool:
        return any(op is c.LITERAL and chr(value) == char or op is c.RANGE and value[0] <= ord(char) <= value[1] or op is c.CATEGORY and re.match(KINDS[value], char) is not None
                   for op, value in items)

    without = any(op is c.NEGATE for op, _value in items)
    fitting = [char for char in CHARACTERS if holds(char) != without]
    if fitting:
        return rng.choice(fitting)
    return next((chr(value if op is c.LITERAL else value[0]) for op, value in items if op in (c.LITERAL, c.RANGE)), "z")


def _text(steps, rng: random.Random, groups: dict[int, str]) -> str:
    """A text that the steps of an expression accept, but for what stands in its look-arounds."""
    parts = []
    for op, value in steps:
        if op is c.LITERAL:
            parts.append(chr(value))
        elif op is c.NOT_LITERAL:
            parts.append("a" if value != ord("a") else "b")
        elif op is c.ANY:
            parts.append(rng.choice(CHARACTERS))
        elif op is c.IN:
            parts.append(_one_of(value, rng))
        elif op is c.BRANCH:
            parts.append(_text(rng.choice(value[1]), rng, groups))
        elif op is c.SUBPATTERN:
            groups[value[0]] = _text(value[3], rng, groups)
            parts.append(groups[value[0]])
        elif op is c.ATOMIC_GROUP:
            parts.append(_text(value, rng, groups))
        elif op in (c.MAX_REPEAT, c.MIN_REPEAT, c.POSSESSIVE_REPEAT):
            least, most = int(value[0]), int(value[1])
            parts.append("".join(_text(value[2], rng, groups) for _ in range(min(most, least + rng.choice((0, 0, 1, 2))))))
        elif op is c.GROUPREF:
            parts.append(groups.get(value, ""))
    return "".join(parts)


def _long_repetitions(steps, before=()):
    """The steps before each repetition of ten or more, and the steps it repeats."""
    steps = list(steps)
    for at, (op, value) in enumerate(steps):
        so_far = before + tuple(steps[:at])
        if op in (c.MAX_REPEAT, c.MIN_REPEAT):
            if int(value[1]) >= 10 and not (len(value[2]) == 1 and value[2][0][0] in SINGLE):
                yield so_far, value[2]
            yield from _long_repetitions(value[2], so_far)
        elif op is c.SUBPATTERN:
            yield from _long_repetitions(value[3], so_far)
        elif op is c.ATOMIC_GROUP:
            yield from _long_repetitions(value, so_far)
        elif op is c.BRANCH:
            for branch in value[1]:
                yield from _long_repetitions(branch, so_far)
        elif op in (c.ASSERT, c.ASSERT_NOT):
            yield from _long_repetitions(value[1], so_far)


def _stop(*_signal):
    raise TimeoutError


def explodes(pattern: str, flags: int, tries: int = TRIES) -> str | None:
    """The start of a short text on which the expression does not end in time, or None."""
    expression, rng = re.compile(pattern, flags), random.Random(1)
    for before, repeated in _long_repetitions(_parser.parse(pattern, flags)):
        for _try in range(tries):
            groups: dict[int, str] = {}
            head = _text(before, rng, groups)
            unit = "".join(_text(repeated, rng, groups) for _ in range(rng.choice((1, 1, 2, 3))))
            if not unit:
                continue
            text = (head + unit * max(2, min(40, 1200 // len(unit))))[:TEXT] + rng.choice(("\0", "!\0", " \0", '"\0'))
            signal.setitimer(signal.ITIMER_REAL, SECONDS)
            try:
                expression.search(text)
            except TimeoutError:
                return text[:120]
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
    return None


def _expressions() -> dict[tuple[str, int], str]:
    """Every expression that a module of the scanner holds under a name, alone or in a list or a table, with the module's name."""
    found: dict[tuple[str, int], str] = {}

    def add(value, name: str) -> None:
        if isinstance(value, re.Pattern) and isinstance(value.pattern, str):
            found.setdefault((value.pattern, value.flags & ~re.UNICODE), name)
        elif isinstance(value, Sought):
            add(value.expression, name)
        elif isinstance(value, Later):
            add(value.made, name)
        elif isinstance(value, (list, tuple, set, frozenset)):
            for each in value:
                add(each, name)
        elif isinstance(value, dict):
            for each in value.values():
                add(each, name)

    for module in pkgutil.walk_packages(spellwarden_scan.__path__, "spellwarden_scan."):
        loaded = importlib.import_module(module.name)
        for name, value in vars(loaded).items():
            add(value, f"{module.name}.{name}")
    return found


@pytest.fixture
def clock():
    if not hasattr(signal, "setitimer") or sys.implementation.name != "cpython":
        pytest.skip("needs a timer that interrupts an expression")
    before = signal.signal(signal.SIGALRM, _stop)
    yield
    signal.signal(signal.SIGALRM, before)


@pytest.mark.usefixtures("clock")
@pytest.mark.parametrize("pattern", [r"--\w+(?:[ ,]|type=\"?\w+\"?|\"){1,60}skip", r"never(?:, \w+|,? (?:or \w+|\w+)){0,30}\s*$", r"s/(?:\\.|[^/])*/(?:\\.|.)*/$"])
def test_the_search_finds_an_expression_that_explodes(pattern):
    assert explodes(pattern, 0, 400) is not None


@pytest.mark.usefixtures("clock")
def test_no_expression_of_the_scanner_explodes():
    expressions = _expressions()
    assert len(expressions) > 1500
    assert {name: text for (pattern, flags), name in expressions.items() if (text := explodes(pattern, flags)) is not None} == {}
