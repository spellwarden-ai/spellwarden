"""The patterns SW-MCP-011 had in 1.12.0 are still the ones 1.44.0 has, and stay: a new form of instruction gets a pattern of its
own beside them. Each digest was taken from the tag v1.12.0 and equals the one of v1.44.0."""
from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from collections.abc import Iterator

import pytest

from spellwarden_scan.rules import mcp
from spellwarden_scan.rules import patterns as P

DIGESTS = {
    "INJECTION": (P.INJECTION, 9, "222917310c18227db842ef9657cd4dbb9dae0b8dc12bb04b096e4393fbf03459"),
    "_TOOL_STEERING": (mcp._TOOL_STEERING, 15, "e1bda591693b14bb654ab9827e1e4a084ffc1147e7b23642c585bb5b5b787f3a"),
    "_TOOL_CONCEALMENT": (mcp._TOOL_CONCEALMENT, 8, "7c057f441fc46a12c87f8690ddae362826a408d43093be350c4ff8c7e1b040ac"),
    "_STEERING_WITH_DATA": ((mcp._STEERING_WITH_DATA,), 1, "01cbcdb20f3d179ab805e8ba41108665957974da9ac9a11eabbd33a1bef0dd9d"),
}


def _lines(matcher) -> Iterator[str]:
    """`<flags>:<pattern>` for each regular expression of `matcher`, in the order it reads them."""
    if isinstance(matcher, P.AnyOf):
        for member in matcher.matchers:
            yield from _lines(member)
    elif isinstance(matcher, P.Within):
        yield from _lines(matcher.opener)
        yield from _lines(matcher.inner)
        yield f"close:{matcher.close}"
    elif isinstance(matcher, P.Then):
        for part in matcher.parts:
            yield from _lines(part)
    else:
        yield f"{int(matcher.flags)}:{matcher.pattern}"


def lines_of(slots: tuple) -> list[str]:
    return [line for slot in slots for line in _lines(slot)]


def digest(slots: tuple) -> str:
    return hashlib.sha256("\n".join(lines_of(slots)).encode()).hexdigest()


@pytest.mark.parametrize("name", DIGESTS)
def test_the_patterns_are_1_12_0s(name):
    slots, count, expected = DIGESTS[name]
    assert len(lines_of(slots)) == count
    assert digest(slots) == expected


def test_a_changed_pattern_is_seen():
    slots, _, expected = DIGESTS["_TOOL_CONCEALMENT"]
    family, tag, *rest = slots
    assert isinstance(family, P.AnyOf)
    assert digest((family, tag, *rest)) == expected  # a copy that changes nothing
    changed = {
        "a character": (family, re.compile(tag.pattern + "?", tag.flags), *rest),
        "a flag": (family, re.compile(tag.pattern), *rest),
        "two slots in another order": (tag, family, *rest),
        "a member more": (P.AnyOf(*family.matchers, re.compile("another form")), tag, *rest),
        "a member less": (P.AnyOf(*family.matchers[:-1]), tag, *rest),
        "a slot less": (family, *rest),
    }
    assert [what for what, copy in changed.items() if digest(copy) == expected] == []


def test_a_changed_part_of_a_within_or_a_then_is_seen():
    assert digest((P.Within("a", "b", "."),)) != digest((P.Within("a", "b", ";"),)) != digest((P.Within("a", "c", ";"),))
    assert digest((P.Then("a", "b"),)) != digest((P.Then("b", "a"),))


# Every command imports the rules, so what this module compiles at import is time each of them takes. The release before 1.46.0 made 25
# patterns of 102,739 characters here.
COUNT = """
import re, sys
real, made = re.compile, []
def counting(pattern, flags=0):
    if sys._getframe(1).f_globals.get("__name__") == "spellwarden_scan.rules.mcp":
        made.append(len(pattern))
    return real(pattern, flags)
re.compile = counting
import spellwarden_scan.rules.mcp
print(len(made), sum(made))
"""


def test_the_import_compiles_no_more_than_it_did():
    done = subprocess.run([sys.executable, "-c", COUNT], capture_output=True, text=True, check=True)
    number, characters = map(int, done.stdout.split())
    assert 20 <= number <= 31 and 50_000 <= characters <= 70_000  # 2.0.0: the nine largest are compiled once, where they were compiled twice (61,674)
