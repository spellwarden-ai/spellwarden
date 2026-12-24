"""A deadline for judging what one MCP server sent: the check that reads the clock and remembers that it stopped the call, the tuple
that asks it before each item, and the marker a result carries when the time was not enough. Time is a fake clock the test moves: no
test here reads the real clock or sleeps."""
from __future__ import annotations

import dataclasses
import json

import pytest
from deadline_clock import Clock

from spellwarden_scan import Deadline, McpScanResult, NotJudged, TimeLimit, deadline
from spellwarden_scan.deadline import Clocked, StopCheck

# The members of a result without a marker, in their order. `org_rules_incomplete` stands after them when it is not empty.
MEMBERS = ["findings", "truncated", "spec_version", "transport", "auth_mode", "deprecated_features", "migration_status", "checklist",
           "rules_version", "scanner_version", "list_meta_missing", "long_running_tools", "tasks_supported", "issuer_problem"]


def result(**fields) -> McpScanResult:
    return McpScanResult((), 0, "2026-07-28", "streamable-http", "none", (), "ready", (), "r", "s", **fields)


class Asked:
    """A check that counts its calls and raises at call number `stop_at`, when one is given."""

    def __init__(self, stop_at: int | None = None) -> None:
        self.calls = 0
        self.stop_at = stop_at

    def __call__(self) -> None:
        self.calls += 1
        if self.calls == self.stop_at:
            raise TimeLimit(None, "judging")


def test_the_check_reads_the_clock_once_a_call_and_raises_from_the_deadline_on():
    clock = Clock(expire_after=3)
    check = StopCheck(Deadline(1.0, clock))
    assert clock.reads == 0 and check.stopped is False
    for reads in (1, 2, 3):
        assert check() is None
        assert clock.reads == reads and check.stopped is False
    with pytest.raises(TimeLimit) as raised:
        check()
    assert (raised.value.path, raised.value.stage) == (None, "judging")
    assert check.stopped is True and clock.reads == 4


def test_the_check_stops_at_the_very_reading_the_deadline_names():
    clock = Clock(0.999)
    check = StopCheck(Deadline(1.0, clock))
    check()
    clock.now = 1.0
    with pytest.raises(TimeLimit):
        check()


def test_a_check_that_raised_raises_again_even_when_the_clock_goes_back():
    clock = Clock(5.0)
    check = StopCheck(Deadline(1.0, clock))
    with pytest.raises(TimeLimit):
        check()
    clock.now = 0.0
    for _ in range(3):
        with pytest.raises(TimeLimit) as raised:
            check()
        assert (raised.value.path, raised.value.stage) == (None, "judging")
    assert check.stopped is True and clock.reads == 1


def test_a_clock_that_raises_is_not_noted_as_a_stop():
    broken = [True]

    def clock() -> float:
        if broken[0]:
            raise RuntimeError("no clock")
        return 0.0

    check = StopCheck(Deadline(1.0, clock))
    with pytest.raises(RuntimeError, match="no clock"):
        check()
    assert check.stopped is False
    broken[0] = False
    assert check() is None and check.stopped is False


def test_a_clocked_tuple_is_a_tuple():
    check = Asked()
    plain = ("a", "b", "c", "b")
    clocked = Clocked(plain, check)
    assert isinstance(clocked, tuple) and len(clocked) == 4
    assert clocked == plain and plain == clocked and clocked != plain[:3] and plain[:3] != clocked
    assert hash(clocked) == hash(plain)
    assert clocked[0] == "a" and clocked[-1] == "b"
    assert "c" in clocked and "z" not in clocked
    assert bool(clocked) is True and bool(Clocked((), check)) is False
    for part in (clocked[1:3], clocked[:], clocked[::2]):
        assert type(part) is tuple
    assert clocked[1:3] == ("b", "c") and clocked[:] == plain and clocked[::2] == ("a", "c")
    assert check.calls == 0


def by_for(items) -> list:
    out = []
    for item in items:
        out.append(item)
    return out


WALKS = {
    "for": by_for,
    "list": list,
    "tuple": lambda items: list(tuple(items)),
    "map": lambda items: list(map(int, items)),
    "enumerate": lambda items: [item for _, item in enumerate(items)],
    "zip": lambda items: [item for item, _ in zip(items, range(100), strict=False)],
    "star": lambda items: [*items],
    "star_arguments": lambda items: (lambda *args: list(args))(*items),
    "reversed": lambda items: list(reversed(items))[::-1],
}


@pytest.mark.parametrize("count", (0, 1, 5))
@pytest.mark.parametrize("walk", WALKS.values(), ids=WALKS)
def test_a_clocked_tuple_reads_the_clock_once_for_each_item(walk, count):
    check = Asked()
    clocked = Clocked((number for number in range(count)), check)  # a generator, which can be read only once
    assert check.calls == 0
    for turn in (1, 2):
        assert walk(clocked) == list(range(count))
        assert check.calls == turn * count


@pytest.mark.parametrize("walk", (iter, reversed))
def test_a_clocked_tuple_asks_when_an_item_is_asked_for_and_not_after_the_last(walk):
    check = Asked()
    iterator = walk(Clocked("ab", check))
    assert check.calls == 0
    next(iterator)
    assert check.calls == 1
    next(iterator)
    assert check.calls == 2
    with pytest.raises(StopIteration):
        next(iterator)
    assert check.calls == 2


@pytest.mark.parametrize("place", range(4))
@pytest.mark.parametrize("walk", (iter, reversed))
def test_a_clocked_tuple_stops_before_the_item_the_clock_refuses(walk, place):
    items = ("a", "b", "c", "d")
    check = Asked(stop_at=place + 1)
    clocked = Clocked(items, check)
    handed = []
    with pytest.raises(TimeLimit):
        for item in walk(clocked):
            handed.append(item)
    assert handed == list(walk(items))[:place]
    check.stop_at = check.calls + 1  # a new loop asks again before its first item
    with pytest.raises(TimeLimit):
        next(walk(clocked))


def test_a_result_without_a_marker_serialises_as_before():
    plain = result()
    assert plain.not_judged is None
    data = plain.to_dict()
    assert list(data) == MEMBERS
    assert McpScanResult.from_dict(json.loads(json.dumps(data))) == plain
    assert McpScanResult.from_dict({**data, "not_judged": None}) == plain
    incomplete = result(org_rules_incomplete=("ORG-1",))
    assert list(incomplete.to_dict()) == [*MEMBERS, "org_rules_incomplete"]
    assert McpScanResult.from_dict(incomplete.to_dict()) == incomplete


def test_a_result_with_a_marker_round_trips():
    marker = NotJudged(("SW-MCP-011", "SW-MCP-013"), tools=112, instructions=1)
    marked = result(not_judged=marker)
    data = marked.to_dict()
    assert list(data) == [*MEMBERS, "not_judged"]  # the empty `org_rules_incomplete` is left out by its own rule
    assert data["not_judged"] == {"rules": ["SW-MCP-011", "SW-MCP-013"], "tools": 112, "prompts": 0, "resources": 0,
                                  "resource_templates": 0, "instructions": 1}
    back = McpScanResult.from_dict(json.loads(json.dumps(data)))
    assert back == marked and type(back.not_judged) is NotJudged and back.not_judged.rules == ("SW-MCP-011", "SW-MCP-013")
    both = result(org_rules_incomplete=("ORG-1",), not_judged=marker)
    assert list(both.to_dict()) == [*MEMBERS, "org_rules_incomplete", "not_judged"]
    assert McpScanResult.from_dict(both.to_dict()) == both


def test_the_marker_is_the_last_field_of_a_result():
    assert [field.name for field in dataclasses.fields(McpScanResult)] == [*MEMBERS, "org_rules_incomplete", "not_judged"]


def test_the_marker_is_frozen_and_small():
    marker = NotJudged(rules=("SW-MCP-011",))
    assert (marker.tools, marker.prompts, marker.resources, marker.resource_templates, marker.instructions) == (0, 0, 0, 0, 0)
    with pytest.raises(dataclasses.FrozenInstanceError):
        marker.tools = 1  # type: ignore[misc]
    assert {marker: 1}[NotJudged(("SW-MCP-011",))] == 1
    assert NotJudged.__slots__ == ("rules", "tools", "prompts", "resources", "resource_templates", "instructions")


def test_the_texts_of_the_deadline_module_speak_of_both_callers():
    for text in (deadline.__doc__, TimeLimit.__doc__):
        for name in ("scan_skill_package", "evaluate_probe", "McpScanResult.not_judged"):
            assert name in text, name
