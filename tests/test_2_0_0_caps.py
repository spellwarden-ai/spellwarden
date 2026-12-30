"""2.0.0: under the caps the findings that are judged most severe are kept, whatever comes first."""
from __future__ import annotations

import dataclasses
import os
from time import perf_counter

from conftest import make_package

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.model import Finding, Location
from spellwarden_scan.scan import _Kept

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # CI sets 3: its machines are slower

RULES = RuleSet.baseline()
HEAD = "---\nname: notes\ndescription: Keeps notes.\nlicense: MIT\nversion: 1.0.0\n---\n# Notes\n\n"


def finding(rule: str, severity: str, line: int, before: str | None = None) -> Finding:
    return dataclasses.replace(Finding(rule, severity, "", Location("a", line), "", str(line)), lowered_from=before)


def kept(found: list[Finding], most: int, of_a_rule: int) -> tuple[list[tuple[str, str, int | None]], int]:
    keep = _Kept([], most, of_a_rule)
    for one in found:
        keep.add(one)
        assert len(keep.retained) <= most
    return [(one.rule_id, one.severity, one.location.line) for one in keep.retained], keep.truncated


def test_a_worse_finding_takes_the_place_of_the_last_of_the_mildest():
    found = [finding("A", "low", 1), finding("A", "low", 2), finding("A", "medium", 3), finding("A", "low", 4), finding("A", "high", 5)]
    assert kept(found, 10, 2) == ([("A", "medium", 3), ("A", "high", 5)], 3)
    assert kept(found[:2] + found[3:4], 10, 2) == ([("A", "low", 1), ("A", "low", 2)], 1)


def test_what_a_threshold_judges_comes_first_and_half_of_the_places_are_for_what_is_shown():
    found = [finding("A", "medium", 1), finding("A", "low", 2, "high"), finding("A", "low", 3), finding("A", "medium", 4)]
    assert kept(found, 10, 1) == ([("A", "low", 2)], 3)
    assert kept(found, 10, 2) == ([("A", "medium", 1), ("A", "low", 2)], 2)


def test_many_that_are_shown_mildly_do_not_push_out_one_that_is_shown_as_severe():
    found = [finding("A", "low", number, "critical") for number in range(300)]
    for at in (0, 150, 300):
        lines, left_out = kept(found[:at] + [finding("A", "high", 999)] + found[at:], 500, 100)
        assert ("A", "high", 999) in lines and len(lines) == 100 and left_out == 201 and ("A", "low", 0) in lines


def test_many_that_are_shown_as_severe_do_not_push_out_those_a_threshold_judges_worse():
    """An entry of a baseline can stand for one of them, so one place would not do."""
    found = [finding("A", "medium", number) for number in range(150)]
    judged = [finding("A", "low", 1000 + number, "high") for number in range(30)]
    for at in (0, 75, 150):
        lines, left_out = kept(found[:at] + judged + found[at:], 500, 100)
        assert sum(line >= 1000 for _rule, _severity, line in lines) == 30 and len(lines) == 100 and left_out == 80


def test_under_the_cap_of_all_rules_too():
    found = [finding("A", "low", 1), finding("B", "medium", 2), finding("C", "high", 3), finding("C", "low", 4)]
    assert kept(found, 2, 2) == ([("B", "medium", 2), ("C", "high", 3)], 2)
    assert kept(found, 0, 2) == ([], 4) and kept(found, 2, 0) == ([], 4)


def test_many_mild_lines_do_not_hide_the_one_that_matters():
    files = {"SKILL.md": HEAD, "a.sh": "".join(f"rm -rf dist/{number}\n" for number in range(130)), "z.sh": "rm -rf ~/projects\n"}
    result = scan_skill_package(make_package(files), RULES)
    assert [f.location.path for f in result.findings if f.rule_id == "SW-SKL-006" and f.severity == "medium"] == ["z.sh"]
    assert sum(f.rule_id == "SW-SKL-006" for f in result.findings) == 100 and result.truncated == 31


def test_a_flood_is_read_in_step_with_its_length():
    order = ("low", "medium", "high", "critical")
    found = [finding("A" if number % 2 else "B", order[number * 4 // 100_000], number) for number in range(100_000)]
    begun = perf_counter()
    assert {severity for _rule, severity, _line in kept(found, 500, 100)[0]} == {"critical"}
    assert perf_counter() - begun < 3 * SPEED_FACTOR
