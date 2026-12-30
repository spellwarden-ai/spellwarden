"""Spec 2 invariant 4 and claim C2: no existing rule changes what it detects. The fingerprints, severities,
locations and evidence of every existing fixture's findings equal the golden file recorded from 0.2.0."""
from __future__ import annotations

import json

from golden_1_29_0 import CHANGED_FIXTURES
from golden_1_34_0 import strip_class_words
from golden_record import GOLDEN, entries, render
import pytest
from weights_1_49_0 import as_1_49_0_weighed  # noqa: F401

from spellwarden_scan.rules import RuleSet

# 2.0.0 lowered the severity of some of these findings and changed nothing else of them (tests/weights_1_49_0.py)
pytestmark = pytest.mark.usefixtures("as_1_49_0_weighed")


# The 17 skill and 11 MCP rules of 0.2.0, literally. A rule added later is not in the record: its own fixtures are skipped
# (`exclude_rules`), and a new rule firing on an old fixture still shows up as a row the record does not hold.
RULES_OF_0_2_0 = (
    "SW-SKL-001", "SW-SKL-002", "SW-SKL-003", "SW-SKL-004", "SW-SKL-005", "SW-SKL-006", "SW-SKL-007", "SW-SKL-008",
    "SW-SKL-009", "SW-SKL-010", "SW-SKL-011", "SW-SKL-012", "SW-SKL-013", "SW-SKL-014", "SW-SKL-015", "SW-SKL-019",
    "SW-SKL-031",
    "SW-MCP-001", "SW-MCP-002", "SW-MCP-003", "SW-MCP-004", "SW-MCP-005", "SW-MCP-006", "SW-MCP-007", "SW-MCP-008",
    "SW-MCP-009", "SW-MCP-010", "SW-MCP-011",
)
EXCLUDED = frozenset(rule.id for rule in RuleSet.baseline()) - set(RULES_OF_0_2_0)


def test_the_literal_list_holds_17_skill_and_11_mcp_rules():
    assert len(RULES_OF_0_2_0) == 28 and len(set(RULES_OF_0_2_0)) == 28
    assert sum(rule.startswith("SW-SKL-") for rule in RULES_OF_0_2_0) == 17
    assert sum(rule.startswith("SW-MCP-") for rule in RULES_OF_0_2_0) == 11


def test_every_existing_fixture_finding_is_byte_identical_to_the_0_2_0_record():
    """1.29.0 (false-positives spec 8): but for the fixtures of `golden_1_29_0.CHANGED_FIXTURES`, which differ, each for the unit it
    names, and whose findings tests/test_fixture_coverage.py holds."""
    recorded = json.loads(GOLDEN.read_text())
    live = [{**row, "evidence": strip_class_words(row["evidence"])} for row in entries(exclude_rules=EXCLUDED)]  # 1.34.0, spec 7.1
    changed = {f"skills/{key}" for key in CHANGED_FIXTURES}
    assert [row for row in live if row["fixture"] not in changed] == [row for row in recorded if row["fixture"] not in changed]
    differing = {fixture for fixture in changed
                 if [row for row in live if row["fixture"] == fixture] != [row for row in recorded if row["fixture"] == fixture]}
    assert differing == changed
    assert render(recorded) == GOLDEN.read_text()


def test_the_record_covers_every_skill_and_mcp_rule_of_0_2_0():
    recorded = json.loads(GOLDEN.read_text())
    fired = {row["rule_id"] for row in recorded}
    old = set(RULES_OF_0_2_0)
    assert old <= fired, sorted(old - fired)
    assert all(len(row["fingerprint"]) == 64 for row in recorded)
