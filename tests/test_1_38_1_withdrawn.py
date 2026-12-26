"""Engine 1.38.1 (final review of 1.38.0): the precision pass of 1.38.0 is withdrawn, and the scanner reads every rule as 1.37.0
did. Two review rounds after the release each found a line 1.37.0 judged that 1.38.0 missed: SW-SKL-009 lines behind a command
that runs its arguments or after an unpinned install, and fetch-tool markers that the per-rule cap and a baseline let pass
`--fail-on`. Until 2.0.0 a test here also held the source of the rules, the scan and the report against 1.37.0's, with a copy of
every later change kept by hand in `conftest.py`. It had done its work with 1.38.1: what the withdrawal protects is held by the
behaviour tests here and in `test_1_38_1_sw_skl_009.py`. Synthetic lines only."""
from __future__ import annotations

from conftest import clean_md, make_package
import pytest
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan import RuleSet, scan_skill_package

RULES = RuleSet.baseline()


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_a_prose_line_that_only_names_the_fetch_tool_is_medium_again():
    result = scan_skill_package(make_package({"SKILL.md": clean_md() + "Use WebFetch for the docs.\n"}), RULES)
    assert [(f.severity, f.lowered_from) for f in result.findings if f.rule_id == "SW-SKL-019"] == [("medium", None)]
