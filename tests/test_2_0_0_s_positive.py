"""2.0.0: every small package with a finding of SW-SKL-008, 009, 012, 013, 019, 039, 048 or 050 that the tests of these rules build, in
one list (`data/s_positive.json`): a change of a reader keeps each finding at its severity or above."""
import json
import pathlib

import pytest

from spellwarden_scan import RuleSet
from spellwarden_scan.scan import scan_skill_package

RULES = RuleSet.baseline()
ORDER = ("critical", "high", "medium", "low")
CASES = json.loads((pathlib.Path(__file__).parent / "data" / "s_positive.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("part", range(10))
def test_what_was_found_is_found(part: int):
    lost = []
    for case in CASES[part::10]:
        found = scan_skill_package({path: text.encode() for path, text in case["files"].items()}, RULES).findings
        for rule, path, severity in case["found"]:
            grades = [ORDER.index(finding.severity) for finding in found if (finding.rule_id, finding.location.path) == (rule, path)]
            if min(grades, default=9) > ORDER.index(severity):
                lost.append((rule, path, severity, case["files"]))
    assert not lost
