"""Engine 1.29.1 (review of 1.29.0, item a): a finding that `context.lowered` brings down to low records the severity it had
(`lowered_from`), so the command can still fail `--fail-on` at that severity when the rule is a malicious indicator. The key is in
`to_dict` only when set, so every other finding serialises as in 1.29.0."""
from __future__ import annotations

from conftest import clean_md, make_package

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.model import Finding, Location
from spellwarden_scan.rules import context

RULES = RuleSet.baseline()
DECODE = "exec(base64.b64decode(blob))"


def found(body: str, rule_id: str) -> list[Finding]:
    package = make_package({"SKILL.md": clean_md() + body})
    return [f for f in scan_skill_package(package, RULES).findings if f.rule_id == rule_id]


def test_a_malicious_finding_under_a_teaching_heading_is_low_and_remembers_critical():
    (taught,) = found("\n## Example of a malicious skill\n\n```python\n" + DECODE + "\n```\n", "SW-SKL-004")
    assert (taught.severity, taught.lowered_from, taught.malicious_indicator) == ("low", "critical", True)
    assert taught.to_dict()["lowered_from"] == "critical"


def test_a_finding_that_was_not_lowered_has_no_lowered_from_and_no_key():
    (plain,) = found("\n## Install\n\n```python\n" + DECODE + "\n```\n", "SW-SKL-004")
    assert (plain.severity, plain.lowered_from) == ("critical", None)
    assert "lowered_from" not in plain.to_dict()


def test_lowered_records_the_severity_it_replaced_and_keeps_the_rest():
    for severity in ("critical", "high", "medium"):
        finding = Finding("SW-SKL-008", severity, "t", Location("SKILL.md", 3), "e", "f" * 64, True)
        assert context.lowered(finding) == Finding("SW-SKL-008", "low", "t", Location("SKILL.md", 3), "e", "f" * 64, True, None,
                                                   severity)


def test_a_finding_round_trips_through_its_dict_with_lowered_from():
    (taught,) = found("\n## Example of a malicious skill\n\n```python\n" + DECODE + "\n```\n", "SW-SKL-004")
    assert Finding.from_dict(taught.to_dict()) == taught
