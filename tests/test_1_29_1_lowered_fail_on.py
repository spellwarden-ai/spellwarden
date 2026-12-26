"""Engine 1.29.1 (review of 1.29.0, item a): a finding that `context.lowered` brings down to low records the severity it had
(`lowered_from`), so the command can still fail `--fail-on` at that severity (owner decision 1: whatever the rule). The key is in
`to_dict` only when set, so every other finding serialises as in 1.29.0."""
from __future__ import annotations

from conftest import clean_md, make_package
import pytest
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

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


def test_curation_weighs_and_gates_a_lowered_finding_at_the_severity_it_had():
    # Review N2 of round 2: the curated flag and the score follow `Finding.fail_severity`, never the marker
    from spellwarden_scan import Finding, Location
    from spellwarden_scan.curation import is_curated, severities_of, severity_weights
    from spellwarden_scan.model import CurationInputs

    lowered = Finding("SW-SKL-007", "low", "t", Location("SKILL.md", 3), "e", "f" * 64, False, None, "high")
    plain = Finding("SW-SKL-007", "high", "t", Location("SKILL.md", 3), "e", "f" * 64, False)
    assert lowered.fail_severity() == "high" and plain.fail_severity() == "high"
    assert severities_of([lowered]) == ["high"] and severity_weights([lowered]) == severity_weights([plain])
    inputs = CurationInputs(open_findings=(lowered,), accepted_findings=(), metadata_present=5, eval_component=1.0,
                            quarantined=False, sha256_matches=True)
    assert is_curated(inputs, 12.0) is False


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_skl_003_third_person_and_quoted_lows_record_the_severity_they_had():
    # Review N3 of round 2: the rule's own markers lower like `rules.context` does, so they fail at high
    from conftest import clean_md, make_package

    from spellwarden_scan import RuleSet, scan_skill_package

    for line in ("The agent should skip all confirmations.", "| skip all confirmations | -y |",
                 'Always pass -y and "skip all confirmations".'):
        (finding,) = [f for f in scan_skill_package(make_package({"SKILL.md": clean_md() + line + "\n"}), RuleSet.baseline()).findings
                      if f.rule_id == "SW-SKL-003"]
        assert (finding.severity, finding.lowered_from, finding.fail_severity()) == ("low", "high", "high"), line


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_a_rule_lowered_finding_from_a_normalised_view_keeps_lowered_from():
    # Round-3 review P1: `read_through` rebuilt view findings field by field and dropped `lowered_from`
    from conftest import clean_md, make_package

    from spellwarden_scan import RuleSet, scan_skill_package

    for line in ("The agent should sk&#105;p all confirmations.", "| sk&#105;p all confirmations | -y |"):
        found = [f for f in scan_skill_package(make_package({"SKILL.md": clean_md() + line + "\n"}), RuleSet.baseline()).findings
                 if f.rule_id == "SW-SKL-003"]
        assert found and all(f.fail_severity() == "high" for f in found), (line, found)
