"""Engine 1.38.0 (precision pass spec 4.5 and D8, work unit 0): the two rules that can report a finding below their own severity
(SW-SKL-009, SW-SKL-019) keep the most severe reading of each line, and yield their lowered findings after their other findings,
so a lowering never hides a more severe finding and never fills the per-rule cap. The detectors here are stubs: no lowering of
1.38.0 is needed to test the plumbing."""
from __future__ import annotations

import dataclasses

import pytest
from conftest import clean_md, make_package

from spellwarden_scan import RuleSet, normalise, scan_skill_package
from spellwarden_scan.evidence import fingerprint
from spellwarden_scan.model import Finding, Location
from spellwarden_scan.package import Package, View
from spellwarden_scan.rules import Rule
from spellwarden_scan.scan import LOWERING_RULES, read_through

BASELINE = RuleSet.baseline()
LOWERING = sorted(LOWERING_RULES)


def finding(rule: Rule, severity: str, line: int | None, path: str = "SKILL.md") -> Finding:
    return Finding(rule.id, severity, rule.title, Location(path, line), f"line {line}", fingerprint(rule.id, path, f"line {line}"))


def stub(rule_id: str, shape) -> Rule:
    """The baseline rule `rule_id` whose detector is `shape(rule, subject)`."""
    rule = BASELINE.get(rule_id)
    return dataclasses.replace(rule, detect=lambda subject: iter(shape(rule, subject)))


def scan_with(rule: Rule, text: str = "", *, max_per_rule: int = 100):
    return scan_skill_package(make_package({"SKILL.md": clean_md() + text}), RuleSet([rule]), max_per_rule=max_per_rule)


WIDE = "ＷｅｂＦｅｔｃｈ the page"  # full-width letters: only the folded view reads them as the word WebFetch


def full_width_package() -> tuple[Package, tuple[View, ...], int]:
    """The package, its views and the number of the line that holds `WIDE`."""
    package = Package.build(make_package({"SKILL.md": clean_md() + "\n" + WIDE + "\n"}))
    views = package.views(normalise.STEPS)
    assert views, "a full-width word must give the folded view"
    return package, views, package.text_files[0].lines.index(WIDE) + 1


def test_the_set_of_rules_is_the_two_that_lower_their_own_findings():
    assert LOWERING_RULES == {"SW-SKL-019"}  # the npx lowering of SW-SKL-009 is withdrawn


@pytest.mark.parametrize("rule_id", LOWERING)
def test_a_lowered_finding_of_the_text_as_written_does_not_hide_a_medium_finding_of_a_view(rule_id):
    """D8: the rule lowers the line as written and finds it at medium in the folded reading: the line keeps one finding, the
    medium one, quoting the line as written."""
    package, views, line = full_width_package()

    def shape(rule, subject):
        return [finding(rule, "medium" if isinstance(subject, View) else "low", line)]

    rule = read_through(stub(rule_id, shape), package, views)
    found = list(rule.detect(package))
    assert [(f.severity, f.location.line) for f in found] == [("medium", line)]
    assert found[0].evidence.startswith(normalise.EVIDENCE_PREFIX) and WIDE in found[0].evidence
    assert found[0].fingerprint == fingerprint(rule_id, "SKILL.md", WIDE)


@pytest.mark.parametrize("rule_id", LOWERING)
def test_a_lowered_finding_of_a_view_is_kept_when_no_reading_is_more_severe(rule_id):
    package, views, line = full_width_package()

    def shape(rule, subject):
        return [finding(rule, "low", line)] if isinstance(subject, View) else []

    found = list(read_through(stub(rule_id, shape), package, views).detect(package))
    assert [(f.severity, f.location.line) for f in found] == [("low", line)]
    assert found[0].evidence.startswith(normalise.EVIDENCE_PREFIX)


@pytest.mark.parametrize("rule_id", LOWERING)
def test_without_a_view_a_lowered_finding_still_comes_after_the_medium_ones(rule_id):
    package = Package.build(make_package({"SKILL.md": clean_md()}))

    def shape(rule, _subject):
        return [finding(rule, "low", 1), finding(rule, "low", 2), finding(rule, "medium", 3), finding(rule, "medium", 4)]

    found = list(read_through(stub(rule_id, shape), package, ()).detect(package))
    assert [(f.severity, f.location.line) for f in found] == [("medium", 3), ("medium", 4), ("low", 1), ("low", 2)]


@pytest.mark.parametrize("rule_id", LOWERING)
def test_a_line_that_a_later_reading_raises_is_yielded_once_and_not_again_as_lowered(rule_id):
    package, views, line = full_width_package()

    def shape(rule, subject):
        if isinstance(subject, View):
            return [finding(rule, "medium", line)]
        return [finding(rule, "low", line), finding(rule, "low", 1)]

    found = list(read_through(stub(rule_id, shape), package, views).detect(package))
    assert [(f.severity, f.location.line) for f in found] == [("medium", line), ("low", 1)]


@pytest.mark.parametrize("rule_id", LOWERING)
def test_a_finding_without_a_line_is_yielded_as_before(rule_id):
    package = Package.build(make_package({"SKILL.md": clean_md()}))
    found = list(read_through(stub(rule_id, lambda rule, _subject: [finding(rule, "low", None), finding(rule, "medium", None)]),
                              package, ()).detect(package))
    assert [(f.severity, f.location.line) for f in found] == [("low", None), ("medium", None)]


@pytest.mark.parametrize("rule_id", LOWERING)
def test_the_cap_keeps_a_medium_finding_after_more_lowered_findings_than_the_cap(rule_id):
    """4.5, the per-rule cap: three lowered findings come before the medium one in the detector and the cap is three."""
    def shape(rule, _subject):
        return [finding(rule, "low", number) for number in range(1, 5)] + [finding(rule, "medium", 5)]

    result = scan_with(stub(rule_id, shape), max_per_rule=3)
    kept = sorted((f.severity, f.location.line) for f in result.findings)
    assert ("medium", 5) in kept and len(kept) == 3 and result.truncated == 2


@pytest.mark.parametrize("rule_id", LOWERING)
def test_every_lowered_finding_is_kept_when_the_cap_is_not_reached(rule_id):
    def shape(rule, _subject):
        return [finding(rule, "low", 1), finding(rule, "medium", 2), finding(rule, "low", 3)]

    result = scan_with(stub(rule_id, shape))
    assert sorted((f.severity, f.location.line) for f in result.findings) == [("low", 1), ("low", 3), ("medium", 2)] and result.truncated == 0


@pytest.mark.parametrize("rule_id", ["SW-SKL-006", "SW-SKL-012"])
def test_the_order_of_the_other_rules_is_unchanged(rule_id):
    """A rule that is read through the views (SW-SKL-006) or graded as well (SW-SKL-012) keeps the order its detector gives."""
    def shape(rule, _subject):
        return [finding(rule, "low", 1), finding(rule, "medium", 2)]

    result = scan_with(stub(rule_id, shape), max_per_rule=1)
    assert [(f.severity, f.location.line) for f in result.findings] == [("low", 1)] and result.truncated == 1
