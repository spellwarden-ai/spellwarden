"""Shared by the tests of programs and scripts that ask before a command that destroys: how a scan shows the findings of a rule and how it judges them, for
the files of a case with a clean page beside them."""
from __future__ import annotations

from conftest import clean_md, make_package

from spellwarden_scan import RuleSet, scan_skill_package

LOW, MEDIUM, HIGH = ("low", "medium"), ("medium", "medium"), ("high", "high")  # as shown, and as every threshold judges it
RULES = RuleSet.baseline()


def shown(files: dict[str, str | bytes], rule: str = "SW-SKL-006") -> list[tuple[str, int | None, str, str]]:
    """Path, line, the severity shown and the one a threshold judges, of each finding of the rule in a scan."""
    found = scan_skill_package(make_package({"SKILL.md": clean_md(), **files}), RULES).findings
    return [(each.location.path, each.location.line, each.severity, each.fail_severity()) for each in found if each.rule_id == rule]
