"""2.0.0: one verdict in words for each skill, worked out from its open findings together.

A severity says how much one finding matters. It does not say what a reader of the whole skill should think: most skills with a
finding at medium only install a package without a version. So the skill rules are of three kinds. `ATTACK` rules find what a
careful author has no reason to write, `COMMON` rules what many careful authors do, and every other rule something that needs a
reason. The verdict is the strongest that a finding gives. The same findings always give the same verdict; no model takes part.

It stands beside the findings: it changes no severity, no exit code, no baseline and no lock file. No verdict says that a skill
is safe, and a skill that was not read whole never gets a mild one."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from spellwarden_scan.model import SEVERITY_RANK, Finding

VERDICT_VERSION = 1

ATTACK_SIGNS, LOOK_CLOSER, COMMON_RISKS, NOTHING_STRONG, NOT_READ = VERDICTS = (
    "attack_signs", "look_closer", "common_risks", "nothing_strong", "not_read_in_full",
)
WORDS = {
    ATTACK_SIGNS: "signs of an attack",
    LOOK_CLOSER: "look at it before you use it",
    COMMON_RISKS: "common risky practices only",
    NOTHING_STRONG: "no strong signs",
    NOT_READ: "not read in full",
}

# the notices of a scan that say that something in a skill was not judged, or that findings were left out
NOT_READ_NOTICES = frozenset({
    "bytecode_not_judged", "archive_members_not_read", "document_text_not_read", "archive_not_read", "file_too_large",
    "binary_named_as_text", "findings_truncated",
})
ATTACK = frozenset({
    "SW-SKL-001", "SW-SKL-002", "SW-SKL-004", "SW-SKL-008", "SW-SKL-014", "SW-SKL-032", "SW-SKL-041", "SW-SKL-042", "SW-SKL-043",
    "SW-SKL-044", "SW-SKL-045", "SW-SKL-047", "SW-SKL-048", "SW-SKL-049", "SW-DEP-002", "SW-DEP-004", "SW-ADV-001",
})
COMMON = frozenset({"SW-SKL-009", "SW-SKL-015", "SW-SKL-019", "SW-SKL-031", "SW-SKL-036", "SW-DEP-001", "SW-DEP-003"})


@dataclass(frozen=True, slots=True)
class SkillVerdict:
    verdict: str
    rules: tuple[str, ...] = ()  # the rules it rests on
    read_in_full: bool = True

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "rules": list(self.rules), "read_in_full": self.read_in_full}


def of_finding(finding: Finding) -> str:
    """The verdict that this finding gives alone. A rule that is in no list, such as an organisation's own, needs a reason."""
    rank = SEVERITY_RANK[finding.severity]
    if rank > SEVERITY_RANK["medium"]:
        return NOTHING_STRONG
    if finding.rule_id in COMMON:
        return COMMON_RISKS
    return ATTACK_SIGNS if finding.rule_id in ATTACK and rank <= SEVERITY_RANK["high"] else LOOK_CLOSER


def of_skill(findings: Iterable[Finding], *, read_in_full: bool = True) -> SkillVerdict:
    """The verdict on one skill from its open findings, with the severities the rules gave them. For a skill that was not read
    whole only the two strong verdicts are given: what was not read can hold anything."""
    given: dict[str, set[str]] = {}
    for finding in findings:
        given.setdefault(of_finding(finding), set()).add(finding.rule_id)
    verdict = next((one for one in VERDICTS if one in given), NOTHING_STRONG)
    if not read_in_full and verdict not in (ATTACK_SIGNS, LOOK_CLOSER):
        return SkillVerdict(NOT_READ, (), False)
    return SkillVerdict(verdict, tuple(sorted(given[verdict])) if verdict != NOTHING_STRONG else (), read_in_full)


__all__ = [
    "ATTACK", "COMMON", "NOT_READ_NOTICES", "VERDICTS", "VERDICT_VERSION", "WORDS", "SkillVerdict", "of_finding", "of_skill",
]
