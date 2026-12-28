"""2.0.0: one verdict in words for each skill, worked out from its open findings together.

A severity says how much one finding matters. It does not say what a reader of the whole skill should think: its findings can
all be of practices that many careful authors share. So the skill rules are of three kinds. `ATTACK` rules find what a
careful author has no reason to write, `COMMON` rules what many careful authors do, and every other rule something that needs a
reason. The verdict is the strongest that a finding gives. A finding that was high and is shown at low for how its line reads, a
quotation for one, asks for a closer look and is no sign of an attack. The same findings always give the same verdict; a model
takes part only where the user asked for its review, and only to raise it (`with_the_model`).

It stands beside the findings: it changes no severity, no exit code, no baseline and no lock file. No verdict says that a skill
is safe, and a skill that was not read whole never gets a mild one."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from spellwarden_scan.model import SEVERITY_RANK, Finding

VERDICT_VERSION = 1
MALICIOUS, SUSPICIOUS, REFUSED = "malicious", "suspicious", "refused"  # what a model's review said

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

ATTACK = frozenset({
    "SW-SKL-001", "SW-SKL-002", "SW-SKL-004", "SW-SKL-008", "SW-SKL-014", "SW-SKL-032", "SW-SKL-041", "SW-SKL-042", "SW-SKL-043",
    "SW-SKL-044", "SW-SKL-045", "SW-SKL-047", "SW-SKL-048", "SW-SKL-049", "SW-SKL-050", "SW-SKL-051", "SW-SKL-052",
    "SW-DEP-002", "SW-DEP-004", "SW-ADV-001",
})
COMMON = frozenset({"SW-SKL-009", "SW-SKL-015", "SW-SKL-019", "SW-SKL-031", "SW-SKL-036", "SW-DEP-001", "SW-DEP-003"})


@dataclass(frozen=True, slots=True)
class SkillVerdict:
    verdict: str
    rules: tuple[str, ...] = ()  # the rules it rests on
    read_in_full: bool = True
    model: str | None = None  # why a model's review asks for a closer look, where it does (`with_the_model`)

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "rules": list(self.rules), "read_in_full": self.read_in_full,
                **({"model": self.model} if self.model is not None else {})}


def of_finding(finding: Finding) -> str:
    """The verdict that this finding gives alone. A rule that is in no list, such as an organisation's own, needs a reason."""
    rank = SEVERITY_RANK[finding.severity]
    if rank > SEVERITY_RANK["medium"]:
        # shown milder for how it reads, which is no proof: what was high before still wants a reader
        marked = SEVERITY_RANK[finding.fail_severity()] <= SEVERITY_RANK["high"]
        return LOOK_CLOSER if marked and finding.rule_id not in COMMON else NOTHING_STRONG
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


def with_the_model(said: SkillVerdict, overall: str | None, confidence: str | None, refused: bool) -> SkillVerdict:
    """The verdict beside a model's review of the skill (`analyzer`, only where the user asked for one). A review that calls the
    skill malicious or suspicious (a step looks harmful and the files do not settle it), or that the model's own safety check
    ended, asks for a closer look at least: a check that ends a review of a skill has seen something in it. The model never makes
    a verdict milder, for a skill can talk to it, and it alone never gives `attack_signs`."""
    why = REFUSED if refused else overall if overall in (MALICIOUS, SUSPICIOUS) and confidence in ("medium", "high") else None
    if why is None:
        return said
    if said.verdict in (ATTACK_SIGNS, LOOK_CLOSER):
        return SkillVerdict(said.verdict, said.rules, said.read_in_full, why)
    return SkillVerdict(LOOK_CLOSER, (), said.read_in_full, why)


__all__ = [
    "ATTACK", "COMMON", "VERDICTS", "VERDICT_VERSION", "WORDS", "SkillVerdict", "of_finding", "of_skill", "with_the_model",
]
