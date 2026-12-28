"""2.0.0: the verdict on each skill of a scan (`spellwarden_scan.verdict`) from its open findings, for the reports. It changes no
severity, no exit code, no baseline and no lock file, and is not uploaded."""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Any

from spellwarden_scan import verdict

HEADING = "Verdict on each skill (from its findings together; none says that a skill is safe)"
# The notices that can name a skill's folder and say nothing of how much of it was judged. Every other one takes the mild
# verdicts away, so that a new notice does so until somebody has decided that it need not.
NOT_ABOUT_READING = frozenset({
    "a2a_card_not_checked", "attestation_not_available", "baseline_expired", "baseline_mismatch", "file_missing",
    "framework_declaration_computed", "osv_not_looked_up", "osv_record_unread", "package_hash_mismatch", "package_not_inspected",
    "probe_list_incomplete", "probe_not_judged", "probe_skipped", "reference_changed", "reference_not_config",
    "reference_not_judged", "reference_not_locked", "reference_not_pinned", "reg_baseline_from_base", "skill_name_case",
    "text_read_with_errors", "tools_changed", "tools_not_compared", "upload_paths_scan_root",
})
MODEL_WORDS = {verdict.MALICIOUS: "the model calls it malicious", verdict.SUSPICIOUS: "the model calls it suspicious",
               verdict.REFUSED: "the model's safety check ended its review"}
NAMED = (verdict.ATTACK_SIGNS, verdict.LOOK_CLOSER, verdict.NOT_READ)  # each such skill by name, the others as a count


def for_report(skills: Iterable[Any], findings: Sequence[Any], refused: Collection[str], notices: Iterable[Any],
               errors: Iterable[Any], analysis: Iterable[Mapping] | None = None) -> tuple[dict, ...]:
    """One entry for each skill, in path order. An accepted finding does not count. `refused` are the skills the engine did not
    judge. A skill was not read in full when an error or a notice names something in its folder (but `NOT_ABOUT_READING`), and no
    skill was when an error, or a notice that findings were left out, names no place."""
    paths = sorted(skill.path for skill in skills)
    errors, notices = list(errors), list(notices)
    left_out = ("findings_truncated", "advisory_findings_truncated")
    if any(not one.path for one in errors) or any(not one.path and one.code in left_out for one in notices):
        not_whole = set(paths)
    else:
        unread = {*refused, *(one.path for one in errors), *(one.path for one in notices if one.code not in NOT_ABOUT_READING)}
        not_whole = {owner for path in unread if path for owner in _owners(path, paths)}
    held: dict[str, list] = {path: [] for path in paths}
    for row in findings:
        if row.item in held and not row.suppressed:
            held[row.item].append(row.finding)
    reviews = {entry["skill"]: entry for entry in analysis or () if "kind" not in entry}

    def of(path: str, rows: list) -> verdict.SkillVerdict:
        said, review = verdict.of_skill(rows, read_in_full=path not in not_whole), reviews.get(path) or {}
        overall = review.get("overall") or {}
        return verdict.with_the_model(said, overall.get("verdict"), overall.get("confidence"), review.get("reason") == "refused")

    return tuple({"skill": path, **of(path, rows).to_dict()} for path, rows in held.items())


def _owners(path: str, skills: Iterable[str]) -> list[str]:
    return [skill for skill in skills if path == skill or skill == "." or path.startswith(skill + "/")]


def words(entry: Mapping) -> str:
    """The verdict of one skill with the rules it rests on."""
    why = [*entry["rules"], *([MODEL_WORDS[entry["model"]]] if entry.get("model") else ())]
    said = verdict.WORDS[entry["verdict"]] + (f" ({', '.join(why)})" if why else "")
    return said if entry["read_in_full"] or entry["verdict"] == verdict.NOT_READ else f"{said}; not read in full"


def named(entries: Iterable[Mapping]) -> list[Mapping]:
    """The skills a report names, the strongest verdict first."""
    rows = [one for one in entries if one["verdict"] in NAMED]
    return sorted(rows, key=lambda one: (NAMED.index(one["verdict"]), one["skill"]))


def counted(entries: Sequence[Mapping]) -> list[str]:
    """One line for each verdict whose skills a report only counts."""
    lines = []
    for one in verdict.VERDICTS:
        count = sum(entry["verdict"] == one for entry in entries)
        if count and one not in NAMED:
            lines.append(f"{count} {'skill' if count == 1 else 'skills'}: {verdict.WORDS[one]}")
    return lines
