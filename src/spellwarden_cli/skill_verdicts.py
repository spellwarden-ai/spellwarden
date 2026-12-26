"""2.0.0: the verdict on each skill of a scan (`spellwarden_scan.verdict`) from its open findings, for the reports. It changes no
severity, no exit code, no baseline and no lock file, and is not uploaded."""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Any

from spellwarden_scan import verdict

HEADING = "Verdict on each skill (from its findings together; none says that a skill is safe)"
NAMED = (verdict.ATTACK_SIGNS, verdict.LOOK_CLOSER, verdict.NOT_READ)  # each such skill by name, the others as a count


def for_report(skills: Iterable[Any], findings: Sequence[Any], refused: Collection[str], notices: Iterable[Any],
               errors: Iterable[Any]) -> tuple[dict, ...]:
    """One entry for each skill, in path order. An accepted finding does not count. `refused` are the skills the engine did not
    judge; an error in a skill's folder, or a notice that something in it was not judged, says that it was not read in full."""
    paths = sorted(skill.path for skill in skills)
    unread = {*refused, *(error.path for error in errors), *(one.path for one in notices if one.code in verdict.NOT_READ_NOTICES)}
    not_whole = {owner for path in unread for owner in _owners(path, paths)}
    held: dict[str, list] = {path: [] for path in paths}
    for row in findings:
        if row.item in held and not row.suppressed:
            held[row.item].append(row.finding)
    return tuple({"skill": path, **verdict.of_skill(rows, read_in_full=path not in not_whole).to_dict()}
                 for path, rows in held.items())


def _owners(path: str, skills: Iterable[str]) -> list[str]:
    return [skill for skill in skills if path == skill or skill == "." or path.startswith(skill + "/")]


def words(entry: Mapping) -> str:
    """The verdict of one skill with the rules it rests on."""
    said = verdict.WORDS[entry["verdict"]] + (f" ({', '.join(entry['rules'])})" if entry["rules"] else "")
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
