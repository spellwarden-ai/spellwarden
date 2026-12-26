"""2.0.0: what each skill can do, in the reports and in the lock file, and what changed since the lock was written.

`spellwarden lock` keeps the names of each skill's capabilities in the lock's `capabilities` block, beside `items`, so that a
scanner that does not know the block reads the lock as before. A scan compares a skill whose content changed with that block: on a
pull or merge request with the lock of the base revision, since a request may write its own lock file, anywhere else with the lock
in the working tree. None of it is a finding, and none of it changes the exit code."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from spellwarden_scan import SkillCapabilities, capabilities, skill_capabilities
from spellwarden_scan.deadline import Deadline, TimeLimit
from spellwarden_scan.frontmatter import FrontmatterLimit
from spellwarden_scan.package import TextLimit
from spellwarden_scan.rules.textparse import ParserUnavailable

from spellwarden_cli import lockread

BLOCK = "capabilities"


def of_skill(skill: Any, *, deadline: Deadline | None = None) -> SkillCapabilities | None:
    """The summary of one discovered skill, its paths as the repository writes them; None when the engine did not read the skill,
    which the scan reports as an error."""
    try:
        found = skill_capabilities(
            skill.engine_files(),  # without the unlisted caches, as the hash in the lock
            root="" if skill.path == "." else skill.path,
            executable_paths=skill.engine_executable(),
            deadline=deadline,
        )
    except (FrontmatterLimit, TextLimit, TimeLimit, ParserUnavailable):
        return None
    return SkillCapabilities.from_dict(
        {
            **found.to_dict(),
            **{
                key: [{**entry.to_dict(), "path": skill.as_written(entry.path)} for entry in getattr(found, key)]
                for key in ("items", "unresolved", "unread")
            },
        }
    )


def lock_block(skills: Iterable[Any]) -> dict:
    """What `spellwarden lock` writes. A skill the engine did not read is kept with its own path as unread."""
    kept = {}
    for skill in skills:
        found = of_skill(skill)
        kept[skill.path] = capabilities.names(found) if found is not None else {"unread": [skill.path]}
    return {"reader": capabilities.READER, "skills": dict(sorted(kept.items()))}


def _stored(root: str, read: Callable[[str, int], bytes] | None) -> tuple[Mapping, dict[str, str], bool] | None:
    """`(names by skill, hash by skill, whether this scanner reads capabilities as the one that wrote them)` of a lock file, None
    without a lock or a block that can be read."""
    try:
        lock = lockread.read_lock(root, read)
    except lockread.LockUnreadable:
        return None
    block = lock.get(BLOCK) if lock is not None else None
    if lock is None or not isinstance(block, dict) or not isinstance(block.get("skills"), dict):
        return None
    hashes = {
        item["path"]: item["sha256"] for item in lock["items"] if item["kind"] == "skill" and isinstance(item.get("sha256"), str)
    }
    return block["skills"], hashes, block.get("reader") == capabilities.READER


def reader_of(options: Any, context: Any) -> tuple[Callable[[str, int], bytes] | None, str] | None:
    """Where the lock to compare with is read, and its name in the report; None when a request's base revision cannot be read."""
    if options.staged is not None:
        return options.staged.read, "lock"
    if context is None or context.provider is None or not context.is_request:
        return None if options.root is None else (None, "lock")
    from spellwarden_cli import ci

    if (data := ci.read_at_base(options.root, context, lockread.LOCK_PATH, env=options.env)) is None:
        return None

    def read(_path: str, _limit: int) -> bytes:
        return data

    return read, "base"


def for_report(
    options: Any, context: Any, skills: Iterable[Any], refused: Mapping[str, str], *, deadline: Deadline | None = None
) -> tuple[tuple[dict, ...] | None, tuple[dict, ...]]:
    """`(the summaries, the changes)`. Summaries only when the setting asks for them; changes when the lock to compare with holds
    a `capabilities` block. A skill whose content is the locked one is not read again for a comparison."""
    from spellwarden_cli import lockfile

    where = reader_of(options, context)
    stored = _stored(options.root, where[0]) if where is not None else None
    if stored is None and not options.settings.capabilities:
        return None, ()
    summaries: list[dict] = []
    changes: list[dict] = []
    for skill in skills:
        if skill.path in refused:
            continue
        before = stored[0].get(skill.path) if stored is not None else None
        same = stored is not None and stored[1].get(skill.path) == lockfile.skill_hash(skill)
        if not options.settings.capabilities and (stored is None or same):
            continue
        found = of_skill(skill, deadline=deadline)
        if found is None:
            continue
        if options.settings.capabilities:
            summaries.append({"skill": skill.path, **found.to_dict()})
        if stored is not None and where is not None and not same:
            change = capabilities.change(before if isinstance(before, dict) else {}, found)
            if not change.empty:
                changes.append(
                    {
                        "skill": skill.path,
                        "new_skill": not isinstance(before, dict),
                        "compared_with": where[1],
                        "same_reader": stored[2],
                        **change.to_dict(),
                    }
                )
    return tuple(summaries) if options.settings.capabilities else None, tuple(changes)


# --- in words ------------------------------------------------------------------------------------------------------------


def pairs(entries: Iterable[Mapping]) -> list[tuple[str, str]]:
    return [(entry["kind"], entry["name"]) for entry in entries]


def grouped(summary: Mapping) -> list[tuple[str, list[Mapping]]]:
    """`(the verb, the entries)` for each kind the summary holds."""
    return [
        (capabilities.WORDS[kind], listed)
        for kind in capabilities.KINDS
        if (listed := [item for item in summary["items"] if item["kind"] == kind])
    ]


def not_known(summary: Mapping) -> list[str]:
    """What the summary does not cover, one text each, without marks."""
    texts = [
        f"{capabilities.WORDS[entry['kind']]} something the text does not name: {entry['path']}:{entry['line']} {entry['text']}"
        for entry in summary["unresolved"]
    ]
    texts += [f"not read: {entry['path']} ({entry['reason']})" for entry in summary["unread"]]
    if summary["left_out"]:
        texts.append(f"{summary['left_out']} more entries are past the limits of the summary")
    return texts


HEADING = "What each skill can do (facts, not findings)"


def change_heading(changes: Iterable[Mapping]) -> str:
    where = "the base branch" if any(change["compared_with"] == "base" for change in changes) else ".spellwarden/lock.json"
    return (
        f"What changed in what a skill can do, since the lock file of {where}"
        if where != ".spellwarden/lock.json"
        else f"What changed in what a skill can do, since {where}"
    )


def other_reader(changes: Iterable[Mapping]) -> str | None:
    """A lock written by another release may name less than this one finds: said once."""
    if all(change["same_reader"] for change in changes):
        return None
    return (
        "The lock file was written by a release that reads capabilities another way, so some of these can have been there before."
    )
