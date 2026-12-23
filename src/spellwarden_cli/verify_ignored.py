"""`spellwarden verify`, what the scan did not list (1.46.0). A scan lists files the way git does, so what git ignores is no item
of it and no finding; an agent loads it from the disk all the same. The ignore rules, `.git/info/exclude` and `core.excludesFile`
among them, came with the folder that was handed over, so they are never trusted to leave content out without a word: the folder
is walked without git, and what the walk finds beyond the scan is said here."""
from __future__ import annotations

import dataclasses
import functools
import os
from collections.abc import Mapping, Sequence

from spellwarden_scan import RuleSet, codeservers

from spellwarden_cli import discover, files, framework_code, nested_repositories, run
from spellwarden_cli.output.attestation import inside
from spellwarden_cli.report import Notice, ReportFinding, mark_in_tests
from spellwarden_cli.settings import Settings

NAMED = 5  # files or folders a notice names
NOT_COVERED = ("Git ignores {files} an agent reads as instructions, and no attestation covers {it} ({names}). The scan found "
               "nothing in {it}.")
TOO_MUCH_CODE = ("Git ignores more source files of framework projects than the scan reads "
                 f"({framework_code.MAX_FILES:,} files or {framework_code.MAX_BYTES // 2**20} MiB), so no MCP server declared in "
                 "the rest was judged: {left} not read; check a clean copy to have every file read")
NOT_OPENED = "Git ignores {folders} that could not be opened, so nothing is known about what {it} ({names})."
SAID = 20  # notices of the scanner about links and names; past it one more gives the number of the others
# what the walk says of the whole listing, or of a large file that is no agent content
NOT_CARRIED = frozenset({"no_agent_content", "upload_paths_scan_root", "exec_bits_unknown", "file_missing", "file_too_large"})


@dataclasses.dataclass(frozen=True)
class Ignored:
    """`rows`: what is not verified, `(kind, path, reason)`: the skills, plugin folders, agent cards and configuration files, the
    links to content that was not read, and the folders that may hold some. `findings`: those of the instruction files and of the
    servers in framework code. `notices` name the files without one, and say what was not looked into."""
    rows: tuple[tuple[str, str, str], ...] = ()
    findings: tuple[ReportFinding, ...] = ()
    notices: tuple[Notice, ...] = ()
    errors: tuple[Notice, ...] = ()


def _names(paths: Sequence[str]) -> str:
    more = len(paths) - NAMED
    return ", ".join(nested_repositories.named(path) for path in paths[:NAMED]) + (f" and {more:,} more" if more > 0 else "")


def _pieces(found: discover.Discovery) -> set[tuple[str, str]]:
    return {*(("skill", skill.path) for skill in found.skills), *(("plugin-dir", plugin.path) for plugin in found.plugin_dirs),
            *(("agent-card", card.path) for card in found.agent_cards),
            *(("config", document.path) for document in found.documents)}


def _plugin_sources(scanned: discover.Discovery) -> list[str]:
    """The folders the marketplaces of the scan name as the source of a plugin."""
    return [plugin.source.local_path for document in scanned.documents for plugin in document.plugins
            if plugin.source.kind == "local" and plugin.source.local_path]


def _holds_more(root: str, folder: str, listed: set[str], *, skill_only: bool) -> bool:
    """Whether `folder`, one of those no listing enters, holds something the scan did not list; `skill_only`: whether that is a
    `SKILL.md` directly in it. True when it cannot be told. It stops at the first one."""
    place = os.path.join(root, *folder.split("/"))
    if os.path.islink(place):
        return folder not in listed
    unread: list[OSError] = []
    for directory, folders, names in os.walk(place, onerror=unread.append):
        base = os.path.relpath(directory, root).replace(os.sep, "/")
        if skill_only:
            return any(name.lower() == "skill.md" and f"{base}/{name}" not in listed for name in (*names, *folders))
        found = (*names, *(name for name in folders if os.path.islink(os.path.join(directory, name))))
        if any(f"{base}/{name}" not in listed for name in found):
            return True
    return bool(unread)


def _can_be_entered(place: str) -> bool:
    """Whether a file in the folder `place`, which cannot be listed, can be opened by its name."""
    try:
        os.stat(os.path.join(place, "AGENTS.md"))
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


def _limited(notices: Sequence[Notice]) -> list[Notice]:
    told = [Notice(notice.code, notice.path, f"{notice.path}: {notice.message}" if notice.path else notice.message)
            for notice in sorted(set(notices), key=lambda notice: (notice.path, notice.code))]
    more = len(told) - SAID
    if more > 0:
        told[SAID:] = [Notice(told[SAID].code, "", f"{more:,} more {'notice' if more == 1 else 'notices'} of what was not read")]
    return told


def look(root: str, scanned: discover.Discovery, settings: Settings, env: Mapping[str, str]) -> Ignored:
    """What is on the disk below `root` and not in `scanned`, the discovery of the scan. A nested repository the scan names is
    left to its own row, and what lies in the folder of a skill or a plugin of the scan to the comparison with its digest."""
    listed = scanned.fileset
    if listed is None or not listed.git_listed:
        return Ignored()  # the scan walked the folder itself
    walked = files.list_files(root, settings, git="", env=env, twins=True)
    apart = [repository.path for repository in listed.repositories]

    def ours(path: str) -> bool:
        return not any(inside(path, folder) for folder in apart)

    folders = run.content_folders(scanned)

    def apart_from_items(path: str) -> bool:
        return ours(path) and not any(inside(path, folder) for folder in folders)

    said = {error.path for error in scanned.errors} | {error.path for error in listed.errors}
    rows: list[tuple[str, str, str]] = []
    closed: list[str] = []
    kinds: set[str] = set()
    for path in sorted(error.path for error in walked.errors if ours(error.path) and error.path not in said):
        place = os.path.join(root, *path.split("/"))
        kind = "folder" if os.path.isdir(place) else "file"
        if discover.in_agent_place(path) or _can_be_entered(place):
            rows.append((kind, path, "ignored_not_opened"))
        else:
            closed.append(path)
            kinds.add(kind)
    notices = []
    if closed:
        notices.append(Notice("ignored_not_opened", closed[0] if len(closed) == 1 else "", NOT_OPENED.format(
            folders=f"1 {min(kinds)}" if len(closed) == 1 else f"{len(closed):,} {'s and '.join(sorted(kinds))}s",
            it="it holds" if len(closed) == 1 else "they hold", names=_names(closed))))
    # what the scan itself did not read, at a place where an agent does: no change of the exit code, as in `scan`
    unread = [notice for notice in scanned.notices if notice.code == "symlink_skipped" and discover.agent_place(notice.path)]
    unread += [notice for notice in listed.notices if notice.code == "non_utf8_path"]
    # a name that is not UTF-8, which only the walk saw
    odd = {notice for notice in walked.notices if notice.code == "non_utf8_path"} - {*listed.notices}
    for notice in filter(lambda notice: apart_from_items(notice.path), odd):
        if discover.in_agent_place(notice.path):
            rows.append(("file", notice.path, "ignored_by_git"))
        else:
            unread.append(notice)
    known = {*listed.paths(), *listed.too_large, *(link.path for link in listed.links)}
    there = {*walked.paths(), *walked.too_large, *(link.path for link in walked.links)}
    # Folders no listing enters (`node_modules`, `.venv`, `venv`, `__pycache__`), where an agent reads them by any name. An item
    # of the scan has its digest compared, and packages and caches lie elsewhere in an ordinary checkout.
    caches = {*(entry.path for entry in listed.caches), *listed.caches_too_large}
    sources = _plugin_sources(scanned)
    for path in filter(apart_from_items, walked.skipped_dirs):
        reads = discover.read_by_an_agent(path) or any(inside(path, source) or inside(source, path) for source in sources)
        if ((reads or path.lower().split("/")[-2:-1] == ["skills"])
                and _holds_more(root, path, known | caches, skill_only=not reads)):
            rows.append(("folder", path, "ignored_by_git"))
    if not any(ours(path) for path in there - known):
        return Ignored(tuple(rows), notices=(*notices, *_limited(unread)))

    find = functools.partial(discover.discover, walked, listed_cards=settings.a2a.cards,
                             agents_configured=bool(settings.a2a.agents), before=scanned)
    found = find()
    rows += [(kind, path, "ignored_by_git") for kind, path in _pieces(found) - _pieces(scanned)
             if ours(path) and not (kind in ("skill", "plugin-dir") and path in folders)]
    errors = [error for error in found.errors if error.path not in said and apart_from_items(error.path)]
    # A limit is one for the ignored files by themselves. Source files are nothing an agent reads, unless they lie where it does.
    for error in [error for error in errors if error.code == "framework_code_limit"]:
        if not any(codeservers.is_candidate(path) and discover.in_agent_place(path) for path in there - known):
            errors.remove(error)
            left = error.message.partition("; ")[2].partition(" not read")[0]
            notices.append(Notice(error.code, "", TOO_MUCH_CODE.format(left=left)))
    # a link that stands where no agent reads and cannot be followed is said, like one that leads out of the folder
    links = {link.path for link in walked.links} - known
    for error in [error for error in errors if error.code == "unsafe_path" and error.path in links]:
        if not discover.agent_place(error.path):
            errors.remove(error)
            unread.append(Notice("symlink_skipped", error.path, "symbolic link that cannot be followed; skipped"))

    # Links. One that ends at a file or a folder of the walk leaves nothing unread that is agent content at its own path; what an
    # agent reads only through the link, `--follow-links` shows.
    skipped = {notice.path for notice in found.notices if notice.code == "symlink_skipped" and notice.path not in known
               and apart_from_items(notice.path)}
    ends = discover.read_elsewhere(walked, sorted(skipped))
    places = {path for path in skipped if discover.agent_place(path)}
    hidden = places - ends
    if places & ends:
        followed = find(follow_links=True)
        own = {file.path for file in found.instruction_files}
        reached = {file.path for file in followed.instruction_files if file.path not in own} | {e.path for e in followed.errors}
        hidden |= {path for path in places & ends if any(inside(one, path) for one in reached)}
    rows += [("link", path, "ignored_by_git") for path in hidden]

    seen = {file.path for file in scanned.instruction_files} | {document.path for document in scanned.code_documents}
    instructions = tuple(file for file in found.instruction_files if ours(file.path) and file.path not in seen)
    code = tuple(document for document in found.code_documents if ours(document.path) and document.path not in seen)
    only = dataclasses.replace(found, skills=(), documents=(), instruction_files=instructions, code_documents=code)
    refused: dict[str, str] = {}
    told: list[Notice] = []
    judged = run.engine_findings(only, RuleSet.baseline(), told, errors, reviewed=settings.reviewed, refused=refused)
    findings = tuple(row for row in run.apply_reviewed(list(mark_in_tests(judged))) if not row.suppressed)
    with_one = {row.finding.location.path for row in findings}
    clean = [file.path for file in instructions if file.path not in with_one and file.path not in refused]
    if clean:
        notices.append(Notice("ignored_not_covered", "", NOT_COVERED.format(
            files="1 file" if len(clean) == 1 else f"{len(clean):,} files", it="it" if len(clean) == 1 else "them",
            names=_names(clean))))
    before = {(notice.code, notice.path) for notice in (*scanned.notices, *listed.notices)}
    unread += [notice for notice in (*found.notices, *walked.notices, *told)
               if notice.code not in NOT_CARRIED and notice not in odd and (notice.code, notice.path) not in before
               and notice.path not in ends | hidden and apart_from_items(notice.path)]
    return Ignored(tuple(sorted(rows)), findings, (*notices, *_limited(unread)), tuple(errors))
