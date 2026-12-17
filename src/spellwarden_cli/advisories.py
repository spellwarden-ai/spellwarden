"""The advisory check of a scan (1.37.0): which skills and servers are, byte for byte, version for version or at their address,
content that a Spellwarden advisory lists (`SW-ADV-001`). The advisories are the pack the engine ships and, with
`--advisories-live`, the public feed together with it. The matcher is `spellwarden_scan.advisories`; this module only says what a
scan knows of each item.

Without an advisory of a kind nothing is computed for that kind: with an empty pack no file is hashed and no address is worked
out. The feed only ever adds a finding or a notice: it cannot end a scan, and a failure to read it changes no finding and no
exit code."""
from __future__ import annotations

import dataclasses
import os
import sys
from collections.abc import Callable

from spellwarden_scan import advisories
from spellwarden_scan.guardline import hidden_guard
from spellwarden_scan.identity import LinkRefused, nested_skill_roots, package_files
from spellwarden_scan.rules.config import registry_packages

from spellwarden_cli import clients, skill_identity
from spellwarden_cli.discover import Discovery, SkillPackage
from spellwarden_cli.report import Notice, ReportFinding

PREFIX = "SW-ADV-"
MAX_FINDINGS = 1000  # of one scan; the count left out is a notice
MAX_NAMED = 5  # packages the notice `advisories_other_registry` names, and advisories it names for one of them
NOT_LOOKED_UP = "advisories not looked up: "

# The pack this release ships; a test replaces it.
PACK: Callable[[], advisories.Advisories] = advisories.shipped


def skill_hash(found: Discovery, skill: SkillPackage) -> tuple[str | None, str | None]:
    """`(the skill's package hash, None)`, or `(None, why it has none)`: the folder holds content the hash would not cover, so it
    would be the hash of another folder. A `__pycache__` directory the listing left out does not count: Python writes one into an
    installed skill, whose other files are still the published ones."""
    root = "" if skill.path == "." else skill.path
    left_out = skill.left_out
    if found.fileset is not None:
        left_out = (*found.fileset.skipped_dirs, *found.fileset.deselected, *found.fileset.too_large)
    elif not skill.nested:  # `scan --user` keeps the files of a nested skill with those of the skill that holds it
        skill = dataclasses.replace(skill, nested=nested_skill_roots(skill.files, root))
    for path in sorted(left_out):
        if _under(path, skill) and path.rpartition("/")[2] != "__pycache__":
            return None, f"{path} was not read"
    package = package_files(skill.files, root, skill.nested)
    if package.unhashable:
        return None, f"{sorted(package.unhashable)[0]} has no place in a package hash"
    try:
        return skill_identity.skill_hashes(found, skill).package_sha256, None
    except LinkRefused as refused:
        return None, f"the link {refused.link} cannot be hashed"


def _under(path: str, skill: SkillPackage) -> bool:
    inside = skill.path == "." or path == skill.path or path.startswith(skill.path + "/")
    return inside and not any(path == inner or path.startswith(inner + "/") for inner in skill.nested)


def _source(options) -> tuple[str | None, str | None]:
    """The repository and the commit the scanned files are: `--repo` and `--commit`, else the CI job's. None for a local run,
    whose files may differ from its last commit, and for `--staged`."""
    if options.staged is not None:
        return None, None
    if options.source is not None:
        return options.source
    if options.context is None or options.context.provider is None:
        return None, None
    return options.context.repository_url, options.context.sha


def check(found: Discovery, listed: advisories.Advisories, notices: list[Notice], *, repo: str | None = None,
          commit: str | None = None, scope: Callable[[], str] = lambda: "") -> list[ReportFinding]:
    """The `SW-ADV-001` findings of the skills and the servers of `found`. `scope()` is the scan root's folder in the
    repository."""
    if not len(listed):
        return []
    rows: list[tuple[advisories.Hit, ReportFinding]] = []
    by_hash = listed.lists("hash")
    base = scope() if listed.lists("address") and advisories.repository(repo) and advisories.commit(commit) else None
    if by_hash or base is not None:
        for skill in found.skills:
            subject = advisories.Subject(
                package_sha256=skill_hash(found, skill)[0] if by_hash else None,
                **({"repo": repo, "commit": commit, "folder": f"{base}/{skill.path}"} if base is not None else {}))
            path = skill.as_written(skill.engine_key())
            if path not in skill.files:
                path = min(skill.files, default=skill.path)
            rows.extend((hit, ReportFinding(advisories.finding(hit, path), skill.path)) for hit in listed.matches(subject))
    if listed.lists("package"):
        left_out: list[tuple[bool, str]] = []
        for document in (*found.documents, *found.code_documents):
            if document.error not in (None, "truncated"):
                continue
            for server in document.servers:
                if server.command and hidden_guard(server.command, server.args):
                    continue  # the notice `guard_not_read` says that this launch was not read
                packages = registry_packages(server)
                for package in packages.elsewhere:
                    also = [hit.advisory.id for hit in listed.matches(advisories.Subject(packages=(package,)))]
                    left_out.append((not also, f"{_cut(package[1])}@{_cut(package[2])} of {document.path}#{_cut(server.name)}" + (
                        f" ({', '.join(also[:MAX_NAMED])} lists this name and version of the public registry)" if also else "")))
                subject = advisories.Subject(packages=packages.public)
                rows.extend((hit, ReportFinding(advisories.finding(hit, document.path, server.line, name=server.name),
                                                f"{document.path}#{server.name}")) for hit in listed.matches(subject))
        if left_out:
            notices.append(_elsewhere(left_out))
    if len(rows) > MAX_FINDINGS:  # what the feed added never pushes out a match of the shipped advisories
        rows.sort(key=lambda row: listed.added_by_feed(row[0]))
        notices.append(Notice("findings_truncated", "", f"{len(rows) - MAX_FINDINGS} more advisory findings were not kept"))
    return [finding for _, finding in rows[:MAX_FINDINGS]]


def _cut(text: str) -> str:
    return text if len(text) <= 100 else text[:97] + "..."


def _elsewhere(left_out: list[tuple[bool, str]]) -> Notice:
    """The packages that were not compared because their launch takes them from another registry, those whose name and version an
    advisory lists first."""
    count = len(left_out)
    named = [text for _unlisted, text in sorted(left_out, key=lambda row: row[0])[:MAX_NAMED]]
    more = f" and {count - len(named)} more" if count > len(named) else ""
    noun = "package is" if count == 1 else "packages are"
    return Notice("advisories_other_registry", "", f"{count} launched {noun} from another registry than the public one, so "
                  f"advisories were not compared by package: {'; '.join(named)}{more}")


def run_phase(options, found: Discovery, notices: list[Notice]) -> list[ReportFinding]:
    """The check of a repository scan: the shipped pack and, when the settings ask for it, the live feed."""
    listed, withdrawn = PACK(), frozenset()
    if options.settings.advisories_live:
        if options.staged is not None:
            notices.append(_not_looked_up("--staged makes no network call"))
        elif found.skills or any(document.servers for document in (*found.documents, *found.code_documents)):
            live, withdrawn = _live(options, notices)
            listed = listed.with_live(live)
    if not len(listed):
        return []
    from spellwarden_cli import ci  # here, like the other seams of `run`

    repo, commit = _source(options)
    findings = check(found, listed, notices, repo=repo, commit=commit, scope=lambda: ci.scope_path(options.root))
    matched = {row.finding.title.rpartition(" ")[2] for row in findings}
    for identifier in sorted(matched & withdrawn):
        notices.append(Notice("advisory_withdrawn", "", f"advisory {identifier} was withdrawn after this version of the scanner "
                              "was released; its finding stays until you update the scanner"))
    return findings


def _not_looked_up(reason: str) -> Notice:
    return Notice("advisories_not_looked_up", "", NOT_LOOKED_UP + reason)


def _live(options, notices: list[Notice]) -> tuple[list[advisories.Advisory], frozenset[str]]:
    from spellwarden_cli import advisories_live, probing  # here: only a live lookup imports them

    home = os.path.expanduser("~")
    cache: str | None = options.advisories_cache or advisories_live.cache_directory(sys.platform, options.env, home)
    if clients.relative_to(os.path.realpath(cache), os.path.realpath(options.root)) is not None:
        notices.append(Notice("advisories_cache_unused", "", "the advisory cache directory is inside the scan root, whose files "
                              "are what is judged, so no cache was used; name another one with --advisories-cache"))
        cache = None
    feed = advisories_live.fetch(cache=cache, on_event=probing.event_logger(options.log))
    options.log(f"advisories: {len(feed.advisories)} read from the feed")
    if feed.shortfalls:
        notices.append(_not_looked_up("; ".join(feed.shortfalls)))
    return feed.advisories, frozenset(feed.withdrawn)


__all__ = ["MAX_FINDINGS", "NOT_LOOKED_UP", "PREFIX", "check", "run_phase", "skill_hash"]
