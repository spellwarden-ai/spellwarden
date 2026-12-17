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
from collections.abc import Callable, Mapping
from datetime import UTC, datetime

from spellwarden_scan import advisories
from spellwarden_scan.deadline import Deadline
from spellwarden_scan.identity import LinkRefused, nested_skill_roots, package_files
from spellwarden_scan.launchwords import pinned_packages

from spellwarden_cli import clients, files, skill_identity
from spellwarden_cli.discover import Discovery, SkillPackage
from spellwarden_cli.report import Notice, ReportFinding

PREFIX = "SW-ADV-"
MAX_FINDINGS = 1000  # of one scan; the count left out is a notice
MAX_NAMED = 5  # skills or advisories a notice names; it counts the others
# The variables that name the checkout of a CI job: GitLab, GitHub and Gitea, Bitbucket, Azure, Jenkins, CircleCI, Travis, Drone,
# Woodpecker, Buildkite, AppVeyor, CodeBuild, Harness, Codemagic, Bitrise and Cirrus
CHECKOUT_VARIABLES = ("CI_PROJECT_DIR", "GITHUB_WORKSPACE", "BITBUCKET_CLONE_DIR", "BUILD_SOURCESDIRECTORY",
                      "BUILD_REPOSITORY_LOCALPATH", "WORKSPACE", "CIRCLE_WORKING_DIRECTORY", "TRAVIS_BUILD_DIR",
                      "DRONE_WORKSPACE", "CI_WORKSPACE", "BUILDKITE_BUILD_CHECKOUT_PATH", "APPVEYOR_BUILD_FOLDER",
                      "CODEBUILD_SRC_DIR", "HARNESS_WORKSPACE", "CM_BUILD_DIR", "BITRISE_SOURCE_DIR", "CIRRUS_WORKING_DIR")
NOT_LOOKED_UP = "advisories not looked up: "

# The pack this release ships; a test replaces it.
PACK: Callable[[], advisories.Advisories] = advisories.shipped


def skill_hash(found: Discovery, skill: SkillPackage) -> tuple[str | None, str | None]:
    """`(the skill's package hash, None)`, or `(None, why it has none)`: the folder holds content the hash would not cover, so it
    would be the hash of another folder. Two things do not count, for `scan`, `scan --user` and `spellwarden hash` alike: a
    `__pycache__` directory, which Python writes into an installed skill whose other files are still the published ones, and
    what git ignores in the work tree that holds the skill (unless git ignores the skill itself)."""
    root = "" if skill.path == "." else skill.path
    left_out = skill.left_out
    if found.fileset is not None:
        left_out = (*found.fileset.skipped_dirs, *found.fileset.deselected, *found.fileset.too_large)
    else:
        if skill.work_tree is not None:
            skill, left_out = _without_ignored(skill, left_out)
        if not skill.nested:  # `scan --user` keeps the files of a nested skill with those of the skill that holds it
            skill = dataclasses.replace(skill, nested=nested_skill_roots(skill.files, root))
    for path in sorted(left_out):
        if _under(path, skill) and not is_cache(path + "/"):
            return None, f"{path} was not read"
    directories = {link: target for link, target in skill.directories.items() if not is_cache(link + "/")}
    skill = dataclasses.replace(skill, files={path: content for path, content in skill.files.items() if not is_cache(path)},
                                directories=directories)
    package = package_files(skill.files, root, skill.nested)
    if package.unhashable:
        return None, f"{sorted(package.unhashable)[0]} has no place in a package hash"
    try:
        return skill_identity.skill_hashes(found, skill).package_sha256, None
    except LinkRefused as refused:
        return None, f"the link {refused.link} cannot be hashed"


def is_cache(path: str) -> bool:
    """Whether the file lies in a `__pycache__` directory."""
    return "__pycache__" in path.split("/")[:-1]


def _without_ignored(skill: SkillPackage, left_out: tuple[str, ...]) -> tuple[SkillPackage, tuple[str, ...]]:
    top, directory = skill.work_tree
    ignored = {f"{skill.path}/{path}" for path in files.ignored_paths(top, directory)}
    if not ignored:
        return skill, left_out

    def counts(path: str) -> bool:
        parts = path.split("/")
        return path not in ignored and not any("/".join(parts[:end]) + "/" in ignored for end in range(1, len(parts) + 1))

    if f"{skill.path}/./" in ignored or not counts(skill.as_written(skill.engine_key())):
        return skill, left_out
    return (dataclasses.replace(skill, files={path: content for path, content in skill.files.items() if counts(path)}),
            tuple(path for path in left_out if counts(path)))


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
          commit: str | None = None, scope: Callable[[], str | None] = lambda: "") -> list[ReportFinding]:
    """The `SW-ADV-001` findings of the skills and the servers of `found`. `scope()` is the scan root's folder in the
    repository, None when it is not known: no address is compared then. What could not be compared is the notice
    `advisories_not_compared`."""
    if not len(listed):
        return []
    rows: list[tuple[advisories.Hit, ReportFinding]] = []
    by_hash = listed.lists("hash")
    base = None
    if found.skills and listed.lists("address") and advisories.repository(repo) and advisories.commit(commit):
        base = scope()
        if base is None:
            notices.append(Notice("advisories_not_compared", "", "the scan root is in no git work tree, so its folder in the "
                                  "repository is not known and no advisory was compared by address"))
    if by_hash or base is not None:
        unhashed: list[str] = []
        for skill in found.skills:
            digest, reason = skill_hash(found, skill) if by_hash else (None, None)
            if reason is not None:
                unhashed.append(f"{_cut(skill.path)} ({_cut(reason)})")
            subject = advisories.Subject(
                package_sha256=digest,
                **({"repo": repo, "commit": commit, "folder": f"{base}/{skill.path}"} if base is not None else {}))
            path = skill.as_written(skill.engine_key())
            if path not in skill.files:
                path = min(skill.files, default=skill.path)
            rows.extend((hit, ReportFinding(advisories.finding(hit, path), skill.path)) for hit in listed.matches(subject))
        if unhashed:
            notices.append(_not_hashed(unhashed))
    if listed.lists("package"):
        for document in (*found.documents, *found.code_documents):
            if document.error not in (None, "truncated"):
                continue
            for server in document.servers:
                subject = advisories.Subject(packages=pinned_packages(server))
                rows.extend((hit, ReportFinding(advisories.finding(hit, document.path, server.line, name=server.name),
                                                f"{document.path}#{server.name}")) for hit in listed.matches(subject))
    if len(rows) > MAX_FINDINGS:  # what the feed added never pushes out a match of the shipped advisories
        rows.sort(key=lambda row: listed.added_by_feed(row[0]))
        notices.append(Notice("advisory_findings_truncated", "",
                              f"{len(rows) - MAX_FINDINGS} more advisory findings were not kept"))
    return [finding for _, finding in rows[:MAX_FINDINGS]]


def _cut(text: str) -> str:
    return text if len(text) <= 120 else text[:117] + "..."


def _not_hashed(skills: list[str]) -> Notice:
    count = len(skills)
    lead = "1 skill has no package hash, so it was" if count == 1 else f"{count} skills have no package hash, so they were"
    more = f"; and {count - MAX_NAMED} more" if count > MAX_NAMED else ""
    return Notice("advisories_not_compared", "", f"{lead} not compared with the hashes the advisories list: "
                  f"{'; '.join(sorted(skills)[:MAX_NAMED])}{more}")


def run_phase(options, found: Discovery, notices: list[Notice], *, deadline: Deadline | None = None) -> list[ReportFinding]:
    """The check of a repository scan: the shipped pack and, when the settings ask for it, the live feed, whose reading
    `deadline`, the scan's, bounds too."""
    listed, withdrawn = PACK(), frozenset()
    if options.settings.advisories_live:
        if options.staged is not None:
            notices.append(_not_looked_up("--staged makes no network call"))
        elif found.skills or any(document.servers for document in (*found.documents, *found.code_documents)):
            live, withdrawn = _live(options, notices, deadline)
            listed = listed.with_live(live)
    if not len(listed):
        return []
    from spellwarden_cli import ci  # here, like the other seams of `run`

    repo, commit = _source(options)
    findings = check(found, listed, notices, repo=repo, commit=commit,
                     scope=lambda: ci.scope_path(options.root) if files.work_tree_top(options.root) is not None else None)
    matched = {row.finding.title.rpartition(" ")[2] for row in findings}
    for identifier in sorted(matched & withdrawn):
        notices.append(Notice("advisory_withdrawn", "", f"advisory {identifier} was withdrawn after this version of the scanner "
                              "was released; its finding stays until you update the scanner"))
    return findings


def _not_looked_up(reason: str) -> Notice:
    return Notice("advisories_not_looked_up", "", NOT_LOOKED_UP + reason)


def in_checkout(directory: str, root: str, env: Mapping[str, str]) -> bool:
    """Whether the directory lies where a commit of the scanned repository can put files: in the scan root, in the work tree that
    holds it, or in the checkout the CI names (`CHECKOUT_VARIABLES`), as written or with every link resolved."""
    named = [value for value in (env.get(name, "").strip() for name in CHECKOUT_VARIABLES) if value]
    tops = [root, files.work_tree_top(root), files.work_tree_top(os.path.realpath(root)),
            *(path for path in map(os.path.expanduser, named) if os.path.isabs(path))]
    written, resolved = os.path.abspath(directory), os.path.realpath(directory)
    for top in tops:
        if top is None:
            continue
        for path, place in ((written, os.path.abspath(top)), (resolved, os.path.realpath(top))):
            if clients.relative_to(path, place) is not None:
                return True
        if _holds(os.path.realpath(top), resolved):
            return True
    return False


def _holds(top: str, path: str) -> bool:
    """Whether `top` is `path` or a directory above it by the file system's own identity: a name in another case, a short name."""
    while True:
        try:
            if os.path.samefile(top, path):
                return True
        except OSError:
            pass  # one of them does not exist yet
        parent = os.path.dirname(path)
        if parent == path:
            return False
        path = parent


def _live(options, notices: list[Notice], deadline: Deadline | None) -> tuple[list[advisories.Advisory], frozenset[str]]:
    from spellwarden_cli import advisories_live, probing  # here: only a live lookup imports them

    home = os.path.expanduser("~")
    cache: str | None = options.advisories_cache or advisories_live.cache_directory(sys.platform, options.env, home)
    if in_checkout(cache, options.root, options.env):
        notices.append(Notice("advisories_cache_unused", "", "the advisory cache directory is inside the scanned repository or "
                              "the CI job's checkout, where a commit can put files, so no cache was used; name another one with "
                              "--advisories-cache"))
        cache = None
    feed = advisories_live.fetch(cache=cache, on_event=probing.event_logger(options.log), deadline=deadline)
    words = _live_words(feed, options.settings.advisories_live_origin, advisories_live.NOW())
    notices.append(Notice("advisories_live", "", words))
    if feed.disagree:
        named = ", ".join(sorted(feed.disagree)[:MAX_NAMED])
        more = f" and {len(feed.disagree) - MAX_NAMED} more" if len(feed.disagree) > MAX_NAMED else ""
        notices.append(Notice("advisories_feed_disagrees", "", "the list of the advisory feed and the records disagree on "
                              f"whether these are withdrawn, and the records were used: {named}{more}"))
    if feed.shortfalls:
        notices.append(_not_looked_up("; ".join(feed.shortfalls)))
    return feed.advisories, frozenset(feed.withdrawn)


def _live_words(feed, origin: str | None, now: float) -> str:
    lead = f"the live advisory feed was read, as {origin or 'the settings'} asks: "
    count = f"{feed.read} {'record' if feed.read == 1 else 'records'}"
    if feed.listed_at is None:
        return f"{lead}{count}, and no list of advisories"
    if not feed.list_cached:
        return f"{lead}{count}; the list came from the feed during this scan"
    minutes = max(0, int(now - feed.listed_at)) // 60
    at = datetime.fromtimestamp(feed.listed_at, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (f"{lead}{count}, {feed.cached} of them from the cache; the list came from the cache, which fetched it at {at}, "
            f"{minutes // 60} h {minutes % 60} min ago")


__all__ = ["CHECKOUT_VARIABLES",
           "MAX_FINDINGS", "NOT_LOOKED_UP", "PREFIX", "check", "in_checkout", "is_cache", "run_phase", "skill_hash"]
