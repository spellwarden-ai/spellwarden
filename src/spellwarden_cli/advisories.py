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
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from datetime import UTC, datetime

from spellwarden_scan import advisories
from spellwarden_scan.deadline import Deadline, TimeLimit
from spellwarden_scan.frontmatter import FrontmatterLimit
from spellwarden_scan.identity import LinkRefused, nested_skill_roots, package_files
from spellwarden_scan.launchwords import package_names, pinned_packages
from spellwarden_scan.package import ContentLimit, TextLimit
from spellwarden_scan.rules.textparse import ParserUnavailable
from spellwarden_scan.scan import scan_listed_addresses

from spellwarden_cli import clients, distant_links, files, skill_identity
from spellwarden_cli.discover import Discovery, SkillPackage, discover
from spellwarden_cli.report import SHIPPED_NOT_KEPT, Notice, ReportFinding
from spellwarden_cli.settings import Settings

PREFIX = "SW-ADV-"
_REFUSED = (ContentLimit, TextLimit, ParserUnavailable, FrontmatterLimit)
MAX_FINDINGS = 1000  # of one scan, the shipped advisories' first; the count left out is a notice
MAX_NAMED = 5  # skills or advisories a notice names; it counts the others
# The variables that name the checkout of a CI job: GitLab, GitHub and Gitea, Bitbucket, Azure, Jenkins, CircleCI, Travis, Drone,
# Woodpecker, Buildkite, AppVeyor, CodeBuild, Harness, Codemagic, Bitrise and Cirrus
CHECKOUT_VARIABLES = ("CI_PROJECT_DIR", "GITHUB_WORKSPACE", "BITBUCKET_CLONE_DIR", "BUILD_SOURCESDIRECTORY",
                      "BUILD_REPOSITORY_LOCALPATH", "WORKSPACE", "CIRCLE_WORKING_DIRECTORY", "TRAVIS_BUILD_DIR",
                      "DRONE_WORKSPACE", "CI_WORKSPACE", "BUILDKITE_BUILD_CHECKOUT_PATH", "APPVEYOR_BUILD_FOLDER",
                      "CODEBUILD_SRC_DIR", "HARNESS_WORKSPACE", "CM_BUILD_DIR", "BITRISE_SOURCE_DIR", "CIRRUS_WORKING_DIR")
NOT_LOOKED_UP = "advisories not looked up: "
NOT_KEPT = " more findings of the live advisory feed were not kept"

# The pack this release ships; a test replaces it.
PACK: Callable[[], advisories.Advisories] = advisories.shipped


@dataclasses.dataclass(frozen=True)
class Hashes:
    """The two package hashes of a skill: without what git ignores (`listed`) and with every file (`every`), each None when there
    is none. A skill can bring the ignore rules itself, so neither alone says what it holds. `reason` says why the
    first is None, or else why the second is."""
    listed: str | None
    every: str | None
    reason: str | None = None


def skill_hashes(found: Discovery, skill: SkillPackage, ignored: Ignored | None = None) -> Hashes:
    """Both hashes of a skill, of `scan` (`ignored` is what git ignores in the scan root) and of `scan --user`."""
    listed, reason = skill_hash(found, skill)
    if found.fileset is None:
        every, other = listed, None
        if skill.work_tree is not None:
            every, other = skill_hash(found, dataclasses.replace(skill, work_tree=None))
    elif ignored is not None and ignored.touches(skill.path):
        opened = skill_identity.at_or_below(found.fileset.opened_dirs, skill.path)
        prefix = "" if skill.path == "." else f"{skill.path}/"
        every, other = folder_hash(os.path.join(found.fileset.root, *skill.path.split("/")),
                                   frozenset(path.removeprefix(prefix) for path in opened))
    else:
        every, other = listed, None
    return Hashes(listed, every, reason or other)


class Ignored:
    """What git ignores in the scan root of a listing, asked of git once."""

    def __init__(self, fileset: files.FileSet | None, env: Mapping[str, str] | None = None) -> None:
        self._inside: set[str] = set()  # each directory with something ignored below it
        self._whole: set[str] = set()  # each directory that is ignored itself
        top = None
        if fileset is not None and fileset.git_listed and fileset.index is None:  # `--staged` judges the index, not the disk
            top = files.work_tree_top(fileset.root)
        for path in files.ignored_paths(top, fileset.root, env) if top is not None else ():
            if is_cache(path) or path.endswith("__pycache__/"):
                continue
            name = path.removeprefix("./").rstrip("/")
            if path.endswith("/"):
                self._whole.add(name)
            while name:
                name = name.rpartition("/")[0]
                if name in self._inside:
                    break
                self._inside.add(name)

    def touches(self, skill: str) -> bool:
        name = "" if skill == "." else skill
        parts = name.split("/") if name else []
        return name in self._inside or any("/".join(parts[:end]) in self._whole for end in range(len(parts) + 1))


def folder_hash(path: str, opened: Collection[str] = ()) -> tuple[str | None, str | None]:
    """The package hash of the skill in the directory `path` with every file it holds, read without git; or why it has none.
    2.3.0: `opened` are the dependency folders in it, by their paths from `path`, that the scan read (`_judged`)."""
    fileset = files.list_files(path, Settings(), git="")
    found = discover(fileset)
    skill = next((skill for skill in found.skills if skill.path == "."), None)
    unread = unread_of(fileset, found, skill)
    if unread is not None:
        return None, unread
    return skill_hash(found, skill, opened) if skill is not None else (None, "it holds no SKILL.md")


def unread_of(fileset: files.FileSet, found: Discovery, skill: SkillPackage | None) -> str | None:
    """The first error of a listing that leaves a file of the skill unread; a file that was read and is no valid document of its
    kind has its place in the hash."""
    for error in (*fileset.errors, *found.errors):
        if skill is None or error.path not in skill.files:
            return f"{error.path or 'the folder'}: {error.message}"
    return None


def _judged(found: Discovery, skill: SkillPackage,
            opened: Collection[str] | None = None) -> tuple[SkillPackage | None, str | None]:
    """`(the skill as the hash reads it, None)`, or `(None, why it has no hash)`: the folder holds content the hash would not
    cover, so it would be the hash of another folder. The skill as the hash reads it has no `__pycache__` file, and no file git
    ignores in the work tree that holds it. 2.3.0: the reason does not call a folder unread that the scan read, though no hash
    holds it: those are `opened`, or without it the folders that the listing opened."""
    root = "" if skill.path == "." else skill.path
    left_out: Iterable[str] = skill.left_out
    if found.fileset is not None:
        fileset = found.fileset
        opened = fileset.opened_dirs if opened is None else opened
        left_out = skill_identity.unread(fileset, skill, fileset.skipped_dirs, fileset.deselected, fileset.too_large)
    else:
        if skill.work_tree is not None:
            skill, left_out = _without_ignored(skill, left_out)
        if not skill.nested:  # `scan --user` keeps the files of a nested skill with those of the skill that holds it
            skill = dataclasses.replace(skill, nested=nested_skill_roots(skill.files, root))
        left_out = [path for path in left_out if _under(path, skill)]
    for path in sorted(left_out):
        if not is_cache(path + "/"):
            return None, f"{path} is in no hash" if path in (opened or ()) else f"{path} was not read"
    directories = {link: target for link, target in skill.directories.items() if not is_cache(link + "/")}
    skill = dataclasses.replace(skill, files={path: content for path, content in skill.files.items() if not is_cache(path)},
                                directories=directories)
    package = package_files(skill.files, root, skill.nested)
    if package.unhashable:
        return None, f"{sorted(package.unhashable)[0]} has no place in a package hash"
    return skill, None


def skill_hash(found: Discovery, skill: SkillPackage, opened: Collection[str] | None = None) -> tuple[str | None, str | None]:
    """`(the skill's package hash, None)`, or `(None, why it has none)`: the folder holds content the hash would not cover, so it
    would be the hash of another folder. Two things do not count, for `scan`, `scan --user` and `spellwarden hash` alike: a
    `__pycache__` directory, which Python writes into an installed skill whose other files are still the published ones, and
    what git ignores in the work tree that holds the skill (unless git ignores the skill itself). 2.3.0: neither do the files
    that the setting `dependency_folders` adds to a skill (`skill_identity.unread`). `opened` is for the reason (`_judged`)."""
    judged, reason = _judged(found, skill, opened)
    if judged is None:
        return None, reason
    try:
        return skill_identity.skill_hashes(found, judged).package_sha256, None
    except LinkRefused as refused:
        return None, f"the link {refused.link} cannot be hashed"


def skill_preimage(found: Discovery, skill: SkillPackage) -> tuple[str, Iterator[bytes]] | None:
    """1.43.0: `(digest form, the bytes)` whose SHA-256 is the hash `skill_hash` gives the same skill, None when it has none."""
    judged, _reason = _judged(found, skill)
    if judged is None:
        return None
    try:
        return skill_identity.skill_preimage(found, judged)
    except LinkRefused:
        return None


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
          commit: str | None = None, scope: Callable[[], str | None] = lambda: "", errors: list[Notice] | None = None,
          deadline: Deadline | None = None) -> list[ReportFinding]:
    """The `SW-ADV-001` findings of the skills and the servers of `found`. `scope()` is the scan root's folder in the
    repository, None when it is not known: no address is compared then. What could not be compared is the notice
    `advisories_not_compared`; a skill in which git ignores files and neither of whose hashes is listed is a fact of its own,
    `advisories_ignored_files`. A skill whose text could not be compared before `deadline` is the error `time_limit` in `errors`,
    unless the scan has said so of it."""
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
        half: list[str] = []  # the skills no hash matched that have one of the two only
        both: list[str] = []  # and those that have two
        ignored = Ignored(found.fileset) if by_hash and found.skills else None
        for skill in found.skills:
            hashes = skill_hashes(found, skill, ignored) if by_hash else Hashes(None, None)
            if by_hash and hashes.listed is None and hashes.every is None:
                unhashed.append(f"{_cut(skill.path)} ({_cut(hashes.reason)})")
            subject = advisories.Subject(
                package_sha256=hashes.listed, package_sha256_all_files=hashes.every,
                **({"repo": repo, "commit": commit, "folder": f"{base}/{skill.path}"} if base is not None else {}))
            path = skill.as_written(skill.engine_key())
            if path not in skill.files:
                path = min(skill.files, default=skill.path)
            hits = listed.matches(subject)
            if hashes.listed != hashes.every and not any(hit.member.by == "hash" for hit in hits):
                if hashes.reason is None:
                    both.append(_cut(skill.path))
                else:
                    missing = "without" if hashes.listed is None else "with"
                    half.append(f"{_cut(skill.path)} ({missing} them: {_cut(hashes.reason)})")
            for hit in hits:
                which = None  # said only when the two hashes are not one
                if hit.member.by == "hash" and hashes.listed != hashes.every:
                    matched = None if hashes.listed is None else advisories.hash_key(hashes.listed)
                    which = "listed" if hit.member.key == matched else "all"
                rows.append((hit, ReportFinding(advisories.finding(hit, path, files=which), skill.path)))
        if unhashed:
            notices.append(_not_hashed(unhashed))
        if half:
            lead = "1 skill holds" if len(half) == 1 else f"{len(half)} skills hold"
            notices.append(Notice("advisories_not_compared", "", f"{lead} files that git ignores and only one of two package "
                                  f"hashes, which no advisory lists, so the other was not compared: {_named(half)}"))
        if both:
            lead = "1 skill holds" if len(both) == 1 else f"{len(both)} skills hold"
            notices.append(Notice("advisories_ignored_files", "", f"{lead} files that git ignores; no advisory lists the package "
                                  f"hash without them or the one with all of them: {_named(both)}"))
    in_text = any(map(listed.lists, advisories.TEXT_KINDS))
    if in_text:
        rows.extend(_named_in_text(found, listed, errors if errors is not None else notices, deadline))
    if in_text or listed.lists("package") or listed.lists("name"):
        for document in (*found.documents, *found.code_documents):
            if document.error not in (None, "truncated"):
                continue
            for server in document.servers:
                subject = advisories.Subject(packages=pinned_packages(server),
                                             names=package_names(server) if listed.lists("name") else ())
                hits = listed.matches(subject)
                if in_text:
                    words = [word for word in (server.url, server.command, *server.args) if word]
                    seen = {hit.advisory.id for hit in hits}
                    hits += [hit for hit in listed.in_launch(words) if hit.advisory.id not in seen]
                rows.extend((hit, ReportFinding(advisories.finding(hit, document.path, server.line, name=server.name),
                                                f"{document.path}#{server.name}")) for hit in hits)
    marked = [dataclasses.replace(finding, from_feed=listed.added_by_feed(hit)) for hit, finding in rows]
    return most_kept(marked, found.added, notices)


def most_kept(marked: list[ReportFinding], added: Collection[str], notices: list[Notice]) -> list[ReportFinding]:
    """At most `MAX_FINDINGS` of the matches, with a notice for the rest. What the feed added never pushes out a match of the
    shipped advisories, and what only the setting `dependency_folders` lists (`added`, 2.3.0) never one on any other file."""
    if len(marked) > MAX_FINDINGS:
        marked.sort(key=lambda row: (row.from_feed, row.finding.location.path in added))
        fed = sum(row.from_feed for row in marked[MAX_FINDINGS:])
        shipped = len(marked) - MAX_FINDINGS - fed
        if shipped:  # as for every other rule: a service reads this code as a report that is not complete
            notices.append(Notice("findings_truncated", "", f"{shipped}{SHIPPED_NOT_KEPT}"))
        if fed:
            notices.append(Notice("advisory_findings_truncated", "", f"{fed}{NOT_KEPT}"))
    return marked[:MAX_FINDINGS]


def _named_in_text(found: Discovery, listed: advisories.Advisories, errors: list[Notice],
                   deadline: Deadline | None) -> Iterator[tuple[advisories.Hit, ReportFinding]]:
    """The hosts and addresses an advisory lists in the text files of the skills and in the instruction files: one finding for
    each advisory in each file, at the first line that names one."""
    from spellwarden_cli.run import time_refused  # `run` imports this module

    def stopped(error: TimeLimit, path: str, kind: str) -> None:
        if not any(known.code == "time_limit" and known.path == path for known in errors):
            errors.append(time_refused(error, path, kind=kind))

    for skill in found.skills:
        root = "" if skill.path == "." else skill.path
        nested = tuple(f"{inner}/" for inner in skill.nested)
        own = skill.without(skill.closed).judged_files()
        # 2.2.0: each file of a closed folder is looked at alone, so that one the engine refuses costs the skill nothing
        for judged in (own, *({path: skill.caches[path]} for path in sorted(skill.closed))):
            files = {path: content for path, content in judged.items() if not path.startswith(nested)}
            try:
                for hit, finding in scan_listed_addresses(files, listed, root=root, markdown_paths=skill.markdown,
                                                          executable_paths=skill.engine_executable(), deadline=deadline):
                    path = skill.as_written(finding.location.path)
                    if path != finding.location.path:
                        finding = advisories.finding(hit, path, finding.location.line)
                    yield hit, ReportFinding(finding, skill.path)
            except TimeLimit as error:
                stopped(error, skill.path, "skill")
                break
            except _REFUSED:
                continue  # the scan refused this skill or this file already, and says so
    for instruction in found.instruction_files:
        own = frozenset({instruction.path})
        try:
            for hit, finding in scan_listed_addresses({instruction.path: instruction.content}, listed, markdown_paths=own,
                                                      executable_paths=own if instruction.executable else frozenset(),
                                                      deadline=deadline):
                yield hit, ReportFinding(finding, instruction.path)
        except TimeLimit as error:
            stopped(error, instruction.path, "instructions")
        except _REFUSED:
            continue


def not_kept(notices: list[dict]) -> int:
    """How many matches of the feed the scan itself left out, from the notices of its report."""
    return sum(int(notice["message"].removesuffix(NOT_KEPT)) for notice in notices
               if notice["code"] == "advisory_findings_truncated" and notice["message"].endswith(NOT_KEPT))


def _cut(text: str) -> str:
    return text if len(text) <= 120 else text[:117] + "..."


def _named(skills: list[str]) -> str:
    more = f"; and {len(skills) - MAX_NAMED} more" if len(skills) > MAX_NAMED else ""
    return f"{'; '.join(sorted(skills)[:MAX_NAMED])}{more}"


def _not_hashed(skills: list[str]) -> Notice:
    count = len(skills)
    lead = "1 skill has no package hash, so it was" if count == 1 else f"{count} skills have no package hash, so they were"
    return Notice("advisories_not_compared", "", f"{lead} not compared with the hashes the advisories list: {_named(skills)}")


def run_phase(options, found: Discovery, notices: list[Notice], *, errors: list[Notice] | None = None,
              deadline: Deadline | None = None) -> list[ReportFinding]:
    """The check of a repository scan: the shipped pack and, when the settings ask for it, the live feed, whose reading
    `deadline`, the scan's, bounds too."""
    listed, withdrawn = PACK(), frozenset()
    if options.settings.advisories_live:
        if options.staged is not None:
            notices.append(_not_looked_up("--staged makes no network call"))
        elif found.skills or found.instruction_files or any(
                document.servers for document in (*found.documents, *found.code_documents)):
            live, withdrawn = _live(options, notices, deadline)
            listed = listed.with_live(live)
    if not len(listed):
        return []
    from spellwarden_cli import ci  # here, like the other seams of `run`

    repo, commit = _source(options)
    findings = check(found, listed, notices, repo=repo, commit=commit, errors=errors, deadline=deadline,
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
    tops = [root, files.work_tree_top(root), files.work_tree_top(distant_links.real(root)),
            *(path for path in map(os.path.expanduser, named) if os.path.isabs(path))]
    written, resolved = os.path.abspath(directory), distant_links.real(directory)
    for top in tops:
        if top is None:
            continue
        for path, place in ((written, os.path.abspath(top)), (resolved, distant_links.real(top))):
            if clients.relative_to(path, place) is not None:
                return True
        if holds(distant_links.real(top), resolved):
            return True
    return False


def holds(top: str, path: str) -> bool:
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
    if feed.oldest is not None:
        count += f", {feed.cached} of them from the cache, the oldest fetched at {_fetched(feed.oldest, now)}"
    if not feed.list_cached:
        return f"{lead}{count}; the list came from the feed during this scan"
    return f"{lead}{count}; the list came from the cache, which fetched it at {_fetched(feed.listed_at, now)}"


def _fetched(when: float, now: float) -> str:
    minutes = max(0, int(now - when)) // 60
    return f"{datetime.fromtimestamp(when, UTC).strftime('%Y-%m-%dT%H:%M:%SZ')}, {minutes // 60} h {minutes % 60} min ago"


__all__ = ["CHECKOUT_VARIABLES", "Hashes", "Ignored", "MAX_FINDINGS", "NOT_LOOKED_UP", "PREFIX", "check", "folder_hash",
           "in_checkout", "is_cache", "not_kept", "run_phase", "skill_hash", "skill_hashes", "unread_of"]
