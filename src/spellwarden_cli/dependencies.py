"""The dependency phase of a scan (engine 1.31.0 spec 5.12): known vulnerabilities and malicious packages, with `--osv` (the
online lookup at OSV.dev) or `--osv-db DIR` (the offline database). Without either, nothing here runs and the report has no
`dependencies` block: a scan without a lookup option makes no network call and reads no manifest for this purpose.

`run_phase` collects the dependencies (the manifests discovery read, the files a requirements file includes with `-r` or a
launch names with `--with-requirements`, and the packages each MCP server of a configuration file or of framework code
launches), looks them up, judges them with the
`dependency` rules and appends the findings, notices and errors. Two tiers, as the limits rule says: a manifest the repository
holds that cannot be read, or more than the caps, is an error (the scan is incomplete, exit 2, `exclude` the way out); what a
remote party answers or fails to answer is a notice, never lowers a judgement and never reads as "no vulnerabilities"."""
from __future__ import annotations

import dataclasses
import posixpath
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from typing import NamedTuple, Protocol, TypeVar

from spellwarden_scan import RuleSet
from spellwarden_scan.deadline import Deadline
from spellwarden_scan.guardline import hidden_guard
from spellwarden_scan.manifests import FORMAT_WORDS, manifest_format, read_manifest
from spellwarden_scan.model import Dependency, DependencyScanResult, ManifestRead, PinnedArchive
from spellwarden_scan.osv import OsvRecord, normalise
from spellwarden_scan.rules.dependency import finding_fingerprint
from spellwarden_scan.rules.config import launch_requirement_files, launched_packages
from spellwarden_scan.scan import evaluate_dependencies

from spellwarden_cli import manifest_files, paths
from spellwarden_cli.discover import Discovery, SkillPackage
from spellwarden_cli.files import FILE_MAX
from spellwarden_cli.report import Notice, ReportFinding

# What `report.dependencies.lookup` and an advisory's `lookup` say: OSV.dev (`--osv`), a downloaded database (`--osv-db`), or
# Spellwarden's own copy (a connected run; 1.36.0, until then `offline`).
ONLINE, OFFLINE, SPELLWARDEN = "osv.dev", "offline", "spellwarden"
T = TypeVar("T")
MAX_PACKAGES = 200_000
WAY_OUT = "fix the file, or leave it out with `exclude` in .spellwarden/config.yml"
FORK_MESSAGE = ("--osv is off on a pull or merge request from a fork or Dependabot, as --probe is: the dependencies were not "
                "looked up online")
REASONS = {"not_json": "it is not valid JSON", "not_toml": "it is not valid TOML", "not_yaml": "it is not valid YAML",
           "not_utf8": "it is not UTF-8 text", "too_deep": "it is nested deeper than the reader allows",
           "unknown_format_version": "its format version is not one the scanner reads",
           "reader_failed": "the scanner's reader failed on it (an internal fault: please report the file's shape)"}


def forked(options) -> bool:
    from spellwarden_cli import ci  # here, like run.run_probes: ci imports main inside run_gitlab

    context = options.context if options.context is not None else ci.detect(options.env)
    return bool(context.is_request and (context.fork or context.dependabot))


def choice(options, hosted: bool = False) -> str | None:
    """1.34.0 (engine 1.34.0 spec 12.2 E3, review M15): which lookup a run makes, by the order of the explicit choices, highest
    first: `--no-osv` or `SPELLWARDEN_OSV=false` (None); `--osv-db` or `SPELLWARDEN_OSV_DB` (`"database"`); `--osv` or
    `SPELLWARDEN_OSV=true` (`"online"`, None on a request from a fork or Dependabot); the repository's key `osv` (`false`: None;
    `true`: as `--osv`). Only when none is given does the policy decide: `"hosted"` when `hosted` (a connected run whose policy
    answer allows Spellwarden's own lookup), else None."""
    settings = options.settings
    if settings.no_osv:
        return None
    if settings.osv_db is not None:
        return "database"
    if settings.osv is True:
        return None if forked(options) else "online"
    if settings.osv is False:
        return None
    return "hosted" if hosted else None


def active(options, hosted: bool = False) -> bool:
    """Whether a lookup runs (`choice`). Discovery reads the manifests only then."""
    return choice(options, hosted) is not None


def _plural(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else (many or one + 's')}"


def item_of(path: str, skills: Sequence[SkillPackage]) -> str:
    """The skill directory holding `path` (the deepest), else the file's own path (spec 5.12 step 4)."""
    best = None
    for skill in skills:
        if skill.path == "." or path.startswith(skill.path + "/"):
            if best is None or best == "." or (skill.path != "." and len(skill.path) > len(best)):
                best = skill.path
    return best if best is not None else path


def _age(downloaded_at: str, as_of: date) -> str:
    try:
        days = (as_of - date.fromisoformat(downloaded_at[:10])).days
    except ValueError:
        return "at an unknown date"
    if days < 0:
        return f"downloaded {downloaded_at[:10]} (after the scan's date)"
    words = "today" if days == 0 else "1 day ago" if days == 1 else f"{days} days ago"
    return f"downloaded {downloaded_at[:10]} ({words})"


class Phase(NamedTuple):
    """`run_phase`'s answer: the report's `dependencies` block (None when no lookup ran) and `checked_files`, the files whose
    packages were all looked up, with nothing in them left unchecked and no file they include left unread (1.31.0 review
    r1:F1): the baseline commands judge an SW-DEP entry that names one of them. Not serialised."""
    block: dict | None
    checked_files: frozenset[str] = frozenset()


class _Collected:
    def __init__(self) -> None:
        self.dependencies: list[Dependency] = []
        self.items: dict[tuple[str, str, str, str | None, str | None], str] = {}  # with the server (review osv m4)
        self.first: dict[tuple[str, str, str, str | None, str | None], Dependency] = {}
        self.files: set[str] = set()
        self.uncheckable = 0  # entries with nothing to look up: not registry versions, docker images, unsent words
        self.unread_sources = 0  # a file named by -r or --with-requirements that is not read, a package.json without a lock
        self.partial: set[str] = set()  # files with an entry not looked up or an include not read (r1:F1)
        self.archives: dict[tuple[str, str, str], PinnedArchive] = {}  # 2.0.0: by file, name and version
        self.includers: dict[str, set[str]] = {}  # an included file -> the files (or launch documents) that include it

    def checked_files(self, checked: set[tuple]) -> frozenset[str]:
        """The files read whose every package is in `checked`, with no entry left out and no include unread, directly or
        through a file they include."""
        partial = set(self.partial)
        partial.update(dependency.path for key, dependency in zip(_each_key(self.dependencies), self.dependencies, strict=True)
                       if key not in checked)
        pending = list(partial)
        while pending:  # an includer of a partial file is partial: its packages are those of the files it names too
            for includer in self.includers.get(pending.pop(), ()):
                if includer not in partial:
                    partial.add(includer)
                    pending.append(includer)
        return frozenset(self.files - partial)

    def add(self, dependency: Dependency, item: str) -> None:
        self.dependencies.append(dependency)
        key = (dependency.path, dependency.ecosystem, normalise(dependency.ecosystem, dependency.name), dependency.version,
               dependency.server)
        self.items.setdefault(key, item)
        self.first.setdefault(key, dependency)

    def item_of(self, finding) -> str:
        """The item of a SW-DEP finding: of the dependency it was judged on, told apart from another server's launch of the same
        package in the same file by its fingerprint (review osv m4); the file's path when none matches."""
        advisory = finding.advisory
        head = (finding.location.path, advisory.ecosystem, normalise(advisory.ecosystem, advisory.package), advisory.version)
        for key, item in self.items.items():
            if key[:4] == head and finding_fingerprint(finding.rule_id, self.first[key], advisory.id) == finding.fingerprint:
                return item
        return finding.location.path


def _resolve(base: str, named: str) -> str | None:
    """The scan-root path a requirements file names (`-r`), relative to the directory of `base`; None for a URL, an absolute
    path or a path that leaves the scan root."""
    if "://" in named or named.startswith(("/", "\\")) or (len(named) > 1 and named[1] == ":"):
        return None
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(base), named.replace("\\", "/")))
    return None if joined == ".." or joined.startswith("../") else joined


def _read_manifests(found: Discovery, collected: _Collected, notices: list[Notice], errors: list[Notice],
                    deadline: Deadline | None, launch_files: Sequence[tuple[str, str, str]] = ()) -> None:
    """Reads the manifests discovery found, the files they include with `-r`, and `launch_files`: `(item, file, document)` for
    each requirements file a server's launch names with `--with-requirements` (`_launches`), read as a requirements file when it
    is in the file set, under any name (spec 5.4), and resolved against the scan root (decision PA8)."""
    fileset = found.fileset
    listed = fileset.paths() if fileset is not None else frozenset()
    too_large = frozenset(fileset.too_large) if fileset is not None else frozenset()
    queue: list[tuple[str, bytes | None, str | None]] = [(m.path, m.content, m.format) for m in found.manifests]
    budget = manifest_files.MAX_MANIFEST_BYTES - sum(len(m.content) for m in found.manifests)  # review osv m6
    locks_of = {m.path: m.locks for m in found.manifests if m.locks}  # review osv M5: a manifest a lock beside it covers
    held: dict[str, set[str]] = {}  # every file read -> the normalised names it holds an entry for
    pending: list[tuple[str, ManifestRead]] = []  # the covered manifests, compared with their locks once all are read
    seen = {path for path, _content, _format in queue}
    for item, named, document in launch_files:
        _include("", named, listed, too_large, seen, queue, collected, notices, errors,
                 option="--with-requirements", where=item, owner=document)
    index = 0
    while index < len(queue):
        path, content, as_format = queue[index]
        index += 1
        if deadline is not None and deadline.expired():
            rest = [entry[0] for entry in queue[index - 1:]]
            more = f"; {_plural(len(rest) - 1, 'more manifest')} not read either" if len(rest) > 1 else ""
            collected.unread_sources += len(rest)
            collected.partial.update(rest)  # unread: their includers are partial too
            errors.append(Notice("time_limit", path, "the scan's time limit was reached before this dependency manifest was "
                                 f"read{more}; not looked up, so the scan is incomplete: split the content, leave the file out "
                                 "with `exclude` in .spellwarden/config.yml, or raise --time-limit"))
            break
        queue[index - 1] = (path, b"", as_format)  # read once: not held for the rest of the phase
        if content is None:  # a file named by -r or --with-requirements
            try:
                content = fileset.read(path) if budget >= 0 else None
            except (OSError, paths.UnsafePath, paths.TooLarge) as error:
                collected.partial.add(path)
                collected.unread_sources += 1
                errors.append(Notice("unreadable", path, f"cannot be read ({type(error).__name__}); not looked up, so the scan "
                                     f"is incomplete: {WAY_OUT}"))
                continue
            budget -= len(content) if content is not None else 0
            if content is None or budget < 0:
                collected.partial.add(path)
                collected.unread_sources += 1
                errors.append(Notice("dependencies_limit", path, f"the dependency manifests a scan holds reach "
                                     f"{manifest_files.MAX_MANIFEST_BYTES // 2**20} MiB; not looked up, so the scan is "
                                     f"incomplete: {manifest_files.WAY_OUT}"))
                budget = -1
                continue
        result = read_manifest(path, content, as_format=as_format)
        kind = as_format or manifest_format(path)
        if result.error is not None:
            collected.unread_sources += 1
            collected.partial.add(path)
        if result.error == "too_many_entries":
            errors.append(Notice("dependencies_limit", path, "more than 50,000 entries, more than a manifest may hold for the "
                                 f"lookup; not looked up, so the scan is incomplete: {WAY_OUT}"))
            continue
        if result.error is not None:
            errors.append(Notice("unreadable", path, f"not read as {FORMAT_WORDS[kind]}: {REASONS[result.error]}; not looked "
                                 f"up, so the scan is incomplete: {WAY_OUT}"))
            continue
        collected.files.add(path)
        ecosystem = result.dependencies[0].ecosystem if result.dependencies else ("npm" if kind in _NPM_FORMATS else "PyPI")
        held[path] = {normalise(ecosystem, name) for name in result.names}
        collected.archives.update({(path, one.name, one.version): one for one in result.archives})
        if path in locks_of:
            pending.append((path, result))
            continue
        item = item_of(path, found.skills)
        for dependency in result.dependencies:
            collected.add(dependency, item)
        collected.uncheckable += result.not_registry
        if result.not_registry:
            notices.append(Notice("osv_not_looked_up", path, f"{_plural(result.not_registry, 'entry', 'entries')} name no "
                                  "registry version (a path, a link, a URL or a git source); not looked up"))
        if result.not_registry or result.not_read:
            collected.partial.add(path)
        poetry = [table for table in result.not_read if table.startswith("[tool.poetry")]
        pdm = [table for table in result.not_read if table.startswith("[tool.pdm")]
        if poetry or pdm:
            collected.unread_sources += 1  # dependencies the file names that are not looked up: never "complete" (r0:F2)
        if poetry:
            notices.append(Notice("osv_not_looked_up", path, f"dependencies in {', '.join(poetry)} are not read: Poetry's "
                                  "versions are known only from a poetry.lock beside the file; not looked up"))
        if pdm:
            notices.append(Notice("osv_not_looked_up", path, f"dependencies in {', '.join(pdm)} are not read: the scanner "
                                  "reads neither PDM's tables nor pdm.lock; not looked up"))
        for declared in result.not_read:  # review osv M3, m1: what else the file declares and the reader does not read
            if not declared.startswith(("[tool.poetry", "[tool.pdm")):
                collected.unread_sources += 1
                notices.append(Notice("osv_not_looked_up", path, f"{declared}: not read, so what it names is not looked up"))
        for named in result.includes:
            _include(path, named, listed, too_large, seen, queue, collected, notices, errors)
    for path, result in pending:
        _against_locks(path, result, locks_of[path], held, collected, notices, item_of(path, found.skills))


_NPM_FORMATS = ("package-lock", "yarn", "pnpm", "package-json")
_LOCK_TABLES = {"poetry.lock": "[tool.poetry", "uv.lock": "[tool.uv]"}  # the tables of a pyproject.toml each lock holds


def _against_locks(path: str, result: ManifestRead, locks: Sequence[str], held: dict[str, set[str]], collected: _Collected,
                   notices: list[Notice], item: str) -> None:
    """Review osv M5: the manifest at `path` has `locks` beside it (or, for a workspace member's `package.json`, at the workspace
    root). "The lock wins" for each name a lock holds; a name none of them holds is looked up as the manifest names it (pinned,
    or unpinned for the records that affect every version), and one that names no registry version is counted as not looked
    up. A lock that was not read, or holds no entry, holds no name: an empty lock never hides the manifest."""
    names = set().union(*(held.get(lock, set()) for lock in locks))
    ecosystem = "npm" if posixpath.basename(path) == "package.json" else "PyPI"
    missing = [d for d in result.dependencies if normalise(d.ecosystem, d.name) not in names]
    looked = {normalise(d.ecosystem, d.name) for d in result.dependencies}
    other = sorted({normalise(ecosystem, name) for name in result.names} - names - looked)
    for dependency in missing:
        collected.add(dependency, item)
    if other:  # a path, URL or git source, or a table not read, that no lock holds either
        collected.partial.add(path)
        collected.uncheckable += len(other)
    if missing or other:
        count = len(missing) + len(other)
        detail = (f"; {len(other)} of them {'names' if len(other) == 1 else 'name'} no registry version, so "
                  f"{'it is' if len(other) == 1 else 'they are'} not looked up") if other else ""
        notices.append(Notice("osv_not_looked_up", path, f"{_plural(count, 'package')} it names {'is' if count == 1 else 'are'} "
                              f"not in {', '.join(locks)}: looked up as this file names {'it' if count == 1 else 'them'}"
                              f"{detail}"))
    covered = tuple(table for lock in locks for name, table in _LOCK_TABLES.items() if posixpath.basename(lock) == name)
    unread = [table for table in result.not_read if not table.startswith(covered)] if covered else list(result.not_read)
    for table in unread:  # one notice each (review osv m1)
        collected.partial.add(path)
        collected.unread_sources += 1
        notices.append(Notice("osv_not_looked_up", path, f"{table}: not read, and no lock beside the file holds it; not "
                              "looked up"))


def _include(base: str, named: str, listed, too_large, seen: set[str], queue: list, collected: _Collected,
             notices: list[Notice], errors: list[Notice], *, option: str = "-r", where: str | None = None,
             owner: str | None = None) -> None:
    """Queues the requirements file `named` (by `-r` in the file `base`, or by `--with-requirements` in a launch, whose notice
    is placed at `where`, the server's item, and whose packages are those of the configuration file `owner`) when it is in the
    file set. A file that is not in the scan, is too large or cannot be read is counted as an unread source, so the lookup is
    never `complete`, and the file that names it is never checked in full (r1:F1)."""
    target = _resolve(base, named)
    includer = owner if owner is not None else base
    if target is not None:
        collected.includers.setdefault(target, set()).add(includer)
    if target is not None and target in too_large:
        collected.partial.add(target)
        collected.unread_sources += 1
        errors.append(Notice("unreadable", target, f"larger than {FILE_MAX // 2**20} MiB; not read, so the scan is incomplete: "
                             "make the file smaller, or leave it out with `exclude` in .spellwarden/config.yml"))
        return
    if target is None or target not in listed:
        collected.partial.add(includer)
        collected.unread_sources += 1
        notices.append(Notice("osv_not_looked_up", where if where is not None else base,
                              f"the requirements file {named} that {option} names is not in the scan; not looked up"))
        return
    if target in seen:
        return
    seen.add(target)
    queue.append((target, None, "requirements"))  # read when its turn comes (review osv m6: one held at a time)


def _launches(found: Discovery, collected: _Collected, notices: list[Notice], *,
              sent_to: str | None) -> list[tuple[str, str, str]]:
    """Collects the packages every server launches. Returns `(item, file, document)` for each requirements file a launch names
    with `--with-requirements`, which `_read_manifests` reads when it is in the file set. `sent_to` names the service a remote
    lookup sends the names to (OSV.dev, or Spellwarden's copy): a word that may be an option's value (a secret) is then never
    collected; None for a local database, which sends nothing."""
    documents = [(doc, "launch") for doc in found.documents if doc.error in (None, "truncated")]
    documents += [(doc, "code") for doc in found.code_documents if doc.error in (None, "truncated")]
    launch_files: list[tuple[str, str, str]] = []
    for document, origin in documents:
        for entry in document.servers:
            item = f"{document.path}#{entry.name}"
            if entry.command and hidden_guard(entry.command, entry.args):
                # 1.31.0 review m5: a guard the scanner does not read through; what it launches is counted, not looked up
                collected.uncheckable += max(1, sum(1 for package in launched_packages(entry)))
                collected.partial.add(document.path)
                notices.append(Notice("osv_not_looked_up", item, "starts spellwarden guard in a form the scanner does not read "
                                      "through; the packages it launches are not looked up"))
                continue
            docker = unsent = 0
            for package in launched_packages(entry):
                if package.ecosystem == "docker":
                    docker += 1
                    continue
                if package.ambiguous and sent_to is not None:
                    unsent += 1  # it may be an option's value: never sent to a remote service (spec 5.4, D39; r1:F2)
                    continue
                collected.files.add(document.path)
                collected.add(Dependency(package.ecosystem, package.name, package.version, document.path, entry.line, origin,
                                         entry.name), item)
            launch_files.extend((item, named, document.path) for named in launch_requirement_files(entry))
            collected.uncheckable += docker + unsent
            if docker or unsent:
                collected.partial.add(document.path)
            if docker:
                notices.append(Notice("osv_not_looked_up", item, "docker image: OSV has no ecosystem for container images; "
                                      "not looked up"))
            if unsent:
                notices.append(Notice("osv_not_looked_up", item, f"{_plural(unsent, 'word')} that may be an option's value "
                                      f"{'was' if unsent == 1 else 'were'} not sent to {sent_to}"))
    return launch_files


def _each_key(dependencies: Sequence[Dependency]) -> list[tuple]:
    """The lookup key of each dependency, in order: `(ecosystem, name, version)`, or `(ecosystem, name)` when unpinned."""
    keys: list[tuple] = []
    for dependency in dependencies:
        name = normalise(dependency.ecosystem, dependency.name)
        keys.append((dependency.ecosystem, name, dependency.version) if dependency.version is not None
                    else (dependency.ecosystem, name))
    return keys


def _keys(dependencies: Sequence[Dependency]) -> set[tuple]:
    return set(_each_key(dependencies))


MAX_NAMED = 10  # the files and items the notice of unpinned packages names, then the count of the rest


MESSAGE_MAX = 300  # the connected upload's cap of one notice's message (`connected.MESSAGE_MAX`); the count notice fits it


def _other_ecosystems(files: Sequence[tuple[str, str]], collected: _Collected, notices: list[Notice]) -> None:
    """1.31.1: each manifest or lock file of an ecosystem the lookup does not read is an unread source (the lookup is never
    complete while one exists) and one notice naming its ecosystem, at most `MAX_ECOSYSTEM_NOTICES` (review F4: 10, well under
    the connected upload's 50 notices, so this family never crowds the others out of it) and then one with the count of the
    rest by ecosystem, within `MESSAGE_MAX` characters (`_rest`). The files hold no SW-DEP finding, so the baseline's per-file
    judgement is unchanged."""
    collected.unread_sources += len(files)
    cap = manifest_files.MAX_ECOSYSTEM_NOTICES
    for path, words in files[:cap]:
        notices.append(Notice("osv_not_looked_up", path, f"{words} are not looked up; the lookup reads npm and PyPI manifests "
                              "only, so what this file names may have known vulnerabilities"))
    if len(files) > cap:
        notices.append(Notice("osv_not_looked_up", "", _rest([words for _path, words in files[cap:]])))


def _rest(ecosystems: Sequence[str]) -> str:
    """The count notice of the files past the cap: `N more files of ecosystems the lookup does not read (Go modules 7, Rust
    crates 3) are not looked up; ...`, the ecosystems by count, most first. When the whole list would pass `MESSAGE_MAX`, the
    ecosystems that do not fit are counted together (`5 of 4 other ecosystems`), so every file is still counted."""
    counts: dict[str, int] = {}
    for words in ecosystems:
        counts[words] = counts.get(words, 0) + 1
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    one = len(ecosystems) == 1
    head = f"{_plural(len(ecosystems), 'more file')} of ecosystems the lookup does not read ("
    tail = f") {'is' if one else 'are'} not looked up; {'it' if one else 'they'} may name packages with known vulnerabilities"
    for shown in range(len(ranked), -1, -1):
        parts = [f"{words} {count}" for words, count in ranked[:shown]]
        left = ranked[shown:]
        if left:
            parts.append(f"{sum(count for _words, count in left)} of {_plural(len(left), 'other ecosystem')}")
        message = head + ", ".join(parts) + tail
        if len(message) <= MESSAGE_MAX:
            return message
    return message


def _unpinned_notice(collected: _Collected, unversioned: set[tuple]) -> Notice | None:
    """Review osv M6: one notice for every package without an exact version (an unpinned requirement, a range, a launch
    without a version), with their count and the files and server items that name them. They are looked up for the records
    that affect every version, but never counted as checked, so the lookup is not complete while one exists."""
    if not unversioned:
        return None
    where = sorted({collected.items[(d.path, d.ecosystem, normalise(d.ecosystem, d.name), None, d.server)]
                    if d.origin in ("launch", "code") else d.path for d in collected.dependencies if d.version is None})
    named = ", ".join(where[:MAX_NAMED]) + (f" and {len(where) - MAX_NAMED} more" if len(where) > MAX_NAMED else "")
    count = len(unversioned)
    return Notice("osv_not_looked_up", "", f"{_plural(count, 'package')} without an exact version ({named}): looked up only "
                  f"for records that affect every version, so {'it is' if count == 1 else 'they are'} not counted as checked")


class RecordSource(Protocol):
    """1.34.0 (engine 1.34.0 spec 12.2 E1, added in 1.34.0): where `check_files` gets the records of the packages it looks up:
    the offline database (`osv_db.OsvDatabase`) or Spellwarden's own copy (`osv_hosted.SpellwardenRecords`). `sources` maps each
    ecosystem the source holds to its as-of time; `refused` the records of an ecosystem that did not parse when the copy was
    made; `records_many(keys)` answers each `(ecosystem, normalised name)` of a held ecosystem it could look up with its records
    (an empty list for none) and leaves a key it could not look up out. `shortfalls` (plain words, one per kind of failure) and
    `label` and `unheld_code` (how a notice names the source) are optional. `remote` (optional, false by default) says the source
    sends the names it looks up off the machine: as for the online lookup, a launch word that may be an option's value is then
    never looked up (r1:F2). `lookup` (optional; 1.36.0) is what the report calls the source, the block's and
    each advisory's `lookup`: `spellwarden` or `offline`, which is also what any other value and none give."""
    sources: Mapping[str, str]
    refused: Mapping[str, int]

    def records_many(self, keys: Collection[tuple[str, str]]) -> Mapping[tuple[str, str], Sequence[OsvRecord]]: ...


class DependencyCheck(NamedTuple):
    """`check_files`' answer (added in 1.34.0): the findings with their items, the notices and errors, the report's `dependencies`
    block (None when nothing was looked up), the files checked in full (as `Phase.checked_files`) and `packages`, the distinct
    `(ecosystem, normalised name, version)` the files name (`version` None for a package without an exact one)."""
    findings: list[ReportFinding]
    notices: list[Notice]
    errors: list[Notice]
    block: dict | None
    checked_files: frozenset[str]
    packages: frozenset[tuple]


def evaluated(evaluate: Callable[[Sequence[T]], DependencyScanResult], listed: Sequence[T], added: Collection[str],
              path: Callable[[T], str] = lambda one: one.path) -> DependencyScanResult:
    """2.3.0: `evaluate(listed)`. Where that leaves findings out, those on the files that a scan without the setting
    `dependency_folders` reads, which are all but `added`, are kept as that scan keeps them."""
    result = evaluate(listed)
    usual = [one for one in listed if path(one) not in added] if result.truncated and added else listed
    if len(usual) == len(listed):
        return result
    kept = evaluate(usual).findings
    held = {(one.rule_id, one.fingerprint, one.location) for one in kept}
    rest = [one for one in result.findings if (one.rule_id, one.fingerprint, one.location) not in held]
    left = result.truncated + len(result.findings) - len(kept) - len(rest)
    return dataclasses.replace(result, findings=(*kept, *rest), truncated=left)


def _only_added(dependencies: Sequence[Dependency], added: Collection[str]) -> frozenset[tuple]:
    """2.3.0: the lookup keys that only files name which the setting `dependency_folders` lists: they come last."""
    if not added:
        return frozenset()
    keys = list(zip(_each_key(dependencies), dependencies, strict=True))
    return frozenset(key for key, one in keys if one.path in added).difference(key for key, one in keys if one.path not in added)


def _gather(found: Discovery, notices: list[Notice], errors: list[Notice], deadline: Deadline | None, *, sent_to: str | None):
    """The packages of `found`: `(collected, keys, unversioned)`, or None past the cap of `MAX_PACKAGES` (the error is then in
    `errors`). Shared by the online lookup and `check_found`; `sent_to` as for `_launches`."""
    collected = _Collected()
    collected.unread_sources += found.manifests_unread  # a manifest discovery left unread: the lookup is never "complete"
    launch_files = _launches(found, collected, notices, sent_to=sent_to)
    _read_manifests(found, collected, notices, errors, deadline, launch_files)
    for path, words in found.manifests_declared:  # review osv m1: declared, not read
        collected.unread_sources += 1
        notices.append(Notice("osv_not_looked_up", path, words))
    _other_ecosystems(found.manifests_other_ecosystems, collected, notices)
    for path in found.package_json_without_lock:
        collected.unread_sources += 1
        notices.append(Notice("osv_not_looked_up", path, "no lock file: the versions npm installs are not known; not "
                              "looked up"))
    keys = _keys(collected.dependencies)
    unversioned = {key for key in keys if len(key) == 2}  # review osv M6: looked up, never counted as checked
    unpinned = _unpinned_notice(collected, unversioned)
    notices.extend([unpinned] if unpinned is not None else [])
    last = _only_added(collected.dependencies, found.added) if len(keys) > MAX_PACKAGES else frozenset()
    if last and len(keys) - len(last) <= MAX_PACKAGES:  # 2.3.0: these are no reason to look up none of the others
        errors.append(Notice("dependencies_limit", "", f"{len(keys):,} distinct packages, more than the {MAX_PACKAGES:,} a scan "
                             f"looks up; the {len(last):,} that only files in dependency folders name were not looked up, so the "
                             "scan is incomplete: leave files out with `exclude` in .spellwarden/config.yml"))
        each = list(zip(_each_key(collected.dependencies), collected.dependencies, strict=True))
        collected.partial.update(one.path for key, one in each if key in last)
        collected.dependencies = [one for key, one in each if key not in last]
        collected.uncheckable += len(last)
        return collected, keys - last, unversioned - last
    if len(keys) > MAX_PACKAGES:
        errors.append(Notice("dependencies_limit", "", f"{len(keys):,} distinct packages, more than the {MAX_PACKAGES:,} a "
                             "scan looks up; none was looked up, so the scan is incomplete: leave files out with `exclude` "
                             "in .spellwarden/config.yml"))
        return None
    return collected, keys, unversioned


@dataclass(frozen=True)
class Gathered:
    """2.0.0: what `--inspect-packages` reads of `_gather`: the packages, what the lock files pin of their archives, and the count
    of places that can name packages and were not read or name no registry version."""

    dependencies: Sequence[Dependency]
    archives: Mapping[tuple[str, str, str], PinnedArchive]
    unread: int
    items: Mapping[tuple[str, int | None], str]

    def item_at(self, path: str, line: int | None) -> str:
        return self.items.get((path, line), path)


def gather(found: Discovery, notices: list[Notice], errors: list[Notice], deadline: Deadline | None, *,
           sent_to: str) -> Gathered | None:
    gathered = _gather(found, notices, errors, deadline, sent_to=sent_to)
    if gathered is None:
        return None
    collected = gathered[0]
    items = {(one.path, one.line): collected.items[key] for key, one in collected.first.items()}
    return Gathered(collected.dependencies, collected.archives, collected.unread_sources + collected.uncheckable, items)


def launched(found: Discovery) -> list[Dependency]:
    """2.0.0: the packages the servers of `found` start, for a check that sends nothing anywhere."""
    collected = _Collected()
    _launches(found, collected, [], sent_to=None)
    return collected.dependencies


def check_found(found: Discovery, rules: RuleSet, source: RecordSource, *, as_of: date,
                deadline: Deadline | None = None) -> DependencyCheck:
    """1.34.0 (added in 1.34.0; engine 1.34.0 spec 12.2 E1): the phase of spec 5.12 over `found` with the records of `source`, the
    same messages and tiers as `run_phase` (which calls it for every lookup that is not the online one) and `check_files` (which
    calls it for a file set handed to it), so the three can never answer differently. `found` is a discovery's answer; its
    manifests are the files named. Never raises for a source's failure: a package it could not look up is not checked and the
    notice names why."""
    findings: list[ReportFinding] = []
    notices: list[Notice] = []
    errors: list[Notice] = []
    remote = getattr(source, "remote", False)  # r1:F2: every remote source is treated as the online one
    gathered = _gather(found, notices, errors, deadline, sent_to=getattr(source, "label", "the service") if remote else None)
    if gathered is None:
        return DependencyCheck(findings, notices, errors, None, frozenset(), frozenset())
    collected, keys, unversioned = gathered
    records = dict(source.records_many({(key[0], key[1]) for key in keys}))
    held = set(source.sources)  # after the call: a hosted source learns what it holds from its answers
    checked = {key for key in keys if (key[0], key[1]) in records} - unversioned
    label = getattr(source, "label", "the database")
    lookup = getattr(source, "lookup", OFFLINE)
    if lookup not in (OFFLINE, SPELLWARDEN):  # a closed list of the report: never another word, and never "osv.dev"
        lookup = OFFLINE
    shortfalls = tuple(getattr(source, "shortfalls", ()))
    shortfall = bool(shortfalls)
    if not shortfalls:  # after a failure the source's own words say why; an ecosystem it never answered is not "not held"
        for ecosystem in sorted({key[0] for key in keys} - held):
            count = sum(1 for key in keys if key[0] == ecosystem)
            notices.append(Notice(getattr(source, "unheld_code", "osv_not_looked_up"), "", f"{_plural(count, 'package')} of "
                                  f"{ecosystem}: {label} holds no {ecosystem} data; not looked up"))
    else:
        unanswered = sum(1 for key in keys if (key[0], key[1]) not in records)
        notices.append(Notice("osv_lookup_incomplete", "", f"{unanswered} of {len(keys)} packages were not looked up "
                              f"({'; '.join(shortfalls)}); they may have known vulnerabilities"))
    result = evaluated(lambda some: evaluate_dependencies(some, records, rules, lookup=lookup),
                       [d for d in collected.dependencies if d.ecosystem in held], found.added)
    if getattr(source, "ages", True):
        ages = ", ".join(f"{ecosystem} {_age(when, as_of)}" for ecosystem, when in sorted(source.sources.items()))
        refused = "".join(f"; {_plural(count, 'record')} of {ecosystem} did not parse when it was downloaded and "
                          f"{'is' if count == 1 else 'are'} not in it"
                          for ecosystem, count in sorted(source.refused.items()))
        notices.append(Notice("osv_db_age", "", f"OSV database: {ages or 'no ecosystem'}{refused}"))  # review osv m3
    for identifier in result.unread:  # review osv m7: a range the scanner cannot evaluate is never a silent no
        shortfall = True
        notices.append(Notice("osv_record_unread", "", f"the record {identifier} holds a range whose versions the "
                              "scanner cannot read, so it was not evaluated for every package it names; they may be "
                              "affected"))
    block = {"lookup": lookup, "database": dict(sorted(source.sources.items()))}
    for finding in result.findings:
        findings.append(ReportFinding(finding, collected.item_of(finding)))
    if result.truncated:
        notices.append(Notice("findings_truncated", "", f"{result.truncated} more known-vulnerability findings were not kept"))
    packages = len(keys) + collected.uncheckable
    not_checked = packages - len(checked)
    block.update({"files": len(collected.files), "packages": packages, "checked": len(checked), "not_checked": not_checked,
                  "complete": not_checked == 0 and not shortfall and collected.unread_sources == 0})
    distinct = frozenset((key[0], key[1], key[2] if len(key) == 3 else None) for key in keys)
    return DependencyCheck(findings, notices, errors, block, frozenset() if shortfall else collected.checked_files(checked),
                           distinct)


def run_phase(options, found: Discovery, rules: RuleSet, findings: list[ReportFinding], notices: list[Notice],
              errors: list[Notice], *, deadline: Deadline | None = None, hosted: RecordSource | None = None) -> Phase:
    """The phase of spec 5.12: the report's `dependencies` block (None when no lookup ran) and the files checked in full
    (`Phase`). Appends to `findings`, `notices` and `errors`. `hosted` (1.34.0) is Spellwarden's own record source of a connected
    run whose policy allows it; `choice` decides whether it is used."""
    settings = options.settings
    if settings.osv and forked(options):
        notices.append(Notice("osv_fork_disabled", "", FORK_MESSAGE))
    mode = choice(options, hosted is not None)
    if mode is None:
        return Phase(None)
    if mode == "hosted":  # spec 24 (D83 extended, r0:F8): the server chose the lookup, so a limit of it is a notice
        own: list[Notice] = []
        phase = _run_phase(options, found, rules, findings, notices, own, deadline=deadline, mode=mode, hosted=hosted)
        notices.extend(manifest_files.remote_tier(error) for error in own if manifest_files.is_limit(error))
        errors.extend(error for error in own if not manifest_files.is_limit(error))
        return phase
    return _run_phase(options, found, rules, findings, notices, errors, deadline=deadline, mode=mode, hosted=hosted)


def _run_phase(options, found: Discovery, rules: RuleSet, findings: list[ReportFinding], notices: list[Notice],
               errors: list[Notice], *, deadline: Deadline | None, mode: str, hosted: RecordSource | None) -> Phase:
    settings = options.settings
    if mode != "online":
        source = hosted
        database = None
        if mode == "database":
            from spellwarden_cli import osv_db  # here, below the check: a scan without a lookup imports neither

            try:
                database = source = osv_db.OsvDatabase.open(settings.osv_db)
            except osv_db.OsvDbUnusable as error:
                errors.append(Notice("osv_db_unusable", "", str(error)))
                return Phase(None)
        try:
            check = check_found(found, rules, source, as_of=options.as_of, deadline=deadline)
        except _unusable() as error:
            errors.append(Notice("osv_db_unusable", "", str(error)))
            return Phase(None)
        finally:
            if database is not None:
                database.close()
        findings.extend(check.findings)
        notices.extend(check.notices)
        errors.extend(check.errors)
        return Phase(check.block, check.checked_files) if check.block is not None else Phase(None)
    from spellwarden_cli import osv_api, probing  # here, below the check: a scan without a lookup imports neither

    gathered = _gather(found, notices, errors, deadline, sent_to="OSV.dev")
    if gathered is None:
        return Phase(None)
    collected, keys, unversioned = gathered
    shortfall = False
    last = _only_added(collected.dependencies, found.added)
    answer = osv_api.lookup(keys, cache=options.osv_cache, on_event=probing.event_logger(options.log),
                            **({"last": last} if last else {}))
    result = evaluated(lambda some: evaluate_dependencies(some, answer.records, rules, lookup=ONLINE, confirmed=answer.confirmed),
                       collected.dependencies, found.added)
    checked = (keys & answer.checked) - unversioned
    for identifier in sorted(answer.unread):  # review osv m5: a malicious-package finding is critical whatever is read
        kept = ("its finding is kept at critical, as every malicious-package finding is" if identifier.startswith("MAL-")
                else "its findings are rated medium, the documented default")
        notices.append(Notice("osv_record_unread", "", f"the record {identifier} could not be read from OSV.dev; {kept}"))
    unanswered = len(keys - answer.checked)
    if unanswered or answer.shortfalls:
        shortfall = True
        reasons = "; ".join(answer.shortfalls) or "the lookup did not answer them"
        notices.append(Notice("osv_lookup_incomplete", "", f"{unanswered} of {len(keys)} packages were not "
                              f"looked up at OSV.dev ({reasons}); they may have known vulnerabilities"))
    block = {"lookup": ONLINE}
    for finding in result.findings:
        findings.append(ReportFinding(finding, collected.item_of(finding)))
    if result.truncated:
        notices.append(Notice("findings_truncated", "", f"{result.truncated} more known-vulnerability findings were not kept"))
    packages = len(keys) + collected.uncheckable
    not_checked = packages - len(checked)
    block.update({"files": len(collected.files), "packages": packages, "checked": len(checked), "not_checked": not_checked,
                  "complete": not_checked == 0 and not shortfall and collected.unread_sources == 0})
    return Phase(block, frozenset() if shortfall else collected.checked_files(checked))


class _Files:
    """A file set handed to `check_files`, in the shape `_read_manifests` reads (`FileSet.paths()`, `too_large`, `read`)."""

    def __init__(self, paths: Collection[str], too_large: Collection[str], read: Callable[[str], bytes | None]) -> None:
        self._paths, self.too_large, self._read = frozenset(paths), tuple(too_large), read

    def paths(self) -> frozenset[str]:
        return self._paths

    def read(self, path: str) -> bytes:
        data = self._read(path)
        if data is None:  # the caller's `read` could not read it: unread, so the lookup is never `complete`
            raise OSError(f"{path} could not be read")
        return data


def check_files(paths: Collection[str], read: Callable[[str], bytes | None], too_large: Collection[str], rules: RuleSet,
                source: RecordSource, *, launches: Sequence = (), skills: Sequence[SkillPackage] = (),
                deadline: Deadline | None = None, as_of: date) -> DependencyCheck:
    """1.34.0 (added in 1.34.0; engine 1.34.0 spec 12.2 E1): the lookup of a file set handed over as it is, such as the files of a
    hosted scan. `paths` are the files of the set, `read(path)` their bytes (None for a file it could not read, whose error it
    records itself, as for `manifest_files.collect`), `too_large` the files over the file cap; `launches` the configuration
    documents whose servers' launches are looked up (the shape of `Discovery.documents`: `path`, `error`, `servers`), `skills`
    the skill packages that name the items. The manifests are found as discovery finds them (`manifest_files.collect`), and the
    answer is `check_found`'s, the function `run_phase` calls with discovery's own answer."""
    collection = manifest_files.collect(paths, read, too_large, deadline=deadline)
    found = Discovery(items=(), skills=tuple(skills), documents=tuple(launches), plugin_dirs=(), notices=(), errors=(),
                      fileset=_Files(paths, too_large, read), manifests=collection.files,
                      package_json_without_lock=collection.lockless, manifests_unread=collection.unread,
                      manifests_declared=collection.declared, manifests_other_ecosystems=collection.other_ecosystems)
    check = check_found(found, rules, source, as_of=as_of, deadline=deadline)
    return check._replace(errors=[*collection.errors, *check.errors])


def _unusable() -> type[Exception]:
    """`osv_db.OsvDbUnusable` (a database that holds a record that does not read), imported only where a lookup runs."""
    from spellwarden_cli import osv_db

    return osv_db.OsvDbUnusable


__all__ = ["FORK_MESSAGE", "MAX_PACKAGES", "OFFLINE", "ONLINE", "SPELLWARDEN", "DependencyCheck", "Phase", "RecordSource",
           "active", "check_files", "check_found", "choice", "run_phase"]
