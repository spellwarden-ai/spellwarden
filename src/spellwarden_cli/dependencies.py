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

import posixpath
from collections.abc import Sequence
from datetime import date
from typing import NamedTuple

from spellwarden_scan import RuleSet
from spellwarden_scan.deadline import Deadline
from spellwarden_scan.guardline import hidden_guard
from spellwarden_scan.manifests import FORMAT_WORDS, manifest_format, read_manifest
from spellwarden_scan.model import Dependency, ManifestRead
from spellwarden_scan.osv import normalise
from spellwarden_scan.rules.dependency import finding_fingerprint
from spellwarden_scan.rules.config import launch_requirement_files, launched_packages
from spellwarden_scan.scan import evaluate_dependencies

from spellwarden_cli import manifest_files, paths
from spellwarden_cli.discover import Discovery, SkillPackage
from spellwarden_cli.files import FILE_MAX
from spellwarden_cli.report import Notice, ReportFinding

ONLINE, OFFLINE = "osv.dev", "offline"
MAX_PACKAGES = 200_000
WAY_OUT = "fix the file, or leave it out with `exclude` in .spellwarden/config.yml"
FORK_MESSAGE = ("--osv is off on a pull or merge request from a fork or Dependabot, as --probe is: the dependencies were not "
                "looked up online")
REASONS = {"not_json": "it is not valid JSON", "not_toml": "it is not valid TOML", "not_yaml": "it is not valid YAML",
           "not_utf8": "it is not UTF-8 text", "too_deep": "it is nested deeper than the reader allows",
           "unknown_format_version": "its format version is not one the scanner reads",
           "reader_failed": "the scanner's reader failed on it (an internal fault: please report the file's shape)"}


def _forked(options) -> bool:
    from spellwarden_cli import ci  # here, like run.run_probes: ci imports main inside run_gitlab

    context = options.context if options.context is not None else ci.detect(options.env)
    return bool(context.is_request and (context.fork or context.dependabot))


def active(options) -> bool:
    """Whether a lookup runs: `--osv-db` is given, or `--osv` is in effect on a run that is no request from a fork or
    Dependabot. Discovery reads the manifests only then."""
    settings = options.settings
    return settings.osv_db is not None or (settings.osv and not _forked(options))


def _plural(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else (many or one + 's')}"


def _item_of(path: str, skills: Sequence[SkillPackage]) -> str:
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
        if path in locks_of:
            pending.append((path, result))
            continue
        item = _item_of(path, found.skills)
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
        _against_locks(path, result, locks_of[path], held, collected, notices, _item_of(path, found.skills))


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
              online: bool) -> list[tuple[str, str, str]]:
    """Collects the packages every server launches. Returns `(item, file, document)` for each requirements file a launch names
    with `--with-requirements`, which `_read_manifests` reads when it is in the file set."""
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
                if package.ambiguous and online:
                    unsent += 1  # it may be an option's value: never sent to OSV.dev (spec 5.4, D39)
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
                                      f"{'was' if unsent == 1 else 'were'} not sent to OSV.dev"))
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


def run_phase(options, found: Discovery, rules: RuleSet, findings: list[ReportFinding], notices: list[Notice],
              errors: list[Notice], *, deadline: Deadline | None = None) -> Phase:
    """The phase of spec 5.12: the report's `dependencies` block (None when no lookup ran) and the files checked in full
    (`Phase`). Appends to `findings`, `notices` and `errors`."""
    settings = options.settings
    if settings.osv and _forked(options):
        notices.append(Notice("osv_fork_disabled", "", FORK_MESSAGE))
    if not active(options):
        return Phase(None)
    from spellwarden_cli import osv_api, osv_db, probing  # here, below the check: a scan without a lookup imports neither

    online = settings.osv_db is None
    database = None
    if not online:
        try:
            database = osv_db.OsvDatabase.open(settings.osv_db)
        except osv_db.OsvDbUnusable as error:
            errors.append(Notice("osv_db_unusable", "", str(error)))
            return Phase(None)
    try:
        collected = _Collected()
        collected.unread_sources += found.manifests_unread  # a manifest discovery left unread: the lookup is never "complete"
        launch_files = _launches(found, collected, notices, online=online)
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
        if len(keys) > MAX_PACKAGES:
            errors.append(Notice("dependencies_limit", "", f"{len(keys):,} distinct packages, more than the {MAX_PACKAGES:,} a "
                                 "scan looks up; none was looked up, so the scan is incomplete: leave files out with `exclude` "
                                 "in .spellwarden/config.yml"))
            return Phase(None)
        shortfall = False
        if online:
            answer = osv_api.lookup(keys, cache=options.osv_cache, on_event=probing.event_logger(options.log))
            result = evaluate_dependencies(collected.dependencies, answer.records, rules, lookup=ONLINE,
                                           confirmed=answer.confirmed)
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
        else:
            held = set(database.sources)
            records = {}
            for key in sorted({(key[0], key[1]) for key in keys if key[0] in held}):
                records[key] = database.records(*key)
            checked = {key for key in keys if key[0] in held} - unversioned
            for ecosystem in sorted({key[0] for key in keys} - held):
                count = sum(1 for key in keys if key[0] == ecosystem)
                notices.append(Notice("osv_not_looked_up", "", f"{_plural(count, 'package')} of {ecosystem}: the database holds "
                                      f"no {ecosystem} data; not looked up"))
            result = evaluate_dependencies([d for d in collected.dependencies if d.ecosystem in held], records, rules,
                                           lookup=OFFLINE)
            ages = ", ".join(f"{ecosystem} {_age(when, options.as_of)}" for ecosystem, when in sorted(database.sources.items()))
            refused = "".join(f"; {_plural(count, 'record')} of {ecosystem} did not parse when it was downloaded and "
                              f"{'is' if count == 1 else 'are'} not in it"
                              for ecosystem, count in sorted(database.refused.items()))
            notices.append(Notice("osv_db_age", "", f"OSV database: {ages or 'no ecosystem'}{refused}"))  # review osv m3
            for identifier in result.unread:  # review osv m7: a range the scanner cannot evaluate is never a silent no
                shortfall = True
                notices.append(Notice("osv_record_unread", "", f"the record {identifier} holds a range whose versions the "
                                      "scanner cannot read, so it was not evaluated for every package it names; they may be "
                                      "affected"))
            block = {"lookup": OFFLINE, "database": dict(sorted(database.sources.items()))}
    except osv_db.OsvDbUnusable as error:
        errors.append(Notice("osv_db_unusable", "", str(error)))
        return Phase(None)
    finally:
        if database is not None:
            database.close()
    for finding in result.findings:
        findings.append(ReportFinding(finding, collected.item_of(finding)))
    if result.truncated:
        notices.append(Notice("findings_truncated", "", f"{result.truncated} more known-vulnerability findings were not kept"))
    packages = len(keys) + collected.uncheckable
    not_checked = packages - len(checked)
    block.update({"files": len(collected.files), "packages": packages, "checked": len(checked), "not_checked": not_checked,
                  "complete": not_checked == 0 and not shortfall and collected.unread_sources == 0})
    return Phase(block, frozenset() if shortfall else collected.checked_files(checked))


__all__ = ["FORK_MESSAGE", "MAX_PACKAGES", "OFFLINE", "ONLINE", "Phase", "active", "run_phase"]
