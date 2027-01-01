"""2.0.0: `--inspect-packages`, which reads the code inside the npm and PyPI packages that the repository pins, and the check of
package names that every scan makes (SW-DEP-003).

The archives come from the two public registries over `net.Fetcher`, each compared with the hash that the lock file holds, and
are read in memory: nothing is written to disk, unpacked or run. Only what is pinned is read, a lock file entry with a hash
and a server launch with an exact version, so the bytes judged are the ones an installation gets. A package of another
registry is not asked for: the question would tell the public one its name. What was not read is said
(`package_not_inspected`), never lowers a judgement and never ends the scan with exit 2: what a registry sends is not the
repository's fault."""

from __future__ import annotations

import hashlib
import io
import json
import queue
import re
import threading
import time
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from spellwarden_scan import RuleSet, inside, misspelt
from spellwarden_scan.archive import PACKAGE_LIMITS, ArchiveError, read_package
from spellwarden_scan.deadline import Deadline
from spellwarden_scan.manifests import read_manifest
from spellwarden_scan.model import Dependency, PinnedArchive
from spellwarden_scan.osv import normalise
from spellwarden_scan.scan import evaluate_packages

from spellwarden_cli import dependencies, net
from spellwarden_cli.discover import Discovery
from spellwarden_cli.report import Notice, ReportFinding

MOST = 1000  # packages of one scan
SECONDS = 300.0  # for all of them, the reading included
PACKAGE_SECONDS = 15.0  # for the code of one
TRANSFER_SECONDS = 60.0
PARALLEL = 8
JSON_MAX = 10 * 2**20
SHOWN = 5  # names in one notice
MISMATCHES = 10

NO_HASH = "no hash of the archive in the file that names it"
NO_VERSION = "no exact version named"
ELSEWHERE = "from another registry than npm's or PyPI's own"
UNKNOWN = (
    "the file does not say which registry it comes from, and asking the public one would tell it the name; when npm's or PyPI's "
    "own is right for all of these, add --assume-public-registry"
)
OTHER_ARCHIVES = "its archives for other systems"
_ARCHIVE = {"too_large": "the archive is larger than is read", "too_many_files": "the archive is larger than is read"}
TIME = "the time for all packages was used up"
FORK_MESSAGE = (
    "--inspect-packages is off on a pull or merge request from a fork or Dependabot, as --probe is: whoever opened it "
    "chose the packages"
)
_NPM_NAME = re.compile(r"(?:@[a-z0-9~_-][\w.~-]*/)?[a-z0-9~_-][\w.~-]*", re.IGNORECASE)
_VERSION = re.compile(r"[0-9a-z][\w.+!-]{0,99}", re.IGNORECASE)
_FILES_HOST = "https://files.pythonhosted.org/"
_REASONS = {
    "too_large": "the archive is larger than is read",
    "request_timeout": "the registry did not answer in time",
    "private_address": "the registry's name leads to a private address here",
}


class _Problem(Exception):
    """Why a package was not judged, in words that are the same for every package it happens to."""


class _WrongHash(Exception):
    pass


@dataclass
class _Package:
    """One package and version, and every place that names it."""

    ecosystem: str
    name: str
    version: str
    places: list[Dependency] = field(default_factory=list)
    hashes: tuple[str, ...] = ()
    public: bool | None = None  # as `PinnedArchive.public`, over all the files that name it
    first: bool = False  # an installation runs code of it, or a server starts it
    problem: str | None = None


# --- the registries -------------------------------------------------------------------------------------------------------


def _get(fetcher: Any, address: str, most: int) -> bytes:
    sink = io.BytesIO()
    try:
        answer = fetcher.download(address, sink, max_bytes=most, total_seconds=TRANSFER_SECONDS, idle_seconds=10.0)
    except net.FetchError as exc:
        raise _Problem(_REASONS.get(exc.code, "the registry could not be reached")) from exc
    if answer.status == 404:
        raise _Problem("not on the registry, or not any more")
    if answer.status != 200:
        raise _Problem(f"the registry answered {answer.status}")
    return sink.getvalue()


def _matches(data: bytes, hashes: Iterable[str]) -> bool:
    return any(
        hashlib.new(kind, data, usedforsecurity=False).hexdigest() == digest
        for kind, _, digest in (one.partition("-") for one in hashes)
    )


def _npm(fetcher: Any, package: _Package) -> tuple[list[bytes], bool]:
    base = package.name.rsplit("/", 1)[-1]
    data = _get(
        fetcher, f"https://registry.npmjs.org/{package.name}/-/{base}-{package.version}.tgz", PACKAGE_LIMITS.max_compressed
    )
    if package.hashes and not _matches(data, package.hashes):
        raise _WrongHash
    return [data], False


def _pypi(fetcher: Any, package: _Package) -> tuple[list[bytes], bool]:
    """The source archive, whose `setup.py` an installation can run, and one wheel: the one for every platform when there is
    one. And whether the package has more archives: another system installs one that is not read here."""
    listed = _get(fetcher, f"https://pypi.org/pypi/{normalise('PyPI', package.name)}/{package.version}/json", JSON_MAX)
    try:
        files = [one for one in json.loads(listed)["urls"] if isinstance(one["url"], str) and one["url"].startswith(_FILES_HOST)]
        rows = [(one["packagetype"], str(one["filename"]), one["url"], f"sha256-{one['digests']['sha256']}") for one in files]
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise _Problem("the registry's answer could not be read") from exc
    if package.hashes:
        pinned = [row for row in rows if row[3] in package.hashes]
        if rows and not pinned:
            raise _WrongHash
        rows = pinned
    source = [row for row in rows if row[0] == "sdist"][:1]
    wheels = sorted(
        (row for row in rows if row[0] == "bdist_wheel"),
        key=lambda row: ("none-any" not in row[1], "linux" not in row[1], row[1]),
    )
    chosen = source + wheels[:1]
    if not chosen:
        raise _Problem("no archive on the registry that is read")
    archives = []
    for _kind, _name, address, digest in chosen:
        data = _get(fetcher, address, PACKAGE_LIMITS.max_compressed)
        if not _matches(data, [digest]):
            raise _WrongHash
        archives.append(data)
    return archives, len(rows) > len(chosen)


def _fetch(fetcher: Any, package: _Package) -> tuple[list[bytes], bool] | Exception:
    try:
        return (_npm if package.ecosystem == "npm" else _pypi)(fetcher, package)
    except (_Problem, _WrongHash) as exc:
        return exc
    except Exception:  # noqa: BLE001 -- what a registry sends must not end the scan
        return _Problem("the registry's answer could not be read")


# --- the phase --------------------------------------------------------------------------------------------------------------


def _judge_one(ecosystem: str, data: bytes, rules: RuleSet, deadline: Deadline) -> inside.Judged:
    names: list[str] = []
    missed: frozenset[str] = frozenset()

    def wanted(every: Iterable[str]) -> frozenset[str]:
        names[:] = every
        return inside.wanted(names, missed)

    held = read_package(data, wanted)
    judged = inside.judge(ecosystem, held.files, rules, deadline=deadline, names=names)
    if judged.missed:  # a program under a name that no program has, found in what runs it
        missed = judged.missed
        judged = inside.judge(ecosystem, read_package(data, wanted).files, rules, deadline=deadline, names=names)
    if held.links and ecosystem != "npm":  # npm leaves the links of an archive out, pip makes them
        return replace(judged, not_read=(*judged.not_read, "the links in it are not followed"))
    return judged


def _judge(package: _Package, archives: Sequence[bytes], more: bool, rules: RuleSet, deadline: Deadline) -> inside.Judged:
    seen: list[inside.Seen] = []
    not_read: list[str] = [OTHER_ARCHIVES] if more else []
    for data in archives:
        try:
            judged = _judge_one(package.ecosystem, data, rules, deadline)
        except ArchiveError as exc:
            not_read.append(_ARCHIVE.get(exc.code, "the archive is damaged"))
            continue
        except Exception:  # noqa: BLE001 -- a fault on one package leaves it unread and the others judged
            not_read.append("the scanner failed on it (an internal fault: please report the package)")
            continue
        seen.extend(judged.seen)
        not_read.extend(judged.not_read)
    return inside.Judged(inside.worst_first(seen), tuple(dict.fromkeys(not_read)))


def _packages(
    listed: Sequence[Dependency],
    archives: Mapping[tuple[str, str, str], PinnedArchive],
    assume_public: bool,
    added: Collection[str] = frozenset(),
) -> list[_Package]:
    """Each package once, those first whose installation runs code or that a server starts. 2.3.0: behind all others those that
    only files of `added` name, which the setting `dependency_folders` lists."""
    found: dict[tuple[str, str, str], _Package] = {}
    for one in listed:
        version = one.version or ""
        package = found.setdefault(
            (one.ecosystem, normalise(one.ecosystem, one.name), version), _Package(one.ecosystem, one.name, version)
        )
        package.places.append(one)
        pinned = archives.get((one.path, one.name, version))
        launched = one.origin in ("launch", "code")
        package.public = package.public or (pinned.public if pinned is not None else None)
        package.first = package.first or launched or (pinned is not None and pinned.runs_on_install)
        if not version:
            package.problem = NO_VERSION
        elif pinned is not None and pinned.public is False:
            package.problem = ELSEWHERE  # said by one file, it holds for the name in all of them
        elif pinned is not None and pinned.hashes:
            package.hashes = tuple(dict.fromkeys((*package.hashes, *pinned.hashes)))
        elif not launched and package.problem is None and not package.hashes:
            package.problem = NO_HASH
    for package in found.values():
        if package.problem == NO_HASH and (package.hashes or any(one.origin in ("launch", "code") for one in package.places)):
            package.problem = None
        if package.problem is None and package.public is None and not assume_public:
            package.problem = UNKNOWN
        if package.problem is None and not (_VERSION.fullmatch(package.version) and _NPM_NAME.fullmatch(package.name)):
            package.problem = "the name or the version is not one that a registry takes"
    return sorted(found.values(), key=lambda one: (all(place.path in added for place in one.places), not one.first))


def _all(
    packages: Sequence[_Package], make_fetcher: Callable[[], Any], end: float
) -> Iterable[tuple[_Package, tuple[list[bytes], bool] | Exception]]:
    """Each package with its archives as they come. At most `PARALLEL` wait to be judged, so that the memory held is bounded."""
    todo: queue.SimpleQueue = queue.SimpleQueue()
    done: queue.Queue = queue.Queue(maxsize=PARALLEL)
    stop = threading.Event()
    for package in packages:
        todo.put(package)

    def work() -> None:
        while not stop.is_set() and time.monotonic() < end:
            try:
                package = todo.get_nowait()
            except queue.Empty:
                return
            answer = _fetch(make_fetcher(), package)
            while not stop.is_set():
                try:
                    done.put((package, answer), timeout=0.5)
                    break
                except queue.Full:
                    continue

    for _ in range(min(PARALLEL, len(packages))):
        threading.Thread(target=work, name="packages", daemon=True).start()
    left = {id(package): package for package in packages}
    try:
        while left:
            try:
                package, answer = done.get(timeout=max(0.0, end - time.monotonic()))
            except queue.Empty:
                break
            del left[id(package)]
            yield package, answer
    finally:
        stop.set()
    for package in left.values():
        yield package, _Problem(TIME)


def _names(packages: Sequence[_Package]) -> str:
    names = [f"{one.name} {one.version}".strip() for one in packages[:SHOWN]]
    return ", ".join(names) + (f" and {len(packages) - SHOWN} more" if len(packages) > SHOWN else "")


def inspect(
    options,
    found: Discovery,
    rules: RuleSet,
    findings: list[ReportFinding],
    notices: list[Notice],
    errors: list[Notice],
    *,
    deadline: Deadline | None = None,
    make_fetcher: Callable[[], Any] = net.Fetcher,
) -> dict | None:
    """The report's block `inspected_packages`, None without `--inspect-packages`. Appends to `findings`, `notices` and
    `errors`; of the errors only what the lookup of known vulnerabilities has not said already."""
    if not options.inspect_packages:
        return None
    if dependencies.forked(options):
        notices.append(Notice("packages_fork_disabled", "", FORK_MESSAGE))
        return None
    own_errors: list[Notice] = []
    gathered = dependencies.gather(found, [], own_errors, deadline, sent_to="the registry")
    errors.extend(error for error in own_errors if error not in errors)
    if gathered is None:
        return None
    packages = _packages(gathered.dependencies, gathered.archives, options.assume_public_registry, found.added)
    problems: dict[str, list[_Package]] = {}
    for package in packages:
        if package.problem is not None:
            problems.setdefault(package.problem, []).append(package)
    chosen = [package for package in packages if package.problem is None]
    if len(chosen) > MOST:
        problems[f"a scan reads {MOST:,} packages"] = chosen[MOST:]
    end = time.monotonic() + SECONDS
    if deadline is not None:
        end = min(end, time.monotonic() + max(0.0, deadline.at - deadline.clock()))
    inspected: list[tuple[Dependency, inside.Judged]] = []
    whole = 0
    wrong: list[_Package] = []
    for package, answer in _all(chosen[:MOST], make_fetcher, end):
        if isinstance(answer, _WrongHash):
            wrong.append(package)
            continue
        if isinstance(answer, Exception):
            problems.setdefault(str(answer), []).append(package)
            continue
        left = end - time.monotonic()
        if left <= 0:
            problems.setdefault(TIME, []).append(package)
            continue
        judged = _judge(package, *answer, rules, Deadline.after(min(left, PACKAGE_SECONDS)))
        inspected.extend((place, judged) for place in package.places)
        whole += not judged.not_read
        for reason in judged.not_read:
            problems.setdefault(reason, []).append(package)
    result = dependencies.evaluated(
        lambda some: evaluate_packages((), some, rules), inspected, found.added, path=lambda one: one[0].path
    )
    findings.extend(
        ReportFinding(finding, gathered.item_at(finding.location.path, finding.location.line)) for finding in result.findings
    )
    if result.truncated:
        notices.append(
            Notice("findings_truncated", "", f"{result.truncated} more findings in the code of packages were not kept")
        )
    for package in wrong[:MISMATCHES]:
        place = package.places[0]
        notices.append(
            Notice(
                "package_hash_mismatch",
                place.path,
                f"{package.name} {package.version} ({package.ecosystem}): what the "
                "registry sends has another hash than this file holds; not read. An installation refuses it too",
            )
        )
    if len(wrong) > MISMATCHES:
        problems["the registry sends another archive than the lock file names"] = wrong[MISMATCHES:]
    for reason, those in problems.items():
        count = len(those)
        notices.append(
            Notice(
                "package_not_inspected",
                "",
                f"the code of {count} {'package' if count == 1 else 'packages'} was not read "
                f"to its end: {reason} ({_names(those)})",
            )
        )
    if gathered.unread:
        notices.append(
            Notice(
                "package_not_inspected",
                "",
                f"{gathered.unread} {'place' if gathered.unread == 1 else 'places'} that can "
                "name packages were not read, or name no version of a registry (a manifest without a lock file, a git "
                "source, another ecosystem); --osv names each",
            )
        )
    return {
        "packages": len(packages),
        "inspected": whole,
        "not_inspected": len(packages) - whole,
        "complete": whole == len(packages) and not gathered.unread,
    }


# --- the names ----------------------------------------------------------------------------------------------------------------


def check_names(
    found: Discovery, rules: RuleSet, findings: list[ReportFinding], notices: list[Notice], deadline: Deadline | None = None
) -> None:
    """SW-DEP-003 over the install commands of skills and instruction files, the packages that servers start, and the manifests
    a lookup or `--inspect-packages` has read. Offline."""
    named: list[Dependency] = []
    items: dict[str, str] = {}
    for skill in found.skills:
        for path, data in skill.engine_files().items():
            if b"\0" not in data:
                where = skill.as_written(path)
                items[where] = skill.path
                named.extend(
                    Dependency(ecosystem, name, None, where, line, "manifest")
                    for ecosystem, name, line in misspelt.in_commands(data.decode("utf-8", "replace"))
                )
        if deadline is not None and deadline.expired():
            break  # the scan is incomplete already, and says so
    for file in found.instruction_files:
        named.extend(
            Dependency(ecosystem, name, None, file.path, line, "manifest")
            for ecosystem, name, line in misspelt.in_commands(file.content.decode("utf-8", "replace"))
        )
    started = dependencies.launched(found)
    named.extend(started)
    items.update({(one.path, one.server): f"{one.path}#{one.server}" for one in started})
    for manifest in found.manifests:
        named.extend(read_manifest(manifest.path, manifest.content, as_format=manifest.format).dependencies)
    slips = [one for one in named if misspelt.meant(one.ecosystem, one.name) is not None]
    servers = {(one.path, one.line): items[(one.path, one.server)] for one in slips if one.server is not None}
    result = dependencies.evaluated(lambda some: evaluate_packages(some, (), rules), slips, found.added)
    for finding in result.findings:
        at = finding.location
        findings.append(
            ReportFinding(
                finding, servers.get((at.path, at.line)) or items.get(at.path) or dependencies.item_of(at.path, found.skills)
            )
        )
    if result.truncated:
        notices.append(Notice("findings_truncated", "", f"{result.truncated} more findings of package names were not kept"))


__all__ = ["check_names", "inspect"]
