"""Spellwarden advisories in the engine (1.37.0): the matcher, the pack shipped with the rules, and the reader of one record of
the public feed. Pure: text and bytes in, matches and findings out; the live feed is fetched by the command (`spellwarden_cli`).

An advisory lists exact content: the package hash of a skill folder, a folder of a repository at one commit, or a package of npm
or PyPI at one version. Since 2.0.0 it can also list what every copy of a campaign names: a host, an address or a package name. A
subject (a skill, an instruction file or a server of a scan) matches a member in these cases and no other:

- by hash: the subject's package hash is the member's, wherever the content lies;
- by address: repository, folder and commit are all the member's, never fewer;
- by package: ecosystem, name and version are the member's. Names are compared as their registry compares them, without the extras
  of a Python requirement (`foo[cli]` is `foo`), and versions as their ecosystem compares them (`2.0` is `2.0.0` on PyPI, `v1.0.0`
  is `1.0.0` on npm); a version that does not parse is compared as written;
- by host or address: a text file of a skill, an instruction file or a server's address names the host, one below it, or an
  address that starts with the listed one (`indicators`);
- by name: a server launches the package, at whatever version.

A withdrawn advisory, and a member taken off one, never match. The pack is the string `data.ADVISORIES_JSON`, the
same text as `data/advisories.json`; nothing here reads a file. It is licensed CC BY 4.0 (`LICENSE-ADVISORIES.txt`)."""
from __future__ import annotations

import functools
import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from packaging.utils import canonicalize_version

from spellwarden_scan import indicators
from spellwarden_scan.agentconfig import url_parts
from spellwarden_scan.data import ADVISORIES_JSON
from spellwarden_scan.evidence import bounded_evidence, fingerprint
from spellwarden_scan.model import Finding, Location
from spellwarden_scan.osv import normalise as _registry_name
from spellwarden_scan.text import utf8, valid_line
from spellwarden_scan.versions import ECOSYSTEMS, version_key

RULE_ID = "SW-ADV-001"
SCHEMA = 1
ID_RE = re.compile(r"x_SWA-[0-9]{4}-[0-9]{4}")
TEST_YEAR = "x_SWA-0000-"  # the ids of test advisories, which no pack and no feed may hold
HOSTS = ("github.com", "gitlab.com", "bitbucket.org")
BY_ORDER = ("hash", "address", "package", "host", "url", "name")
TEXT_KINDS = ("host", "url")  # what a text can name
BY_WORDS = {"hash": "the package hash", "address": "the listed address and commit", "package": "the listed package and version",
            "host": "the listed host", "url": "the listed address", "name": "the listed package name"}
# The package hash of a folder in which git ignores files is two hashes: what git ignores may be a file the folder was given
# later, or one of its own
BY_FILES = {"listed": "the package hash of the files git does not ignore", "all": "the package hash of every file in the folder"}
DISPUTE_WORDS = {"open": " A dispute is open.", "overdue": " The answer to a dispute is overdue."}
RECORD_MAX = 64 * 1024  # bytes of one record of the feed
SUMMARY_MAX = 200
KEY_MAX = 300
_SOURCE_MAX = 2000
_TEXT_MAX = 1024  # a folder, a package name or a version of a member
_HASH = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{5,16}(?:Z|[+-][0-9]{2}:[0-9]{2})")
_LINE_END = re.compile(r"[\r\n]+")
_LEFT_OUT = re.compile(r"[\t\r\n]")
_GITLAB_STOPS = ("-", "tree", "blob")  # GitLab's route separator and two names it reserves


class AdvisoryRefused(ValueError):
    """A pack or a record that is not one this version reads. The message is a fixed text: it quotes nothing of the content."""


# --- one normaliser for members and subjects ----------------------------------------------------------------------------

def repository(value: object) -> str | None:
    """`https://github.com/<owner>/<repo>`, `https://bitbucket.org/<workspace>/<repo>` or
    `https://gitlab.com/<group>[/...]/<project>`, for an https address on one of these hosts: in lower case, since each of them
    serves a repository whatever the case of its address, and without a trailing `.git` or `/`, a query, a fragment and anything
    after the project (`/-/`, `/tree/`, `/blob/`). None for any other address, one with a user name included."""
    if not isinstance(value, str) or not value.strip() or len(value) > _SOURCE_MAX:
        return None
    parts = url_parts(value.strip())
    if parts is None or parts.scheme != "https" or parts.userinfo or parts.host not in HOSTS:
        return None
    segments = [segment for segment in parts.path.lower().split("/") if segment]
    if parts.host == "gitlab.com":
        stop = next((index for index, segment in enumerate(segments) if segment in _GITLAB_STOPS), len(segments))
        segments = segments[:stop]
    else:
        segments = segments[:2]
    if len(segments) < 2:
        return None
    segments[-1] = segments[-1].removesuffix(".git")
    return f"https://{parts.host}/" + "/".join(segments) if segments[-1] else None


def folder(value: object) -> str:
    """A folder of a repository, from its raw path: split at `/`, empty and `.` segments left out, every other character kept (a
    space too), never cut. `""` is the root."""
    return "/".join(part for part in value.split("/") if part not in ("", ".")) if isinstance(value, str) else ""


def commit(value: object) -> str | None:
    """A full 40-character lower-case commit id, else None: never a short one, a tag or a branch."""
    return value if isinstance(value, str) and _COMMIT.fullmatch(value) else None


def timestamp(value: object) -> bool:
    """Whether the value is a date and a time with a time zone, as the feed writes them: `2026-12-17T10:00:00Z`."""
    if not isinstance(value, str) or _TIMESTAMP.fullmatch(value) is None:
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def package_name(ecosystem: str, name: str) -> str:
    """The name its registry compares: on PyPI without extras and normalised as PEP 503 says, on npm as written."""
    return _registry_name(ecosystem, name.partition("[")[0].strip() if ecosystem == "PyPI" else name)


def canonical_version(ecosystem: str, version: str) -> str:
    """One spelling for all versions its ecosystem holds equal: PyPI's canonical form without trailing zeros (`2.0.0` is `2`),
    npm's `MAJOR.MINOR.PATCH[-PRERELEASE]` without a leading `v` or `=` and without build metadata. As written when it does
    not parse."""
    if version_key(ecosystem, version) is None:
        return version
    if ecosystem == "PyPI":
        return canonicalize_version(version)
    return version[version[:1] in ("v", "="):].partition("+")[0]


def hash_key(package_sha256: str) -> str:
    return f"hash:{package_sha256}"


def address_key(repository_url: str, folder_path: str, commit_id: str) -> str:
    return "addr:" + hashlib.sha256(utf8(f"{repository_url}\n{folder_path}\n{commit_id}")).hexdigest()[:32]


def package_key(ecosystem: str, name: str, version: str) -> str:
    key = f"pkg:{ecosystem}:{package_name(ecosystem, name)}:{canonical_version(ecosystem, version)}"
    return key if len(key) <= KEY_MAX else hashlib.sha256(utf8(key)).hexdigest()


def name_key(ecosystem: str, name: str) -> str:
    key = f"name:{ecosystem}:{package_name(ecosystem, name)}"
    return key if len(key) <= KEY_MAX else hashlib.sha256(utf8(key)).hexdigest()


# --- advisories and the index -------------------------------------------------------------------------------------------

@dataclass(frozen=True, slots=True, order=True)
class Member:
    """One listed content or indicator: `by` is one of `BY_ORDER`, `key` the member's key, which two members share exactly when
    the matcher holds them equal."""
    order: int
    key: str

    @property
    def by(self) -> str:
        return BY_ORDER[self.order]


@dataclass(frozen=True, slots=True)
class Advisory:
    """`members` are the active ones. `dispute` is None, `open` or `overdue`."""
    id: str
    summary: str
    members: frozenset[Member]
    dispute: str | None = None


@dataclass(frozen=True, slots=True)
class Subject:
    """What a scan knows of a skill or a server. `package_sha256` is None when the content has no hash; `repo`, `folder` and
    `commit` say where the scanned content comes from; `packages` are the `(ecosystem, name, version)` a server launches.
    `package_sha256_all_files` is the hash with the files git ignores, `package_sha256` the one without them: either matches.
    `names` are the `(ecosystem, name)` a server launches at any version or none."""
    package_sha256: str | None = None
    repo: str | None = None
    folder: str | None = None
    commit: str | None = None
    packages: tuple[tuple[str, str, str], ...] = ()
    package_sha256_all_files: str | None = None
    names: tuple[tuple[str, str], ...] = ()

    def members(self) -> Iterable[Member]:
        """The members that would match this subject."""
        for digest in (self.package_sha256, self.package_sha256_all_files):
            if isinstance(digest, str) and _HASH.fullmatch(digest):
                yield Member(0, hash_key(digest))
        where, at = repository(self.repo), commit(self.commit)
        if where is not None and at is not None:
            yield Member(1, address_key(where, folder(self.folder), at))
        for ecosystem, name, version in self.packages:
            if ecosystem in ECOSYSTEMS:
                yield Member(2, package_key(ecosystem, name, version))
        for ecosystem, name in self.names:
            if ecosystem in ECOSYSTEMS:
                yield Member(5, name_key(ecosystem, name))


@dataclass(frozen=True, slots=True)
class Hit:
    advisory: Advisory
    member: Member


class Advisories:
    """An immutable set of advisories, indexed by member, so a lookup costs the subject's members and not the advisories."""

    def __init__(self, advisories: Iterable[Advisory] = (), *, shipped: Advisories | None = None) -> None:
        self._by_id = {advisory.id: advisory for advisory in advisories}
        self._shipped = None if shipped is None else {advisory.id: advisory.members for advisory in shipped}
        self._index: dict[Member, list[str]] = {}
        for advisory in self._by_id.values():
            for member in advisory.members:
                self._index.setdefault(member, []).append(advisory.id)
        self._kinds = frozenset(member.by for member in self._index)
        self._needles = indicators.needles(member.key for member in self._index if member.by in TEXT_KINDS)

    def __len__(self) -> int:
        return len(self._by_id)

    def __iter__(self):
        return iter(sorted(self._by_id.values(), key=lambda advisory: advisory.id))

    def __contains__(self, advisory_id: object) -> bool:
        return advisory_id in self._by_id

    def lists(self, by: str) -> bool:
        """Whether a member of the kind `by` is listed at all: a caller computes no hash, address or package otherwise."""
        return by in self._kinds

    def with_live(self, live: Iterable[Advisory]) -> Advisories:
        """This set and the advisories of the live feed. The feed only adds: an advisory of both has the members of both, the
        summary of this set and either one's dispute mark, and what matches without the feed matches the same with it."""
        merged = dict(self._by_id)
        for advisory in live:
            own = merged.get(advisory.id)
            merged[advisory.id] = advisory if own is None else Advisory(own.id, own.summary, own.members | advisory.members,
                                                                        advisory.dispute or own.dispute)
        return Advisories(merged.values(), shipped=self)

    def _rank(self, advisory_id: str, member: Member) -> tuple[bool, Member]:
        return self._shipped is not None and member not in self._shipped.get(advisory_id, frozenset()), member

    def added_by_feed(self, hit: Hit) -> bool:
        """Whether the hit is one only the feed gives (False sorts first); never for a set no feed was added to."""
        return self._rank(hit.advisory.id, hit.member)[0]

    def matches(self, subject: Subject) -> list[Hit]:
        """One hit per advisory, ordered by id: the first matching member by the order hash, address, package, then key; a member
        the feed added comes after every member of the set it was added to."""
        return self._best(subject.members())

    def may_name(self, text: str) -> bool:
        """Whether a text can name a listed host or address: a quick look, for a caller that reads the text properly after it."""
        if not self._needles:
            return False
        text = indicators.folded(text)
        return any(needle in text for needle in self._needles)

    def in_text(self, lines: Iterable[str], *, bare: bool) -> list[tuple[int, Hit]]:
        """`(line, hit)` for each advisory that lists a host or an address the text names, at the first line that does. `bare` as
        in `indicators.of_line`."""
        if not self._needles:
            return []
        found: dict[str, tuple[int, Hit]] = {}
        for number, line in enumerate(lines, 1):
            line = indicators.folded(line)
            if any(needle in line for needle in self._needles):
                keys = indicators.of_line(line, bare=bare)
                for hit in self._best(Member(3 if key.startswith("host:") else 4, key) for key in keys):
                    found.setdefault(hit.advisory.id, (number, hit))
        return [found[identifier] for identifier in sorted(found)]

    def in_launch(self, words: Iterable[str]) -> list[Hit]:
        """One hit for each advisory that lists a host or an address the words of a server's launch, or its address, name. A word
        is read by its lines (a script of several lines), and without the tabs and line ends a client leaves out of an address."""
        found: dict[str, Hit] = {}
        words = list(words)
        texts = [line for word in words for line in (*_LINE_END.split(word), _LEFT_OUT.sub("", word))]
        for _line_number, hit in self.in_text(dict.fromkeys(texts), bare=False):
            found.setdefault(hit.advisory.id, hit)
        return list(found.values())

    def _best(self, members: Iterable[Member]) -> list[Hit]:
        if not self._index:
            return []
        found: dict[str, Member] = {}
        for member in members:
            for advisory_id in self._index.get(member, ()):
                found[advisory_id] = min(member, found.get(advisory_id, member), key=lambda one: self._rank(advisory_id, one))
        return [Hit(self._by_id[advisory_id], found[advisory_id]) for advisory_id in sorted(found)]


# --- reading ------------------------------------------------------------------------------------------------------------

def _line(value: object, limit: int, what: str, *, empty: bool = False) -> str:
    if empty and value == "":
        return ""
    if not isinstance(value, str) or len(value) > limit or not valid_line(value, limit):
        raise AdvisoryRefused(f"{what} is not one line of at most {limit} characters")
    return value


def _hash(value: object) -> Member:
    if not isinstance(value, str) or _HASH.fullmatch(value) is None:
        raise AdvisoryRefused("a package hash is not 64 lower-case hexadecimal characters")
    return Member(0, hash_key(value))


def _address(repo: object, folder_path: object, commit_id: object) -> Member:
    where, at = repository(repo), commit(commit_id)
    if where is None or at is None:
        raise AdvisoryRefused("an address is not a repository of github.com, gitlab.com or bitbucket.org at a full commit")
    return Member(1, address_key(where, folder(_line(folder_path, _TEXT_MAX, "a folder", empty=True)), at))


def _package(ecosystem: object, name: object, version: object) -> Member:
    if ecosystem not in ECOSYSTEMS:
        raise AdvisoryRefused("a package is of neither npm nor PyPI")
    return Member(2, package_key(str(ecosystem), _line(name, _TEXT_MAX, "a package name"),
                                 _line(version, _TEXT_MAX, "a version")))


def _indicator(kind: object, value: object, ecosystem: object = None) -> Member:
    """A host, an address or a package name. One that would report content many people publish is refused."""
    if kind == "name":
        if ecosystem not in ECOSYSTEMS:
            raise AdvisoryRefused("a package is of neither npm nor PyPI")
        return Member(5, name_key(str(ecosystem), _line(value, _TEXT_MAX, "a package name")))
    problem = indicators.host_problem(value) if kind == "host" else indicators.address_problem(value)
    if problem is not None:
        raise AdvisoryRefused(problem)
    return Member(3, f"host:{value}") if kind == "host" else Member(4, f"url:{value}")


def _flat_member(raw: object) -> Member | None:
    """A member as the pack writes it; None for one that is not `active`."""
    if not isinstance(raw, Mapping):
        raise AdvisoryRefused("a member is not an object")
    if raw.get("state", "active") != "active":
        return None
    kind = raw.get("kind")
    if kind == "hash":
        return _hash(raw.get("hash"))
    if kind == "address":
        return _address(raw.get("repo"), raw.get("folder"), raw.get("commit"))
    if kind == "package":
        return _package(raw.get("ecosystem"), raw.get("name"), raw.get("version"))
    if kind in ("host", "url", "name"):
        return _indicator(kind, raw.get(str(kind)), raw.get("ecosystem"))
    raise AdvisoryRefused("a member is of a kind this version does not know")


def _dispute(value: object) -> str | None:
    state = value.get("state") if isinstance(value, Mapping) else value
    return state if isinstance(state, str) and state in DISPUTE_WORDS else None


def _identifier(value: object, *, allow_test: bool) -> str:
    if not isinstance(value, str) or ID_RE.fullmatch(value) is None:
        raise AdvisoryRefused("an id is not an advisory's")
    if value.startswith(TEST_YEAR) and not allow_test:
        raise AdvisoryRefused("a test advisory belongs to no pack and no feed")
    return value


def _document(text: str | bytes, what: str) -> Mapping[str, Any]:
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):  # UnicodeDecodeError is a ValueError
        raise AdvisoryRefused(f"{what} is not JSON") from None
    if not isinstance(document, Mapping):
        raise AdvisoryRefused(f"{what} is not a JSON object")
    return document


def read_pack(text: str, *, allow_test: bool = False) -> Advisories:
    """The advisories of a pack: `{"schema": 1, "rules_version", "generated", "licence", "advisories": [{"id", "summary",
    "members", "dispute"}]}`. An empty list is valid. Raises `AdvisoryRefused` for anything else and, without `allow_test`
    (tests only), for a test advisory."""
    document = _document(text, "the pack")
    listed = document.get("advisories")
    if document.get("schema") != SCHEMA or document.get("licence") != "CC-BY-4.0" or not isinstance(listed, list):
        raise AdvisoryRefused("the pack is not one of schema 1")
    found: dict[str, Advisory] = {}
    for raw in listed:
        if not isinstance(raw, Mapping) or not isinstance(raw.get("members"), list):
            raise AdvisoryRefused("an advisory of the pack is not an object with members")
        identifier = _identifier(raw.get("id"), allow_test=allow_test)
        if identifier in found:
            raise AdvisoryRefused("the pack lists an advisory twice")
        members = frozenset(member for member in map(_flat_member, raw["members"]) if member is not None)
        found[identifier] = Advisory(identifier, _line(raw.get("summary"), SUMMARY_MAX, "a summary"), members,
                                     _dispute(raw.get("dispute")))
    return Advisories(found.values())


@functools.cache
def shipped() -> Advisories:
    """The pack this release ships."""
    return read_pack(ADVISORIES_JSON)


@dataclass(frozen=True, slots=True)
class FeedRecord:
    """One record of the feed. `advisory` is None when it is withdrawn, which only a timestamp says. `unread` counts the listed
    units of a kind this version does not know: the rest of the record is matched."""
    id: str
    advisory: Advisory | None
    unread: int = 0


def _unit(entry: object) -> tuple[list[Member], bool]:
    """The active members of one `affected` entry, and whether its kind is known."""
    if not isinstance(entry, Mapping) or not isinstance(entry.get("database_specific"), Mapping):
        raise AdvisoryRefused("a listed unit does not have the documented shape")
    facts = entry["database_specific"]
    kind, listed = facts.get("kind"), facts.get("members")
    if kind not in ("git", "package", "indicator"):
        return [], False
    if not isinstance(listed, list) or not all(isinstance(member, Mapping) for member in listed):
        raise AdvisoryRefused("a listed unit does not have the documented shape")
    members: list[Member] = []
    for member in listed:
        if member.get("state") != "active":
            continue
        if kind == "indicator":
            if member.get("kind") not in ("host", "url", "name"):
                return [], False
            members.append(_indicator(member["kind"], member.get("value"), member.get("ecosystem")))
            continue
        if member.get("package_sha256") is not None:
            members.append(_hash(member["package_sha256"]))
        if kind == "package":
            package = entry.get("package")
            if not isinstance(package, Mapping):
                raise AdvisoryRefused("a listed unit does not have the documented shape")
            members.append(_package(package.get("ecosystem"), package.get("name"), member.get("version")))
        elif facts.get("masked") is not True:  # a masked address is not shown: the hash still matches
            ranges = entry.get("ranges")
            repo = ranges[0].get("repo") if isinstance(ranges, list) and ranges and isinstance(ranges[0], Mapping) else None
            members.append(_address(repo, facts.get("folder"), member.get("commit")))
    return members, True


def read_record(content: bytes, *, expected: str | None = None, allow_test: bool = False) -> FeedRecord:
    """One record of the live feed, every field of it untrusted: at most `RECORD_MAX` bytes of JSON, the id `expected` when given,
    each value that is used of its type, bounded and without control characters. Raises `AdvisoryRefused` with a fixed text."""
    if len(content) > RECORD_MAX:
        raise AdvisoryRefused(f"the record is over {RECORD_MAX // 1024} KiB")
    document = _document(content, "the record")
    identifier = _identifier(document.get("id"), allow_test=allow_test)
    if expected is not None and identifier != expected:
        raise AdvisoryRefused("the record is another advisory's")
    facts = document.get("database_specific")
    facts = facts if isinstance(facts, Mapping) else {}
    if "test" in facts and facts["test"] is not False and not allow_test:
        raise AdvisoryRefused("a test advisory belongs to no pack and no feed")
    if timestamp(document.get("withdrawn")):
        return FeedRecord(identifier, None)
    units = document.get("affected")
    if not isinstance(units, list):
        raise AdvisoryRefused("the record lists no content")
    members: list[Member] = []
    unread = 0
    for entry in units:
        found, known = _unit(entry)
        members.extend(found)
        unread += not known
    summary = _line(document.get("summary"), SUMMARY_MAX, "a summary")
    return FeedRecord(identifier, Advisory(identifier, summary, frozenset(members), _dispute(facts.get("dispute"))), unread)


# --- the finding --------------------------------------------------------------------------------------------------------

def finding(hit: Hit, path: str, line: int | None = 1, *, name: str | None = None, files: str | None = None) -> Finding:
    """The `SW-ADV-001` finding of a hit. The fingerprint is of the rule, the path, the advisory and the member's key; `name`
    tells apart two servers of one configuration file that launch the same package. `files` (a key of `BY_FILES`) says which
    hash of a folder matched when it has two; the fingerprint does not hold it."""
    advisory, member = hit.advisory, hit.member
    what = f", {member.key.partition(':')[2]}" if member.by in TEXT_KINDS else ""
    evidence = (f"Advisory {advisory.id} states: {advisory.summary} It was matched by "
                f"{BY_FILES[files] if files is not None else BY_WORDS[member.by]}{what}."
                + DISPUTE_WORDS.get(advisory.dispute or "", ""))
    matched = f"{advisory.id}|{member.key}" + (f"|{name}" if name is not None else "")
    return Finding(RULE_ID, "critical", f"Matches advisory {advisory.id}", Location(path, line), bounded_evidence(evidence),
                   fingerprint(RULE_ID, path, matched), False)


__all__ = ["ADVISORIES_JSON", "Advisories", "Advisory", "AdvisoryRefused", "BY_ORDER", "FeedRecord", "HOSTS", "Hit", "ID_RE",
           "Member", "RECORD_MAX", "RULE_ID", "SCHEMA", "Subject", "TEXT_KINDS", "address_key", "canonical_version", "commit",
           "finding", "folder", "hash_key", "name_key", "package_key", "package_name", "read_pack", "read_record", "repository",
           "shipped", "timestamp"]
