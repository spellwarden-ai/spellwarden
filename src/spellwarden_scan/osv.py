"""OSV records and the matcher (engine 1.31.0 spec 5.6, 5.7). Pure: bytes and dicts in, records and matches out.

`parse_record` reduces one OSV JSON record to `OsvRecord`: its id, `modified`, `withdrawn`, aliases, a summary cut to 200
characters, the top-level `severity` entries and `database_specific.severity`, and the `affected` entries of the `npm` and
`PyPI` packages with their `SEMVER` and `ECOSYSTEM` ranges, `versions` and severity. Nothing else of the record is kept. A record
id, an alias and a version string are third-party text: an id is kept only when it matches `ID_RE` (so it is safe in a URL and a
file name), and the outputs escape every string.

`affects` follows the evaluation of the OSV schema: a version is affected when it is listed in `versions`, or when a walk of a
range's events in version order leaves it affected (`introduced` turns it on, `fixed` off, a version above `last_affected` is
off, and it must be below every `limit`). `affects_every_version` is the question for a dependency without a version: does a
range of its package hold exactly one event, `introduced: "0"`. A withdrawn record never matches."""
from __future__ import annotations

import functools
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from spellwarden_scan.cvss import band, cvss3_base_score
from spellwarden_scan.model import SEVERITY_RANK, Dependency
from spellwarden_scan.versions import ECOSYSTEMS, version_key

ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
SUMMARY_MAX = 200
RANGE_TYPES = ("SEMVER", "ECOSYSTEM")
EVENT_KINDS = ("introduced", "fixed", "last_affected", "limit")
DATABASE_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
RECORD_URL = "https://osv.dev/vulnerability/{}"
_PEP503 = re.compile(r"[-_.]+")


class OsvRefused(ValueError):
    """`parse_record` was given something that is not one OSV record object with a usable string `id`."""


@dataclass(frozen=True, slots=True)
class OsvRange:
    type: str
    events: tuple[tuple[str, str], ...]  # (kind, version) in the record's order


@dataclass(frozen=True, slots=True)
class OsvAffected:
    ecosystem: str
    name: str
    ranges: tuple[OsvRange, ...]
    versions: tuple[str, ...]
    severity: tuple[tuple[str, str], ...]  # (type, score) of `affected[].severity`


@dataclass(frozen=True, slots=True)
class OsvRecord:
    id: str
    modified: str | None
    withdrawn: bool
    aliases: tuple[str, ...]
    summary: str | None
    severity: tuple[tuple[str, str], ...]  # (type, score) of the top-level `severity`
    database_severity: str | None
    affected: tuple[OsvAffected, ...]

    def to_dict(self) -> dict:
        """The form the offline database and the record cache store; `from_dict` reads it back."""
        return {"id": self.id, "modified": self.modified, "withdrawn": self.withdrawn, "aliases": list(self.aliases),
                "summary": self.summary, "severity": [list(entry) for entry in self.severity],
                "database_severity": self.database_severity,
                "affected": [{"ecosystem": a.ecosystem, "name": a.name,
                              "ranges": [{"type": r.type, "events": [list(event) for event in r.events]} for r in a.ranges],
                              "versions": list(a.versions), "severity": [list(entry) for entry in a.severity]}
                             for a in self.affected]}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OsvRecord:
        """The record `to_dict` wrote. Raises `OsvRefused` on anything else (a cache file that is not one)."""
        try:
            affected = tuple(
                OsvAffected(str(a["ecosystem"]), str(a["name"]),
                            tuple(OsvRange(str(r["type"]), tuple((str(k), str(v)) for k, v in r["events"])) for r in a["ranges"]),
                            tuple(str(v) for v in a["versions"]), tuple((str(t), str(s)) for t, s in a["severity"]))
                for a in data["affected"])
            record = cls(str(data["id"]), _text(data.get("modified")), bool(data["withdrawn"]),
                         tuple(str(alias) for alias in data["aliases"]), _text(data.get("summary")),
                         tuple((str(t), str(s)) for t, s in data["severity"]), _text(data.get("database_severity")), affected)
        except (KeyError, TypeError, ValueError, AttributeError):
            raise OsvRefused("not a stored OSV record") from None
        if ID_RE.fullmatch(record.id) is None:
            raise OsvRefused("not a stored OSV record")
        return record


@dataclass(frozen=True, slots=True)
class Match:
    """`affects`'s answer: the smallest `fixed` version above the dependency's version in a range that holds it, else None."""
    fixed: str | None


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _severity_entries(value: object) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list):
        return ()
    return tuple((entry["type"], entry["score"]) for entry in value
                 if isinstance(entry, dict) and isinstance(entry.get("type"), str) and isinstance(entry.get("score"), str))


def _ranges(value: object) -> tuple[OsvRange, ...]:
    found = []
    for entry in value if isinstance(value, list) else ():
        if not isinstance(entry, dict) or entry.get("type") not in RANGE_TYPES or not isinstance(entry.get("events"), list):
            continue
        events = []
        for event in entry["events"]:
            if isinstance(event, dict) and len(event) == 1:
                (kind, version), = event.items()
                if kind in EVENT_KINDS and isinstance(version, str):
                    events.append((kind, version))
        found.append(OsvRange(entry["type"], tuple(events)))
    return tuple(found)


def parse_record(content: bytes) -> OsvRecord:
    """The reduced record of one OSV JSON record. Raises `OsvRefused` when `content` is not UTF-8 JSON holding one object
    whose `id` matches `ID_RE`."""
    try:
        data = json.loads(content.decode("utf-8") if isinstance(content, (bytes, bytearray)) else content)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise OsvRefused("not JSON") from None
    if not isinstance(data, dict) or not isinstance(data.get("id"), str) or ID_RE.fullmatch(data["id"]) is None:
        raise OsvRefused("not an OSV record with an id")
    aliases = tuple(sorted({alias for alias in data.get("aliases") or () if isinstance(alias, str) and ID_RE.fullmatch(alias)
                            and alias != data["id"]})) if isinstance(data.get("aliases"), list) else ()
    summary = _text(data.get("summary"))
    database = data.get("database_specific")
    affected = []
    entries = data.get("affected")
    for entry in entries if isinstance(entries, list) else ():
        package = entry.get("package") if isinstance(entry, dict) else None
        if (not isinstance(package, dict) or package.get("ecosystem") not in ECOSYSTEMS
                or not isinstance(package.get("name"), str)):
            continue
        versions = entry.get("versions")
        affected.append(OsvAffected(package["ecosystem"], package["name"], _ranges(entry.get("ranges")),
                                    tuple(v for v in versions if isinstance(v, str)) if isinstance(versions, list) else (),
                                    _severity_entries(entry.get("severity"))))
    return OsvRecord(
        id=data["id"], modified=_text(data.get("modified")), withdrawn=isinstance(data.get("withdrawn"), str),
        aliases=aliases, summary=summary[:SUMMARY_MAX] if summary is not None else None,
        severity=_severity_entries(data.get("severity")),
        database_severity=_text(database.get("severity")) if isinstance(database, dict) else None,
        affected=tuple(affected))


def normalise(ecosystem: str, name: str) -> str:
    """The name OSV matches on: PyPI per PEP 503 (lower case, each run of `-`, `_` and `.` one `-`); npm as written."""
    return _PEP503.sub("-", name).lower() if ecosystem == "PyPI" else name


def _entries(record: OsvRecord, dependency: Dependency) -> list[OsvAffected]:
    wanted = normalise(dependency.ecosystem, dependency.name)
    return [entry for entry in record.affected
            if entry.ecosystem == dependency.ecosystem and normalise(entry.ecosystem, entry.name) == wanted]


def _in_range(ecosystem: str, key: Any, osv_range: OsvRange) -> bool | None:
    """Whether the version whose key is `key` is inside `osv_range` (the OSV schema's walk of the events in version order);
    None when an event's version does not parse, which makes the range unusable for this dependency."""
    events: list[tuple[Any, str]] = []
    affected = False
    limits: list[Any] = []
    for kind, value in osv_range.events:
        if kind == "introduced" and value == "0":
            affected = True  # below every version
            continue
        if kind == "limit" and value == "*":
            continue
        event_key = version_key(ecosystem, value)
        if event_key is None:
            return None
        if kind == "limit":
            limits.append(event_key)
        else:
            events.append((event_key, kind))
    for event_key, kind in sorted(events, key=lambda pair: pair[0]):
        if kind == "introduced" and event_key <= key:
            affected = True
        elif kind == "fixed" and event_key <= key:
            affected = False
        elif kind == "last_affected" and event_key < key:
            affected = False
    return affected and all(key < limit for limit in limits)


@functools.lru_cache(maxsize=4096)
def _version_keys(ecosystem: str, versions: tuple[str, ...]) -> frozenset:
    """The keys of a record entry's `versions[]` that parse, computed once per entry (the cache holds the tuple itself)."""
    keys = (version_key(ecosystem, text) for text in versions)
    return frozenset(key for key in keys if key is not None)


def affects(record: OsvRecord, dependency: Dependency) -> Match | None:
    """Whether `record` affects the exact version of `dependency` (spec 5.6), with the smallest `fixed` version above it in a
    range that holds it. None for a withdrawn record, a dependency without a version and a version the record does not cover.
    A version is in `versions` when its key equals the key of a listed version (review osv M4: PEP 440 equality on PyPI,
    SemVer precedence on npm), or when the strings are equal; a version that does not parse is matched by exact string against
    `versions` only, and has no fixed version."""
    if record.withdrawn or dependency.version is None:
        return None
    key = version_key(dependency.ecosystem, dependency.version)
    matched = False
    best: tuple[Any, str] | None = None
    for entry in _entries(record, dependency):
        listed = key is not None and key in _version_keys(dependency.ecosystem, entry.versions)
        if listed or dependency.version in entry.versions:
            matched = True  # review osv M4: `versions[]` by version equality (`2.0` is `2.0.0` on PyPI), the exact string too
        if key is None:
            continue
        for osv_range in entry.ranges:
            if not _in_range(dependency.ecosystem, key, osv_range):
                continue
            matched = True
            for kind, value in osv_range.events:
                fixed_key = version_key(dependency.ecosystem, value) if kind == "fixed" else None
                if fixed_key is not None and fixed_key > key and (best is None or fixed_key < best[0]):
                    best = (fixed_key, value)
    if not matched:
        return None
    return Match(best[1] if best is not None else None)


def unusable(record: OsvRecord, dependency: Dependency) -> bool:
    """Review osv m7: whether `record` holds a range of `dependency`'s package with an event whose version does not parse, so
    that the range cannot be evaluated for the dependency's version (which does parse). Such a record, when it did not match
    otherwise, is a record the lookup could not read: never a silent no."""
    if record.withdrawn or dependency.version is None or version_key(dependency.ecosystem, dependency.version) is None:
        return False
    return any(version_key(dependency.ecosystem, value) is None
               for entry in _entries(record, dependency) for osv_range in entry.ranges for kind, value in osv_range.events
               if not (kind == "introduced" and value == "0") and not (kind == "limit" and value == "*"))


def affects_every_version(record: OsvRecord, dependency: Dependency) -> bool:
    """Whether a range of `dependency`'s package in `record` holds exactly one event, `introduced: "0"`: every version, past and
    future, is affected. A record that lists `versions` only never answers yes, nor does a withdrawn one."""
    if record.withdrawn:
        return False
    return any(osv_range.events == (("introduced", "0"),) for entry in _entries(record, dependency) for osv_range in entry.ranges)


def rate(record: OsvRecord, dependency: Dependency) -> tuple[str, str, str | None]:
    """`(severity, severity_source, cvss_vector)` of one record for one dependency (spec 5.7, rules 1 to 3): the database
    severity (GitHub's `MODERATE` is medium), else the highest CVSS v3.x base score among the top-level entries and those of the
    dependency's `affected` entries, banded, else medium `unrated` (no severity, or only CVSS v2, CVSS v4 or Ubuntu entries)."""
    if record.database_severity is not None and record.database_severity.upper() in DATABASE_SEVERITY:
        return DATABASE_SEVERITY[record.database_severity.upper()], "database", None
    best: tuple[float, str] | None = None
    entries = [*record.severity, *(item for entry in _entries(record, dependency) for item in entry.severity)]
    for kind, vector in entries:
        if kind != "CVSS_V3":
            continue
        score = cvss3_base_score(vector)
        if score is not None and (best is None or score > best[0]):
            best = (score, vector)
    if best is not None:
        return band(best[0]), "cvss_v3", best[1]
    return "medium", "unrated", None


def worst(ratings: Sequence[tuple[str, str, str | None]]) -> tuple[str, str, str | None]:
    """The most severe of `ratings`, the first of equals."""
    return min(ratings, key=lambda rating: SEVERITY_RANK[rating[0]])


__all__ = ["DATABASE_SEVERITY", "ID_RE", "Match", "OsvAffected", "OsvRange", "OsvRecord", "OsvRefused", "RECORD_URL",
           "SUMMARY_MAX", "affects", "affects_every_version", "normalise", "parse_record", "rate", "unusable", "worst"]
