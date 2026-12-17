"""The two `dependency` rules (engine 1.31.0 spec 5.8): a pinned or launched package with a known vulnerability (SW-DEP-001)
and a known malicious package (SW-DEP-002), judged from OSV records. `DependencySubject` holds the groups `evaluate_dependencies`
built: per dependency, the matched records grouped by alias closure (two records that share any id are one group). A group that
holds a `MAL-` id is one SW-DEP-002 finding, any other group one SW-DEP-001 finding at the most severe of its records' ratings
(spec 5.7). Each detector yields its findings worst first, then by path, line, normalised name and representative id, so the cap
of `run_rules` keeps the worst."""
from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from spellwarden_scan import osv
from spellwarden_scan.evidence import bounded_evidence, fingerprint
from spellwarden_scan.model import SEVERITY_RANK, Advisory, Dependency, Finding, Location
from spellwarden_scan.rules import Rule, make_rule
from spellwarden_scan.versions import version_key

TITLES = {
    "SW-DEP-001": "Dependency with a known vulnerability",
    "SW-DEP-002": "Known malicious package",
}
FIXES = {
    "SW-DEP-001": "Update the package to the fixed version the finding names, or remove it, and change the lock file through a "
                  "reviewed change.",
    "SW-DEP-002": "Remove the package, treat every machine that installed it as compromised, and rotate the credentials it "
                  "could reach.",
}
PREFIX_ORDER = ("GHSA-", "PYSEC-", "OSV-", "CVE-")
MAX_ALIASES = 20


@dataclass(frozen=True)
class Group:
    """One finding's worth: a dependency, the ids of its matched records grouped by alias closure, and what the records say.
    `records` are the matched records that were read (an id answered online whose record could not be fetched has none)."""
    dependency: Dependency
    ids: tuple[str, ...]
    records: tuple[osv.OsvRecord, ...]
    fixed: str | None

    @property
    def malicious(self) -> bool:
        return any(identifier.startswith("MAL-") for identifier in self.ids)

    @property
    def representative(self) -> str:
        """The smallest `MAL-` id of a malicious group; else the first id by the prefix order GHSA, PYSEC, OSV, CVE, then any,
        ties by string order (spec 5.8)."""
        if self.malicious:
            return min(identifier for identifier in self.ids if identifier.startswith("MAL-"))

        def rank(identifier: str) -> tuple[int, str]:
            order = next((index for index, prefix in enumerate(PREFIX_ORDER) if identifier.startswith(prefix)), len(PREFIX_ORDER))
            return order, identifier

        return min(self.ids, key=rank)

    def rating(self) -> tuple[str, str, str | None]:
        """`(severity, severity_source, cvss_vector)` (spec 5.7): the worst of the read records' ratings, critical whatever they
        say for a malicious group; with no record read (an id answered online whose record could not be fetched), medium
        `unread`, or critical `unread` for a malicious group."""
        if not self.records:
            return ("critical" if self.malicious else "medium"), "unread", None
        severity, source, vector = osv.worst([osv.rate(record, self.dependency) for record in self.records])
        return ("critical" if self.malicious else severity), source, vector


@dataclass(frozen=True)
class DependencySubject:
    """What the `dependency` rules see: the groups, and where the records came from (`osv.dev`, `offline` or `spellwarden`)."""
    groups: tuple[Group, ...]
    lookup: str


def _sort_key(group: Group, severity: str) -> tuple:
    dependency = group.dependency
    return (SEVERITY_RANK[severity], dependency.path, dependency.line or 0,
            osv.normalise(dependency.ecosystem, dependency.name), group.representative)


def _summary(group: Group) -> str | None:
    by_id = {record.id: record for record in group.records}
    first = by_id.get(group.representative)
    if first is not None and first.summary:
        return first.summary
    return next((record.summary for record in group.records if record.summary), None)


def _finding(rule_id: str, group: Group, lookup: str) -> Finding:
    dependency = group.dependency
    severity, source, vector = group.rating()
    representative = group.representative
    summary = _summary(group)
    version = dependency.version or "any version"
    head = f"{dependency.name} {version} ({dependency.ecosystem}): {representative}"
    if rule_id == "SW-DEP-002":
        evidence = f"{head} marks this package malicious"
    else:
        evidence = f"{head} {summary}" if summary else head
        evidence += f"; fixed in {group.fixed}" if group.fixed else "; no fixed version is known"
        if source == "unrated":
            evidence += "; severity not rated by the source"
        elif source == "unread":
            evidence += "; the record could not be read"
    by_id = {record.id: record for record in group.records}
    advisory = Advisory(
        id=representative, aliases=tuple(sorted(i for i in group.ids if i != representative))[:MAX_ALIASES],
        url=osv.RECORD_URL.format(representative), summary=summary, ecosystem=dependency.ecosystem, package=dependency.name,
        version=dependency.version, fixed=group.fixed, severity_source=source, cvss_vector=vector,
        modified=by_id[representative].modified if representative in by_id else None, lookup=lookup)
    return Finding(rule_id, severity, TITLES[rule_id], Location(dependency.path, dependency.line), bounded_evidence(evidence),
                   finding_fingerprint(rule_id, dependency, representative), rule_id == "SW-DEP-002", advisory=advisory)


def finding_fingerprint(rule_id: str, dependency: Dependency, representative: str) -> str:
    """The fingerprint of a SW-DEP finding (spec 5.8): rule, file, ecosystem, normalised name, version (`*` for none) and the
    representative id, and since review osv m4 the server's name for a launch, so two servers launching one package in one
    file are two findings with fingerprints of their own (a manifest's fingerprint is unchanged)."""
    matched = [dependency.ecosystem, osv.normalise(dependency.ecosystem, dependency.name), dependency.version or "*",
               representative]
    if dependency.server is not None:
        matched.append(dependency.server)
    return fingerprint(rule_id, dependency.path, json.dumps(matched))


def _detect(subject: DependencySubject, malicious: bool, rule_id: str) -> Iterator[Finding]:
    rows = [(group, _finding(rule_id, group, subject.lookup)) for group in subject.groups if group.malicious == malicious]
    rows.sort(key=lambda row: _sort_key(row[0], row[1].severity))
    for _group, finding in rows:
        yield finding


def _dep_001(subject: DependencySubject) -> Iterator[Finding]:
    return _detect(subject, False, "SW-DEP-001")


def _dep_002(subject: DependencySubject) -> Iterator[Finding]:
    return _detect(subject, True, "SW-DEP-002")


RULES: tuple[Rule, ...] = (
    make_rule("SW-DEP-001", TITLES["SW-DEP-001"], "high", "dependency", owasp=("ASI04", "MCP04"), nist=("SR-3",),
              atlas=("AML.T0010.001",), owasp_ast=("AST02",), detect=_dep_001, fix=FIXES["SW-DEP-001"]),
    make_rule("SW-DEP-002", TITLES["SW-DEP-002"], "critical", "dependency", owasp=("ASI04", "MCP04"), nist=("SI-3", "SR-3"),
              atlas=("AML.T0010.001", "AML.T0011.001"), owasp_ast=("AST01", "AST02"), detect=_dep_002, malicious=True,
              fix=FIXES["SW-DEP-002"]),
)


def groups_of(dependency: Dependency, ids: Sequence[str], records: Sequence[osv.OsvRecord],
              fixed: dict[str, str | None]) -> list[Group]:
    """The alias closure of the matched `ids` of one dependency: two ids are one group when a record links them (its `id` and
    `aliases`). `records` are the matched records that were read; `fixed` maps a record id to its fixed version for this
    dependency. A group's fixed version is the smallest of its records' (by version order)."""
    by_id = {record.id: record for record in records}
    parent: dict[str, str] = {}

    def find(identifier: str) -> str:
        while parent.setdefault(identifier, identifier) != identifier:
            parent[identifier] = parent[parent[identifier]]
            identifier = parent[identifier]
        return identifier

    for identifier in ids:
        find(identifier)
        for alias in by_id[identifier].aliases if identifier in by_id else ():
            parent[find(alias)] = find(identifier)
    members: dict[str, list[str]] = {}
    for identifier in parent:
        members.setdefault(find(identifier), []).append(identifier)
    groups = []
    for _root, every in sorted(members.items(), key=lambda pair: min(pair[1])):
        matched = [identifier for identifier in every if identifier in ids]
        if not matched:
            continue
        read = tuple(by_id[identifier] for identifier in sorted(matched) if identifier in by_id)
        candidates = [fixed[i] for i in matched if fixed.get(i)]
        keyed = [(version_key(dependency.ecosystem, value), value) for value in candidates]
        keyed = [(key, value) for key, value in keyed if key is not None]
        smallest = min(keyed, key=lambda pair: pair[0])[1] if keyed else None
        groups.append(Group(dependency, tuple(sorted(every)), read, smallest))
    return groups


__all__ = ["DependencySubject", "FIXES", "Group", "RULES", "TITLES", "finding_fingerprint", "groups_of"]
