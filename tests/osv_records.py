"""OSV records written for the tests of engine 1.31.0 (spec 10, D30): fictitious ids (`GHSA-sw00-...`, `PYSEC-2099-...`,
`MAL-2099-...`), fictitious package names (`sw-fixture-*`) and no text of any real advisory. `record(...)` gives the JSON bytes
of one record in the OSV schema's shape."""
from __future__ import annotations

import json


def record(identifier: str, package: str, *, ecosystem: str = "npm", ranges: list[dict] | None = None,
           versions: list[str] | None = None, aliases: list[str] | None = None, summary: str | None = None,
           database_severity: str | None = None, severity: list[dict] | None = None,
           affected_severity: list[dict] | None = None, withdrawn: bool = False, modified: str = "2099-01-01T00:00:00Z") -> bytes:
    affected: dict = {"package": {"ecosystem": ecosystem, "name": package}}
    if ranges is not None:
        affected["ranges"] = ranges
    if versions is not None:
        affected["versions"] = versions
    if affected_severity is not None:
        affected["severity"] = affected_severity
    document: dict = {"schema_version": "1.6.0", "id": identifier, "modified": modified, "affected": [affected]}
    if aliases is not None:
        document["aliases"] = aliases
    if summary is not None:
        document["summary"] = summary
    if database_severity is not None:
        document["database_specific"] = {"severity": database_severity}
    if severity is not None:
        document["severity"] = severity
    if withdrawn:
        document["withdrawn"] = "2099-02-01T00:00:00Z"
    return json.dumps(document).encode("utf-8")


def semver(*events: tuple[str, str]) -> dict:
    return {"type": "SEMVER", "events": [{kind: value} for kind, value in events]}


def ecosystem(*events: tuple[str, str]) -> dict:
    return {"type": "ECOSYSTEM", "events": [{kind: value} for kind, value in events]}


LEFT = record("GHSA-sw00-test-0001", "sw-fixture-left", ranges=[semver(("introduced", "1.0.0"), ("fixed", "1.2.1"))],
              aliases=["CVE-2099-0001"], summary="Fictitious flaw in sw-fixture-left", database_severity="HIGH")
EVIL = record("MAL-2099-0001", "sw-fixture-evil", ranges=[semver(("introduced", "0"))],
              summary="Malicious code in sw-fixture-evil (npm)")
