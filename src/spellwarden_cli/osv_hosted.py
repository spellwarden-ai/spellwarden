"""Spellwarden's own copy of the OSV database as a record source (engine 1.34.0 spec 12.2 E3), and what a connected run's policy
answer says about it. It reaches the network through the run's `ApiClient` only (this module imports no network module), with the
run's credential: `POST /v1/orgs/{slug}/ci/osv-records` with `{"schema": 1, "keys": [{"ecosystem", "name"}]}`, at most 2,000
keys a request. An answer over 4 MiB is `413 answer_too_large`: the batch is halved, down to one key, and a one-key answer that
is still too large is a shortfall. Every failure (the network, a status other than 200 and 413, an answer that does not validate,
an ecosystem the copy does not hold) is a shortfall the caller reports as the notice `osv_lookup_incomplete`: the remote tier of
the limits rule, never an error and never a reason for a different exit code. A key that was not looked up is left out of the
answer, so it is never counted as checked. Nothing is logged but counts."""
from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from spellwarden_scan import osv

from spellwarden_cli.api import ApiError

KEYS_MAX = 2000  # keys in one request (the server answers `400 invalid_request` above)
LOOKUPS = ("spellwarden", "off")


class _Client(Protocol):
    def post(self, path: str, body: dict, *, retry: bool = True) -> dict: ...


@dataclass(frozen=True)
class Revision:
    """What a `GET /ci/policy` answer says about the 1.34.0 revision of the contract. `capable` is the presence of the member
    `ci_policy.dependencies` (review M14, D86): a server without it is treated as 1.33.0 for the hosted lookup, the SW-DEP upload
    and the lock pins. `lookup` is `spellwarden` (the default) or `off`; `dependency_findings` is
    `ci_policy.dependency_findings`; `advisory_findings` (1.37.0) is `ci_policy.advisory_findings`, which a server that knows the
    rule SW-ADV-001 sends as true; `shown_severity` (2.0.0) is `ci_policy.shown_severity`: the service keeps the severity a
    finding shows beside the one it is judged by."""
    capable: bool = False
    lookup: str = "off"
    dependency_findings: bool = False
    advisory_findings: bool = False
    shown_severity: bool = False

    @property
    def hosted_lookup(self) -> bool:
        return self.capable and self.lookup == "spellwarden"


def revision_1_34(ci_policy: object) -> Revision:
    """The `Revision` of a policy answer's `ci_policy` member. A `lookup` that is neither `spellwarden` nor `off` is read as `off`
    (nothing is sent to a service whose answer is not understood); `dependency_findings`, `advisory_findings` and `shown_severity`
    are true only for the boolean true."""
    if not isinstance(ci_policy, Mapping):
        return Revision()
    advisory_findings = ci_policy.get("advisory_findings") is True
    shown_severity = ci_policy.get("shown_severity") is True
    dependencies = ci_policy.get("dependencies")
    if not isinstance(dependencies, Mapping):
        return Revision(advisory_findings=advisory_findings, shown_severity=shown_severity)
    lookup = dependencies.get("lookup")
    return Revision(True, lookup if lookup in LOOKUPS else "off", ci_policy.get("dependency_findings") is True,
                    advisory_findings, shown_severity)


class SpellwardenRecords:
    """`dependencies.RecordSource` over the service's `ci/osv-records` route. `sources` (ecosystem to as-of time) is what the
    answers' `database` members said, `refused` is empty, `shortfalls` holds one sentence for each kind of failure."""

    label = "Spellwarden's copy of the OSV database"
    lookup = "spellwarden"  # what the report calls it (1.36.0; 1.34.0 and 1.35.0 said `offline`)
    remote = True  # the names leave the machine: an ambiguous launch word (a possible secret) is never sent (r1:F2)
    unheld_code = "osv_lookup_incomplete"
    ages = False  # the age of the copy is the server's own notice

    def __init__(self, client: _Client, org: str, *, batch: int = KEYS_MAX) -> None:
        self._client = client
        self._path = f"/v1/orgs/{org}/ci/osv-records"
        self._batch = min(batch, KEYS_MAX)
        self.sources: dict[str, str] = {}
        self.refused: dict[str, int] = {}
        self.shortfalls: list[str] = []
        self.requests = 0

    def _fall_short(self, words: str) -> None:
        if words not in self.shortfalls:
            self.shortfalls.append(words)

    def records_many(self, keys: Collection[tuple[str, str]]) -> dict[tuple[str, str], list[osv.OsvRecord]]:
        """The records of each key the service answered (an empty list for a package with none), in key order. A key it could not
        answer is left out; why is in `shortfalls`."""
        wanted = sorted(set(keys))
        pending = [wanted[start:start + self._batch] for start in range(0, len(wanted), self._batch)]
        found: dict[tuple[str, str], list[osv.OsvRecord]] = {}
        while pending:
            chunk = pending.pop(0)
            self.requests += 1
            body = {"schema": 1, "keys": [{"ecosystem": ecosystem, "name": name} for ecosystem, name in chunk]}
            try:
                answer = self._client.post(self._path, body)
            except ApiError as error:
                if error.status == 413 and len(chunk) > 1:  # D83: halve the batch, down to one key
                    middle = len(chunk) // 2
                    pending[:0] = [chunk[:middle], chunk[middle:]]
                elif error.status == 413:
                    self._fall_short("the records of one package are over the 4 MiB the service answers")
                else:  # the network, a 4xx, a 5xx: no key of the rest is tried (the service is asked again by the next run)
                    self._fall_short(f"the service answered {error.code}" if error.status else "the service could not be reached")
                    break
                continue
            parsed = self._parse(chunk, answer)
            if parsed is None:
                self._fall_short("the service's answer was not in the documented shape")
                continue
            found.update(parsed)
        return dict(sorted(found.items()))

    def _parse(self, chunk: Sequence[tuple[str, str]], answer: Mapping) -> dict[tuple[str, str], list[osv.OsvRecord]] | None:
        database, records, not_held = answer.get("database"), answer.get("records"), answer.get("not_held")
        if not (isinstance(database, Mapping) and all(isinstance(k, str) and isinstance(v, str) for k, v in database.items())
                and isinstance(records, Mapping) and isinstance(not_held, list) and all(isinstance(e, str) for e in not_held)):
            return None
        asked = {f"{ecosystem}/{name}" for ecosystem, name in chunk}
        if any(key not in asked or not isinstance(rows, list) for key, rows in records.items()):
            return None
        parsed: dict[tuple[str, str], list[osv.OsvRecord]] = {}
        for ecosystem, name in chunk:
            if ecosystem in not_held or ecosystem not in database:
                continue
            try:
                parsed[(ecosystem, name)] = [osv.OsvRecord.from_dict(row) for row in records.get(f"{ecosystem}/{name}", ())]
            except (osv.OsvRefused, TypeError, AttributeError):
                return None
        self.sources.update({ecosystem: when for ecosystem, when in database.items() if ecosystem not in not_held})
        return parsed


__all__ = ["KEYS_MAX", "Revision", "SpellwardenRecords", "revision_1_34"]
