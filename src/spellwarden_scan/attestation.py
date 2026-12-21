"""Signed attestations, the part the engine shares with the hosted product (1.43.0): the in-toto statements of a scan and of a
registry admission, written in one place and checked by the same code that a verifier uses. Pure: it takes values and returns
values, it reads no file, no clock and no environment (the caller gives the time; `new_statement_id` draws from `secrets`).

A statement is `{"_type", "subject": [{"name", "digest": {"sha256"}}], "predicateType", "predicate"}`. There are three predicate
types. `scan/v1` says every item was read in full; `scan-incomplete/v1` says at least one item was not, or the run had an error
or exit code 2; `admission/v1` is the registry's. `scan_predicate_type` is the only function that chooses between the two scan
types, and `scan_statement` calls it, so a writer cannot put an incomplete result under `scan/v1`. A predicate holds counts and
rule ids only: never evidence, a finding's path or line, a fingerprint or a policy id. The payload of a signed statement is
`statement_bytes`, its RFC 8785 form."""
from __future__ import annotations

import base64
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from spellwarden_scan.jcs import jcs_canonicalize

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SCAN_PREDICATE_TYPE = "https://spellwarden.ai/attestations/scan/v1"
SCAN_INCOMPLETE_PREDICATE_TYPE = "https://spellwarden.ai/attestations/scan-incomplete/v1"
ADMISSION_PREDICATE_TYPE = "https://spellwarden.ai/attestations/admission/v1"
PREDICATE_TYPES = (SCAN_PREDICATE_TYPE, SCAN_INCOMPLETE_PREDICATE_TYPE, ADMISSION_PREDICATE_TYPE)
PAYLOAD_TYPE = "application/vnd.in-toto+json"
SCANNER_SOURCE = "https://github.com/spellwarden-ai/spellwarden"
ITEM_KINDS = ("skill", "upload", "plugin-dir", "plugin", "marketplace", "mcp-server", "mcp-command", "agent-card")
DIGEST_FORMS = ("spellwarden-package-v1", "spellwarden-package-links-v1", "file-sha256-v1", "spellwarden-git-identity-v1",
                "spellwarden-tools-v1", "spellwarden-server-v1", "spellwarden-command-v1", "spellwarden-card-v1")
RESULTS = ("clean", "findings", "incomplete")
SEVERITIES = ("critical", "high", "medium", "low")
SIGNERS = ("ci", "spellwarden")
RUN_PLACES = ("github", "gitlab", "other_ci", "local", "spellwarden")
NOTICE_CLASSES = ("remote", "output", "content")
ADMISSION_KINDS = ("skill", "mcp-server", "mcp-command", "plugin", "marketplace")
STATUS_REASONS = ("left_registry", "allow_ended", "content_replaced", "advisory_published", "organisation_deleted",
                  "key_revoked", "delisted")
INCOMPLETE_KEYS = ("code", "path", "limit", "class")
RUN_KEYS = ("where", "repository", "commit", "ref", "event", "run_url", "organisation", "catalog_entry")
# the caps of the limits register: an output cap shows how many it left out
SUBJECTS_MAX = 1000
RULES_MAX = REVIEWED_MAX = 50
NOTICES_MAX = 20
UNIDENTIFIED_MAX = 200
ERRORS_MAX = 50
NAME_MAX = 255
FUTURE_SECONDS = 24 * 3600  # a date more than this after the verifier's day is not a date a statement may carry

_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
_SHA = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"att_[a-z2-7]{26}")
_RULES_VERSION = re.compile(r"\d+(\.\d+)*")


class TooManySubjects(ValueError):
    """More identified items than one statement carries (`SUBJECTS_MAX`); `count` is how many there were."""

    def __init__(self, count: int) -> None:
        super().__init__(f"{count} subjects; one statement carries at most {SUBJECTS_MAX}")
        self.count = count


def no_counts() -> dict[str, int]:
    return dict.fromkeys(SEVERITIES, 0)


@dataclass(frozen=True)
class ItemFacts:
    """One identified item. `rules` and `accepted_rules` are `(rule_id, severity, count)`, `reviewed` is `(id, rule_id, severity,
    count)`, `notices` is `(code, class)`; the writer sorts them and applies the caps. `open_counts` is None only when no rule
    ran (`result` is `incomplete`). `incomplete` is `{"code", "path", "limit", "class"}` exactly when `result` is `incomplete`."""
    subject: str
    digest: str
    kind: str
    name: str
    digest_form: str
    result: str = "clean"
    identity: str | None = None
    commit: str | None = None
    open_counts: Mapping[str, int] | None = field(default_factory=no_counts)
    accepted_counts: Mapping[str, int] = field(default_factory=no_counts)
    rules: Sequence[tuple[str, str, int]] = ()
    accepted_rules: Sequence[tuple[str, str, int]] = ()
    reviewed_counts: Mapping[str, int] = field(default_factory=no_counts)
    reviewed: Sequence[tuple[str, str, str, int]] = ()
    incomplete: Mapping[str, str] | None = None
    notices: Sequence[tuple[str, str]] = ()
    tools: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class ScanFacts:
    """What a scan read and found. `run` and `settings` are the mappings of the predicate (the writer fills the keys of `RUN_KEYS`
    that are missing with None); `unidentified` is `(kind, path, reason)`; `errors` is `(code, path, class)`."""
    scanner_version: str
    rules_version: str
    signer: str
    scanned_at: str
    run: Mapping[str, Any]
    settings: Mapping[str, Any]
    exit_code: int | None
    items: Sequence[ItemFacts]
    statement_id: str | None = None
    unidentified: Sequence[tuple[str, str, str]] = ()
    outside_open: Mapping[str, int] = field(default_factory=no_counts)
    outside_accepted: Mapping[str, int] = field(default_factory=no_counts)
    errors: Sequence[tuple[str, str, str]] = ()
    notices_total: int = 0


@dataclass(frozen=True)
class AdmissionFacts:
    """A registry's admission of one subject. `organisation` is `{"id", "slug", "name"}`; `policy` is None for an allow entry,
    else `{"version", "sha256", "values"}`; `facts` holds what `admit` read (null members where they do not apply); `allow` is
    None or `{"until": "YYYY-MM-DD"}`."""
    subject: str
    digest: str
    statement_id: str
    organisation: Mapping[str, str]
    registry_name: str
    subject_kind: str
    basis: str
    policy: Mapping[str, Any] | None
    facts: Mapping[str, Any]
    allow: Mapping[str, str] | None
    admitted_at: str
    issued_at: str
    valid_until: str


# --- writers -----------------------------------------------------------------------------------------------------------------

def scan_predicate_type(predicate: Mapping[str, Any]) -> str:
    """`scan/v1` when every item was read in full, `errors` is empty and `exit_code` is not 2; else `scan-incomplete/v1`. The one
    place that chooses."""
    unread = any(item.get("result") == "incomplete" for item in predicate["items"])
    if unread or predicate["errors"] or predicate["errors_left_out"] or predicate["exit_code"] == 2:
        return SCAN_INCOMPLETE_PREDICATE_TYPE
    return SCAN_PREDICATE_TYPE


def _counts(counts: Mapping[str, int] | None) -> dict[str, int] | None:
    return None if counts is None else {severity: counts[severity] for severity in SEVERITIES}


def _capped(rows: Sequence, most: int, key: Callable) -> tuple[list, int]:
    ordered = sorted(rows, key=key)
    return ordered[:most], max(0, len(ordered) - most)


def _by_severity(row: tuple) -> tuple[int, str]:
    return SEVERITIES.index(row[-2]), row[0]


def _item(item: ItemFacts) -> dict[str, Any]:
    rules, rules_left = _capped(item.rules, RULES_MAX, _by_severity)
    accepted, accepted_left = _capped(item.accepted_rules, RULES_MAX, _by_severity)
    reviewed, reviewed_left = _capped(item.reviewed, REVIEWED_MAX, lambda row: (row[0], row[2]))
    notices, notices_left = _capped(item.notices, NOTICES_MAX, lambda row: (row[1] != "content", row[0], row[1]))
    return {
        "subject": item.subject, "kind": item.kind, "name": item.name[:NAME_MAX], "digest_form": item.digest_form,
        "identity": item.identity, "commit": item.commit, "result": item.result,
        "open_counts": _counts(item.open_counts), "accepted_counts": _counts(item.accepted_counts),
        "rules": [{"rule_id": rule, "severity": severity, "count": count} for rule, severity, count in rules],
        "rules_left_out": rules_left,
        "accepted_rules": [{"rule_id": rule, "severity": severity, "count": count} for rule, severity, count in accepted],
        "accepted_rules_left_out": accepted_left,
        "reviewed_counts": _counts(item.reviewed_counts),
        "reviewed": [{"id": ident, "rule_id": rule, "severity": severity, "count": count}
                     for ident, rule, severity, count in reviewed],
        "reviewed_left_out": reviewed_left,
        "incomplete": None if item.incomplete is None else {key: item.incomplete[key] for key in INCOMPLETE_KEYS},
        "notices": [{"code": code, "class": cls} for code, cls in notices], "notices_left_out": notices_left,
        "tools": None if item.tools is None else dict(item.tools),
    }


def _scan_predicate(facts: ScanFacts) -> dict[str, Any]:
    unidentified, unidentified_left = _capped(facts.unidentified, UNIDENTIFIED_MAX, lambda row: row)
    errors, errors_left = _capped(facts.errors, ERRORS_MAX, lambda row: (row[1], row[0], row[2]))
    return {
        "schema": 1,
        "scanner": {"name": "spellwarden", "version": facts.scanner_version, "rules_version": facts.rules_version,
                    "source": SCANNER_SOURCE},
        "signer": facts.signer, "statement_id": facts.statement_id, "scanned_at": facts.scanned_at,
        "run": {key: facts.run.get(key) for key in RUN_KEYS}, "settings": dict(facts.settings), "exit_code": facts.exit_code,
        "items": [_item(item) for item in sorted(facts.items, key=lambda item: item.subject)],
        "unidentified": [{"kind": kind, "path": path, "reason": reason} for kind, path, reason in unidentified],
        "unidentified_left_out": unidentified_left,
        "outside_items": {"open_counts": _counts(facts.outside_open), "accepted_counts": _counts(facts.outside_accepted)},
        "errors": [{"code": code, "path": path, "class": cls} for code, path, cls in errors], "errors_left_out": errors_left,
        "notices_total": facts.notices_total,
    }


def _statement(subjects: Sequence[tuple[str, str]], predicate_type: str, predicate: dict[str, Any]) -> dict[str, Any]:
    names = [name for name, _digest in subjects]
    if len(set(names)) != len(names):
        raise ValueError("two subjects have one name")
    if len(subjects) > SUBJECTS_MAX:
        raise TooManySubjects(len(subjects))
    statement = {"_type": STATEMENT_TYPE,
                 "subject": [{"name": name, "digest": {"sha256": digest}} for name, digest in sorted(subjects)],
                 "predicateType": predicate_type, "predicate": predicate}
    problems = check_statement(statement)
    if problems:  # a writer never emits what a verifier refuses
        raise ValueError(f"the statement is not valid: {problems[0]}")
    return statement


def scan_statement(facts: ScanFacts) -> dict[str, Any]:
    """The in-toto statement of a scan: one subject per item, sorted by name, under the predicate type `scan_predicate_type`
    picks. Raises `TooManySubjects` past `SUBJECTS_MAX` and `ValueError` for two items of one name or a statement that
    `check_statement` refuses."""
    predicate = _scan_predicate(facts)
    return _statement([(item.subject, item.digest) for item in facts.items], scan_predicate_type(predicate), predicate)


def admission_statement(facts: AdmissionFacts) -> dict[str, Any]:
    """The in-toto statement of a registry admission: one subject, the admission predicate."""
    predicate = {
        "schema": 1, "statement_id": facts.statement_id,
        "registry": {"organisation": dict(facts.organisation), "name": facts.registry_name},
        "subject_kind": facts.subject_kind, "decision": "admitted", "basis": facts.basis,
        "policy": None if facts.policy is None else dict(facts.policy), "facts": dict(facts.facts),
        "allow": None if facts.allow is None else dict(facts.allow),
        "admitted_at": facts.admitted_at, "issued_at": facts.issued_at, "valid_until": facts.valid_until,
    }
    return _statement([(facts.subject, facts.digest)], ADMISSION_PREDICATE_TYPE, predicate)


def new_statement_id() -> str:
    """`att_` and 26 lowercase base32 characters of 128 random bits: the key of a statement's status."""
    return "att_" + base64.b32encode(secrets.token_bytes(16)).decode("ascii").lower().rstrip("=")


def _no_floats(value: Any) -> None:
    if isinstance(value, float):
        raise ValueError("a statement holds no floating point number")
    if isinstance(value, Mapping):
        for member in value.values():
            _no_floats(member)
    elif isinstance(value, (list, tuple)):
        for member in value:
            _no_floats(member)


def statement_bytes(statement: Mapping[str, Any]) -> bytes:
    """The payload to sign: the RFC 8785 form of `statement`. Refuses a float, a duplicate subject name and (through
    `jcs_canonicalize`) an integer past 2**53."""
    _no_floats(statement)
    names = [subject["name"] for subject in statement["subject"]]
    if len(set(names)) != len(names):
        raise ValueError("two subjects have one name")
    return jcs_canonicalize(statement)


def pae(payload_type: str, payload: bytes) -> bytes:
    """The DSSE pre-authentication encoding: `DSSEv1 <len type> <type> <len payload> <payload>`, lengths in bytes as decimal."""
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def parse_time(text: Any) -> datetime | None:
    """A time of the form `YYYY-MM-DDTHH:MM:SSZ` as an aware UTC datetime, else None."""
    if not isinstance(text, str) or _TIME.fullmatch(text) is None:
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def rules_version_key(version: Any) -> tuple[int, ...] | None:
    """`2026.12.9` as `(2026, 12, 9)`, which compares part by part as integers; None for anything that is not dotted integers."""
    if not isinstance(version, str) or _RULES_VERSION.fullmatch(version) is None:
        return None
    return tuple(int(part) for part in version.split("."))


# --- the schema rules in code ------------------------------------------------------------------------------------------------

Check = Callable[[Any, str, list[str]], None]


def _bad(problems: list[str], pointer: str) -> None:
    problems.append(f"invalid_predicate {pointer or '/'}")


def _kind(test: Callable[[Any], bool]) -> Check:
    def check(value: Any, pointer: str, problems: list[str]) -> None:
        if not test(value):
            _bad(problems, pointer)
    return check


def _isint(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**53


STR = _kind(lambda value: isinstance(value, str))
INT = _kind(_isint)
BOOL = _kind(lambda value: isinstance(value, bool))
NULL = _kind(lambda value: value is None)
SHA = _kind(lambda value: isinstance(value, str) and _SHA.fullmatch(value) is not None)
TIME = _kind(lambda value: parse_time(value) is not None)
DAY = _kind(lambda value: isinstance(value, str) and _DAY.fullmatch(value) is not None)
STATEMENT_ID = _kind(lambda value: isinstance(value, str) and _ID.fullmatch(value) is not None)
ANY_OBJECT = _kind(lambda value: isinstance(value, dict))
ONE = _kind(lambda value: value == 1 and not isinstance(value, bool))


def _enum(*allowed: str) -> Check:
    return _kind(lambda value: isinstance(value, str) and value in allowed)


def _either(*checks: Check) -> Check:
    def check(value: Any, pointer: str, problems: list[str]) -> None:
        for option in checks:
            attempt: list[str] = []
            option(value, pointer, attempt)
            if not attempt:
                return
        _bad(problems, pointer)
    return check


def _nullable(check: Check) -> Check:
    return _either(NULL, check)


def _list(check: Check, most: int | None = None) -> Check:
    def run(value: Any, pointer: str, problems: list[str]) -> None:
        if not isinstance(value, list) or (most is not None and len(value) > most):
            _bad(problems, pointer)
            return
        for index, member in enumerate(value):
            check(member, f"{pointer}/{index}", problems)
    return run


def _object(**members: Check) -> Check:
    """An object that has every named member and may have others (a field added later keeps `v1`)."""
    def check(value: Any, pointer: str, problems: list[str]) -> None:
        if not isinstance(value, dict):
            _bad(problems, pointer)
            return
        for name, member in members.items():
            if name not in value:
                _bad(problems, f"{pointer}/{name}")
            else:
                member(value[name], f"{pointer}/{name}", problems)
    return check


def _string_map(check: Check) -> Check:
    def run(value: Any, pointer: str, problems: list[str]) -> None:
        if not isinstance(value, dict):
            _bad(problems, pointer)
            return
        for name, member in value.items():
            check(member, f"{pointer}/{name}", problems)
    return run


COUNTS = _object(**dict.fromkeys(SEVERITIES, INT))
_RULE = _object(rule_id=STR, severity=_enum(*SEVERITIES), count=INT)
_REVIEWED = _object(id=STR, rule_id=STR, severity=_enum(*SEVERITIES), count=INT)
_ITEM = _object(
    subject=STR, kind=_enum(*ITEM_KINDS), name=STR, digest_form=_enum(*DIGEST_FORMS), identity=_nullable(STR),
    commit=_nullable(STR), result=_enum(*RESULTS), open_counts=_nullable(COUNTS), accepted_counts=COUNTS,
    rules=_list(_RULE, RULES_MAX), rules_left_out=INT, accepted_rules=_list(_RULE, RULES_MAX), accepted_rules_left_out=INT,
    reviewed_counts=COUNTS, reviewed=_list(_REVIEWED, REVIEWED_MAX), reviewed_left_out=INT,
    incomplete=_nullable(_object(code=STR, path=STR, limit=STR, **{"class": STR})),
    notices=_list(_object(code=STR, **{"class": _enum(*NOTICE_CLASSES)}), NOTICES_MAX), notices_left_out=INT,
    tools=_nullable(ANY_OBJECT),
)
_LOOKUP = _nullable(_object(source=STR, complete=BOOL))
_SCAN_PREDICATE = _object(
    schema=ONE,
    scanner=_object(name=STR, version=STR, rules_version=STR, source=STR),
    signer=_enum(*SIGNERS), statement_id=_nullable(STATEMENT_ID), scanned_at=TIME,
    run=_object(where=_enum(*RUN_PLACES), repository=_nullable(STR), commit=_nullable(STR), ref=_nullable(STR),
                event=_nullable(STR), run_url=_nullable(STR), organisation=_nullable(ANY_OBJECT),
                catalog_entry=_nullable(ANY_OBJECT)),
    settings=_object(fail_on=_nullable(STR), preset=_nullable(STR), probe=BOOL, baseline=BOOL, reviewed=BOOL,
                     lookups=_object(dependencies=_nullable(_object(source=STR, database=_nullable(_string_map(STR)),
                                                                    complete=BOOL)),
                                     advisories=_LOOKUP),
                     policy=_object(source=STR, pack_id=_nullable(STR), pack_version=_nullable(STR), pack_sha256=_nullable(STR),
                                    org_rule_ids=_list(STR), org_rule_count=INT)),
    exit_code=_nullable(_kind(lambda value: _isint(value) and value <= 3)),
    items=_list(_ITEM, SUBJECTS_MAX), unidentified=_list(_object(kind=STR, path=STR, reason=STR), UNIDENTIFIED_MAX),
    unidentified_left_out=INT, outside_items=_object(open_counts=COUNTS, accepted_counts=COUNTS),
    errors=_list(_object(code=STR, path=STR, **{"class": STR}), ERRORS_MAX), errors_left_out=INT, notices_total=INT,
)
_ADMISSION_PREDICATE = _object(
    schema=ONE, statement_id=STATEMENT_ID,
    registry=_object(organisation=_object(id=STR, slug=STR, name=STR), name=STR),
    subject_kind=_enum(*ADMISSION_KINDS), decision=_enum("admitted"), basis=_enum("policy", "allow_entry"),
    policy=_nullable(_object(version=_nullable(INT), sha256=_nullable(STR), values=_nullable(ANY_OBJECT))),
    facts=ANY_OBJECT, allow=_nullable(_object(until=DAY)), admitted_at=TIME, issued_at=TIME, valid_until=TIME,
)


def _scan_problems(value: Mapping[str, Any], predicate_type: str, names: Sequence[str]) -> list[str]:
    predicate = value["predicate"]
    problems: list[str] = []
    _SCAN_PREDICATE(predicate, "/predicate", problems)
    if problems:
        return problems
    if (predicate["signer"] == "ci") != (predicate["statement_id"] is None):
        problems.append("invalid_predicate /predicate/statement_id")
    seen: set[str] = set()
    for index, item in enumerate(predicate["items"]):
        where = f"/predicate/items/{index}"
        if item["subject"] not in names:
            problems.append(f"subject_mismatch {where}/subject")
        if item["subject"] in seen:
            problems.append(f"invalid_predicate {where}/subject")
        seen.add(item["subject"])
        unread = item["result"] == "incomplete"
        if unread != (item["incomplete"] is not None) or (item["open_counts"] is None and not unread):
            problems.append(f"invalid_predicate {where}/result")
        shown = [item["open_counts"] or {}, item["accepted_counts"], item["reviewed_counts"]]
        if item["result"] == "clean" and any(counts.get(severity) for counts in shown for severity in SEVERITIES):
            problems.append(f"invalid_predicate {where}/result")  # `clean` hides no finding of any kind
    if scan_predicate_type(predicate) != predicate_type:
        problems.append("invalid_predicate /predicateType")  # a type that contradicts the content
    return problems


def check_statement(value: Any) -> list[str]:
    """The reasons a statement is not one a verifier accepts, each `<reason code> <JSON pointer>` (empty when it is valid):
    `malformed` (not an in-toto statement of subjects with a SHA-256 digest), `unknown_predicate` (a predicate type or major
    version this module does not know), `invalid_predicate` (the predicate does not follow its schema, or its type contradicts its
    content), `subject_mismatch` (an item names a subject the statement lacks). The same rules as the published JSON Schemas, in
    code, and the rules that a schema cannot say."""
    if not isinstance(value, dict) or value.get("_type") != STATEMENT_TYPE:
        return ["malformed /_type"]
    subjects = value.get("subject")
    if (not isinstance(subjects, list) or not subjects or any(
            not isinstance(subject, dict) or not isinstance(subject.get("name"), str)
            or not isinstance(subject.get("digest"), dict) or _SHA.fullmatch(str(subject["digest"].get("sha256"))) is None
            for subject in subjects)):
        return ["malformed /subject"]
    predicate_type = value.get("predicateType")
    if predicate_type not in PREDICATE_TYPES:
        return ["unknown_predicate /predicateType"]
    if not isinstance(value.get("predicate"), dict):
        return ["invalid_predicate /predicate"]
    names = [subject["name"] for subject in subjects]
    if len(set(names)) != len(names):
        return ["invalid_predicate /subject"]
    if predicate_type == ADMISSION_PREDICATE_TYPE:
        problems: list[str] = []
        _ADMISSION_PREDICATE(value["predicate"], "/predicate", problems)
        return problems or ([] if len(names) == 1 else ["invalid_predicate /subject"])
    return _scan_problems(value, predicate_type, names)
