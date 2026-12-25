"""Policy packs (Phase C spec 5.3, 5.4): the enforcement rules, the
Spellwarden baseline pack, and the pack document with its validator and
canonical form: schema 1, and schema 2 (1.47.0) for a pack with a delegation
policy (`packs.delegation`). Pure: the baseline is parsed from the string
constant `BASELINE_JSON`, which a test keeps byte-equal to
`packs/baseline.json` (the copy for readers), because the engine opens no
file."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache

from spellwarden_scan.orgrules import (
    PATTERN_KEYS, PATTERN_PREDICATES, PROBE_PREDICATES, SPEC_KEYS, OrgRuleError, validate_org_rule,
)
from spellwarden_scan.packs.delegation import (
    IDENTITY_KINDS, REPO_IDENTITY_RE, ChainResult, DelegationPolicy, PolicyAgent, delegation_chain, validate_delegation,
)
from spellwarden_scan.packs.enforcement import ENFORCEMENT_IDS, ENFORCEMENT_RULES, TARGET_IDS, EnforcementRule
from spellwarden_scan.packs.errors import PACK_ERROR_CODES, PackError
from spellwarden_scan.text import utf8, valid_block, valid_line
from spellwarden_scan.version import RULES_VERSION, __version__

# 1.47.0: the enforcement rules a schema 1 document lists, all of them and no other. A document without a delegation policy is of
# schema 1, and a published one is never read differently, so this list does not grow with `ENFORCEMENT_IDS`.
SCHEMA1_IDS: tuple[str, ...] = ENFORCEMENT_IDS[:8]
# The rules a schema 2 document lists: those and the five on agent-to-agent calls. It does not grow either.
_SCHEMA2_IDS: tuple[str, ...] = ENFORCEMENT_IDS[:13]
MAX_ORG_RULES = 200
MAX_NAME = 80
MAX_DESCRIPTION = 500
# The canonical document is stored as one DynamoDB attribute by the hosted product (spec 6.2); 200 pattern rules at
# their largest ASCII sizes stay below it (claim E6), but host lists of 50 names of 253 characters pass it from about
# 23 rules, so the byte bound, not the count, is what limits a pack whose rules are long.
MAX_DOCUMENT_BYTES = 300_000
_DOCUMENT_KEYS = frozenset({"schema", "pack", "engine", "rules", "org_rules"})
_SCHEMA2_KEYS = _DOCUMENT_KEYS | {"delegation"}
_PACK_KEYS = frozenset({"id", "name", "version", "description"})
_ENGINE_KEYS = frozenset({"version", "rules_version"})
_RULE_KEYS = frozenset({"id", "enabled"})
_PACK_ID = re.compile(r"baseline|[0-9a-f]{32}")
_VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,4}")

BASELINE_JSON = """{
  "schema": 1,
  "pack": {
    "id": "baseline",
    "name": "Spellwarden Baseline for Agents",
    "version": "1.0",
    "description": "The eight Spellwarden baseline enforcement rules, mapped to OWASP and NIST."
  },
  "engine": {
    "version": "1.2.0",
    "rules_version": "2026.12.26"
  },
  "rules": [
    {
      "id": "SW-HK-001",
      "enabled": true
    },
    {
      "id": "SW-HK-002",
      "enabled": true
    },
    {
      "id": "SW-GW-003",
      "enabled": true
    },
    {
      "id": "SW-GW-004",
      "enabled": true
    },
    {
      "id": "SW-EG-005",
      "enabled": true
    },
    {
      "id": "SW-GW-006",
      "enabled": true
    },
    {
      "id": "SW-RG-007",
      "enabled": true
    },
    {
      "id": "SW-OB-008",
      "enabled": true
    }
  ],
  "org_rules": []
}
"""


@dataclass(frozen=True, slots=True)
class PackDocument:
    pack_id: str
    name: str
    version: str
    description: str
    engine_version: str
    rules_version: str
    rules: tuple[tuple[str, bool], ...]
    org_rules: tuple[dict, ...]
    schema: int = 1
    delegation: DelegationPolicy | None = None  # 1.47.0: the policy of a schema 2 document, None for schema 1

    def enabled(self) -> tuple[str, ...]:
        """The enabled enforcement rule ids, in id order."""
        return tuple(rule_id for rule_id, on in self.rules if on)

    def to_dict(self) -> dict:
        """The JSON object of the document (spec 5.4), with the member `delegation` when it has a policy (a fresh copy every
        call)."""
        doc = {
            "schema": self.schema,
            "pack": {"id": self.pack_id, "name": self.name, "version": self.version, "description": self.description},
            "engine": {"version": self.engine_version, "rules_version": self.rules_version},
            "rules": [{"id": rule_id, "enabled": on} for rule_id, on in self.rules],
            "org_rules": [_copy(spec) for spec in self.org_rules],
        }
        if self.delegation is not None:
            doc["delegation"] = self.delegation.to_dict()
        return doc


# O3 spec 5.3, P17: the engine version that introduced each name an org rule can use. Every name of 1.1.0 is "1.1.0";
# 1.2.0 adds none, so every spec that validates today answers "1.1.0". A later engine that adds a predicate adds its row.
_DETECTION_KEYS = ("kind", "predicate", "values")
PREDICATE_SINCE: Mapping[str, str] = {
    name: "1.1.0"
    for name in (*SPEC_KEYS, *PATTERN_KEYS, *_DETECTION_KEYS, *PROBE_PREDICATES, *PATTERN_PREDICATES)
}
_VERSION_DEFAULT = "1.1.0"
# Zuplo export spec 4.1, P22: the oldest engine whose `validate_pack` accepts each org rule target. The hosted backend
# strips a target from the org rules it serves to a scanner older than its row (a target means nothing to a scan).
TARGET_SINCE: Mapping[str, str] = {"claude-code-hooks": "1.1.0", "kong": "1.1.0", "zuplo": "1.6.0"}
# The oldest engine that reads a document of schema 2. An older one refuses it whole, so it is served the pack without its
# delegation policy, as schema 1.
DELEGATION_SINCE: str = "1.47.0"


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def org_rule_min_version(spec: Mapping) -> str:
    """The oldest engine version that compiles the rule: the maximum of `PREDICATE_SINCE` over the keys of the spec,
    the keys of its detection and its predicate. A name the table does not know counts as 1.1.0 (a spec the validator
    refuses never reaches a scanner)."""
    names: set[str] = set(spec) if isinstance(spec, Mapping) else set()
    detection = spec.get("detection") if isinstance(spec, Mapping) else None
    if isinstance(detection, Mapping):
        names |= {key for key in detection if isinstance(key, str)}
        if isinstance(detection.get("predicate"), str):
            names.add(detection["predicate"])
    versions = [PREDICATE_SINCE.get(name, _VERSION_DEFAULT) for name in names if isinstance(name, str)]
    return max(versions, key=_version_key, default=_VERSION_DEFAULT)


def _copy(value: object):
    """A deep copy that is plain JSON (dicts, lists, strings, numbers, booleans, null)."""
    return json.loads(json.dumps(value, ensure_ascii=False))


def _pack_block(value: object) -> dict:
    if not isinstance(value, dict) or set(value) != _PACK_KEYS:
        raise PackError("bad_pack", "The pack block is an object with exactly the keys id, name, version and description.")
    if not isinstance(value["id"], str) or _PACK_ID.fullmatch(value["id"]) is None:
        raise PackError("bad_pack", "The pack id is baseline or 32 lowercase hexadecimal characters.")
    if not valid_line(value["name"], MAX_NAME):
        raise PackError("bad_pack", "The pack name is 1 to 80 characters on one line, without control or format characters.")
    if not isinstance(value["version"], str) or _VERSION.fullmatch(value["version"]) is None:
        raise PackError("bad_pack", "The pack version is two numbers joined by a dot, such as 1.0.")
    description = value["description"]
    if not isinstance(description, str) or (description != "" and not valid_block(description, MAX_DESCRIPTION)):
        raise PackError("bad_pack", "The pack description is empty or at most 500 characters, without control or format "
                                    "characters other than line breaks.")
    return value


def _rules(value: object, schema: int) -> tuple[tuple[str, bool], ...]:
    ids, count = (SCHEMA1_IDS, "eight") if schema == 1 else (_SCHEMA2_IDS, "thirteen")
    message = f"The rules list holds each of the {count} enforcement rules once, in id order, with a true or false enabled value."
    if not isinstance(value, list) or len(value) != len(ids):
        raise PackError("bad_rules", message)
    rules = []
    for expected, item in zip(ids, value, strict=True):
        if not isinstance(item, dict) or set(item) != _RULE_KEYS or item["id"] != expected or type(item["enabled"]) is not bool:
            raise PackError("bad_rules", message)
        rules.append((expected, item["enabled"]))
    return tuple(rules)


def _org_rules(value: object) -> tuple[dict, ...]:
    if not isinstance(value, list):
        raise PackError("bad_schema", "The org_rules value is a list of org rule specs.")
    if len(value) > MAX_ORG_RULES:
        raise PackError("too_many_org_rules", "A pack holds at most 200 org rules.")
    previous = ""
    for position, spec in enumerate(value, start=1):
        label = spec["id"] if isinstance(spec, dict) and isinstance(spec.get("id"), str) else f"number {position}"
        try:
            validate_org_rule(spec)
        except OrgRuleError as exc:
            raise PackError("bad_org_rule", f"Org rule {label}: {exc.message}", rule_id=label, rule_error=exc.code) from None
        if spec["id"] <= previous:
            raise PackError("bad_org_rule", f"Org rule {label}: org rules have distinct ids, in id order.", rule_id=label)
        previous = spec["id"]
    return tuple(_copy(spec) for spec in value)


def _schema(doc: object) -> int:
    """The schema of a document that is an object with exactly the keys of that schema."""
    message = "A pack document is an object with exactly the keys schema, pack, engine, rules and org_rules."
    if not isinstance(doc, dict) or "schema" not in doc:
        raise PackError("bad_schema", message)
    schema = doc["schema"]
    if type(schema) is not int or schema not in (1, 2):
        raise PackError("bad_schema", "This engine reads pack documents of schema 1 and 2.")
    if schema == 1:
        if set(doc) != _DOCUMENT_KEYS:
            raise PackError("bad_schema", message)
    elif "delegation" not in doc:
        raise PackError("bad_delegation", "A pack document of schema 2 has a delegation block.")
    elif set(doc) != _SCHEMA2_KEYS:
        raise PackError("bad_schema", "A pack document of schema 2 is an object with exactly the keys schema, pack, engine, "
                                      "rules, org_rules and delegation.")
    return schema


def validate_pack(doc: object) -> PackDocument:
    """Spec 5.4: the checks of `schemas/pack.schema.json` and the ones a schema cannot state (the text rules, the org
    rule specs through `validate_org_rule`, the delegation policy through `validate_delegation`, id order, the size bound).
    Raises PackError."""
    schema = _schema(doc)
    engine = doc["engine"]
    if not isinstance(engine, dict) or set(engine) != _ENGINE_KEYS or not all(isinstance(engine[k], str) for k in _ENGINE_KEYS):
        raise PackError("bad_schema", "The engine block is an object with the strings version and rules_version.")
    pack = _pack_block(doc["pack"])
    document = PackDocument(
        pack_id=pack["id"], name=pack["name"], version=pack["version"], description=pack["description"],
        engine_version=engine["version"], rules_version=engine["rules_version"], rules=_rules(doc["rules"], schema),
        org_rules=_org_rules(doc["org_rules"]), schema=schema,
        delegation=validate_delegation(doc["delegation"]) if schema == 2 else None,
    )
    try:
        size = len(canonical_json(document))
    except UnicodeEncodeError:
        raise PackError("bad_schema", "The pack holds text that is not valid Unicode.") from None
    if size > MAX_DOCUMENT_BYTES:
        what = ("Include fewer org rules or shorten their text and host lists." if schema == 1 else
                "Include fewer org rules or agents, or shorten their text, caller and skill lists.")
        raise PackError("too_many_org_rules", f"The pack is larger than 300 000 bytes. {what}")
    return document


def make_pack_document(*, pack_id: str, name: str, version: str, description: str, rules: Mapping[str, bool],
                       org_rules: Sequence[dict], delegation: dict | None = None) -> dict:
    """The dict of a pack the caller assembled (the hosted product's publish, spec 6.4.1): the engine block names this engine,
    `rules` follows id order, `org_rules` is sorted by id and copied. Without `delegation` the document is of schema 1 and
    `rules` names the ids of `SCHEMA1_IDS`; with it (the `delegation` member, which is copied) it is of schema 2 and `rules`
    names those and the five on agent-to-agent calls. Any other id raises ValueError, also one that is off, so that no rule is
    left out without a word. It does not validate: pass the result to `validate_pack`."""
    schema, ids = (1, SCHEMA1_IDS) if delegation is None else (2, _SCHEMA2_IDS)
    unknown = set(rules) - set(ids)
    if unknown:
        raise ValueError(f"a pack document of schema {schema} does not hold the enforcement rule ids {sorted(unknown)}")
    doc = {
        "schema": schema,
        "pack": {"id": pack_id, "name": name, "version": version, "description": description},
        "engine": {"version": __version__, "rules_version": RULES_VERSION},
        "rules": [{"id": rule_id, "enabled": rules[rule_id]} for rule_id in ids],
        "org_rules": sorted((_copy(spec) for spec in org_rules), key=lambda spec: spec["id"]),
    }
    if delegation is not None:
        doc["delegation"] = _copy(delegation)
    return doc


def canonical_json(doc: PackDocument | dict) -> bytes:
    """Sorted keys, no whitespace, UTF-8 (spec 5.4): two documents with the same canonical JSON are one pack version. A lone
    surrogate is encoded as U+FFFD (`text.utf8`, 1.18.0)."""
    value = doc.to_dict() if isinstance(doc, PackDocument) else doc
    return utf8(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


def pack_sha256(doc: PackDocument | dict) -> str:
    return hashlib.sha256(canonical_json(doc)).hexdigest()


@lru_cache(maxsize=1)
def baseline_pack() -> PackDocument:
    """The Spellwarden baseline pack: id `baseline`, version 1.0, the eight rules of `SCHEMA1_IDS` on, no org rules (spec 5.3)."""
    return validate_pack(json.loads(BASELINE_JSON))


__all__ = [
    "BASELINE_JSON", "DELEGATION_SINCE", "ENFORCEMENT_IDS", "ENFORCEMENT_RULES", "IDENTITY_KINDS", "MAX_DOCUMENT_BYTES",
    "MAX_ORG_RULES", "PACK_ERROR_CODES", "PREDICATE_SINCE", "REPO_IDENTITY_RE", "SCHEMA1_IDS", "TARGET_IDS", "TARGET_SINCE",
    "ChainResult", "DelegationPolicy", "EnforcementRule", "PackDocument", "PackError", "PolicyAgent", "baseline_pack",
    "canonical_json", "delegation_chain", "make_pack_document", "org_rule_min_version", "pack_sha256", "validate_delegation",
    "validate_pack",
]
