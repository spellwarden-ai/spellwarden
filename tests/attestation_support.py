"""Builders and validators the attestation tests share: facts of a scan and of an admission, and the published JSON Schemas."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from spellwarden_scan import attestation as att

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
SCHEMA_FILES = {att.SCAN_PREDICATE_TYPE: "attestation-scan-v1", att.SCAN_INCOMPLETE_PREDICATE_TYPE: "attestation-scan-incomplete-v1",
                att.ADMISSION_PREDICATE_TYPE: "attestation-admission-v1"}
SHA_A, SHA_B = "a" * 64, "b" * 64
SETTINGS = {"fail_on": "high", "preset": None, "probe": False, "baseline": True, "reviewed": True,
            "lookups": {"dependencies": None, "advisories": {"source": "shipped", "complete": True}},
            "policy": {"source": "baseline", "pack_id": None, "pack_version": None, "pack_sha256": None, "org_rule_ids": [],
                       "org_rule_count": 0}}
RUN = {"where": "local"}


def schema_for(predicate_type: str) -> dict:
    return json.loads((SCHEMAS / f"{SCHEMA_FILES[predicate_type]}.schema.json").read_text(encoding="utf-8"))


def schema_problems(statement: dict) -> list[str]:
    """What the published schema of the statement's own predicate type says is wrong with it."""
    validator = jsonschema.Draft202012Validator(schema_for(statement["predicateType"]))
    return [error.message for error in validator.iter_errors(statement)]


def item(subject: str = "skill:skills/deploy", digest: str = SHA_A, **over) -> att.ItemFacts:
    fields = {"subject": subject, "digest": digest, "kind": "skill", "name": "deploy", "digest_form": "spellwarden-package-v1"}
    return att.ItemFacts(**{**fields, **over})


def incomplete_item(subject: str = "skill:skills/big", digest: str = SHA_B) -> att.ItemFacts:
    return item(subject, digest, name="big", result="incomplete", open_counts=None,
                incomplete={"code": "unreadable", "path": "skills/big/data.bin", "limit": "10 MiB", "class": "customer"})


def scan_facts(items=None, **over) -> att.ScanFacts:
    fields = {"scanner_version": "1.43.0", "rules_version": "2026.12.20", "signer": "ci", "scanned_at": "2026-12-21T10:00:00Z",
              "run": RUN, "settings": SETTINGS, "exit_code": 0, "items": [item()] if items is None else items}
    return att.ScanFacts(**{**fields, **over})


def admission_facts(**over) -> att.AdmissionFacts:
    fields = {
        "subject": "skill:deploy", "digest": SHA_A, "statement_id": "att_k7q2m4x5c3v6b2n5r6t2w3y4za", "organisation":
        {"id": "6dc89b734bdb798bbd33", "slug": "acme", "name": "Acme"}, "registry_name": "acme", "subject_kind": "skill",
        "basis": "policy", "policy": {"version": 7, "sha256": SHA_B, "values": {"min_curation_score": 8}},
        "facts": {"scan_statement_id": None, "open_counts": {"critical": 0, "high": 0, "medium": 1, "low": 3}},
        "allow": None, "admitted_at": "2026-12-01T09:00:00Z", "issued_at": "2026-12-20T03:00:12Z",
        "valid_until": "2026-12-27T03:00:12Z"}
    return att.AdmissionFacts(**{**fields, **over})


# --- keys and signed files ---------------------------------------------------------------------------------------------------

class TestKey:
    """A P-256 key made for one test: its id as the key list names it, its PEM, and the signatures it makes."""
    __test__ = False

    def __init__(self) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        from spellwarden_cli import keylist

        self.private = ec.generate_private_key(ec.SECP256R1())
        public = self.private.public_key()
        self.spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
        self.keyid = keylist.keyid_of(self.spki)

    def sign(self, message: bytes) -> bytes:
        """The ECDSA P-256 SHA-256 signature of `message`, DER-encoded."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        return self.private.sign(message, ec.ECDSA(hashes.SHA256()))

    def entry(self, status: str = "active", **over) -> dict:
        """The key's entry of a key list."""
        entry = {"keyid": self.keyid, "algorithm": "ecdsa-p256-sha256", "public_key_pem": self.pem, "status": status,
                 "not_before": "2026-12-01T00:00:00Z", "retired_at": None, "revoked_at": None, "reason": None}
        if status == "retired":
            entry["retired_at"] = "2026-12-20T00:00:00Z"
        if status == "revoked":
            entry["revoked_at"] = "2026-12-20T00:00:00Z"
        return {**entry, **over}


def key_list_bytes(*entries: dict) -> bytes:
    return json.dumps({"schema": 1, "issuer": "Spellwarden", "updated_at": "2026-12-21T00:00:00Z", "keys": list(entries)}).encode("utf-8")


def signed_bundle(statement: dict, key: TestKey, *, keyid_member: str | None = None, hint: str | None = None) -> bytes:
    """The bytes of a Spellwarden statement file: `statement` signed by `key`, the hint `hint` (default the key's id). A
    `keyid_member` adds the optional `keyid` to the signature, which a reader accepts and never reads."""
    from spellwarden_scan import sigbundle

    payload = att.statement_bytes(statement)
    envelope = sigbundle.dsse_envelope(payload, key.sign(att.pae(att.PAYLOAD_TYPE, payload)))
    if keyid_member is not None:
        envelope["signatures"][0]["keyid"] = keyid_member
    return json.dumps(sigbundle.key_bundle(envelope, hint or key.keyid)).encode("utf-8")
