"""`spellwarden verify`, the two reports (1.43.0): one line per item as text, and the JSON of `schemas/verify.schema.json`.
The text never shows an organisation's display name, which is that organisation's own free text: the slug and the id say
which it is."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from spellwarden_cli import escape
from spellwarden_cli.verify_judge import STATUS_WORDS, Row
from spellwarden_cli.verify_statements import OUTSIDE, REASON_WORDS, Statement

STATUS_REASONS = {
    "left_registry": "the entry left the registry", "allow_ended": "the allow entry ended",
    "content_replaced": "the registry now admits other content under this entry",
    "advisory_published": "a published Spellwarden advisory lists this content",
    "organisation_deleted": "the organisation was deleted", "key_revoked": "the signing key was revoked",
    "delisted": "the catalog does not list this entry now",
}


@dataclass
class Result:
    """Everything a run of `verify` found: the rows, the run-wide notices and errors as `(code, path, message)`, and the options
    the report repeats."""
    scanner_version: str
    as_of: str
    require: str
    org: str | None
    gate: tuple[str, ...]
    trust_accepted: bool
    fail_on: str
    rows: list[Row] = field(default_factory=list)
    notices: list[tuple[str, str, str]] = field(default_factory=list)
    errors: list[tuple[str, str, str]] = field(default_factory=list)
    outside_fails: bool = False  # 1.46.0: a finding outside every item is at or above `fail_on`

    def exit_code(self) -> int:
        from spellwarden_cli.verify_judge import EXIT

        codes = {EXIT[row.status] for row in self.rows} | ({2} if self.errors else set()) | ({1} if self.outside_fails else set())
        for code in (2, 1, 3):
            if code in codes:
                return code
        return 0


def words(row: Row, fail_on: str) -> str:
    """What a row's status says in the text report."""
    if row.status == "failed":
        more = " including findings a baseline accepts" if row.including_accepted else ""
        return f"Findings at or above {fail_on}{more}"
    if row.status == "invalid":
        return f"Attestation not valid: {REASON_WORDS.get(row.reason or '', row.reason or 'unknown')}"
    if row.status == "revoked":
        return f"Attestation revoked: {STATUS_REASONS.get(row.reason or '', row.reason or 'unknown')}"
    if row.status == "unidentified":
        if row.reason == "ignored_by_git":
            return "Not verified: git ignores this path, so no attestation of the repository covers it"
        if row.reason == "not_looked_into":
            return "Not verified: an agent reads this folder, and a scan does not look into a folder of this name"
        if row.reason == "ignored_not_opened":
            return (f"Not verified: git ignores this {row.kind} and it cannot be {'listed' if row.kind == 'folder' else 'read'}, "
                    "while an agent may read it. Let this user read it")
        if row.reason == "framework_code_limit":
            return ("Not verified: this source file names a framework, and was not read because the framework projects hold more "
                    "than the scan reads. Check a clean copy")
        if row.reason == "nested_repository":
            return ("Not verified: a submodule or a repository of its own that holds agent content or was not looked at whole, "
                    "and no attestation of this repository covers it. Verify it by itself")
        return f"No stable digest: {row.reason}"
    return STATUS_WORDS[row.status]


def _used(statement: Statement) -> str:
    predicate = statement.predicate
    when = predicate.get("scanned_at") or predicate.get("issued_at")
    parts = [f"file {statement.file}", f"signer {statement.signer}", f"made {when}"]
    if statement.kind == "admission":
        organisation = predicate["registry"]["organisation"]
        parts.append(f"organisation {organisation['slug']} ({organisation['id']})")
    if predicate.get("statement_id"):
        parts.append(f"id {predicate['statement_id']}")
    if statement.outside:
        parts.append(f"{OUTSIDE}; payload sha256 {statement.payload_sha256}")
    return ", ".join(parts)


def text(result: Result, *, quiet: bool = False) -> str:
    lines = [f"spellwarden verify {result.scanner_version}: require {result.require}, as of {result.as_of}"]
    for row in result.rows:
        if quiet and row.status in ("verified", "not_gated"):
            continue
        line = f"{row.status}: {row.kind} {row.path}: {words(row, result.fail_on)}"
        if row.statement is not None:
            line += f" ({_used(row.statement)})"
        lines.append(escape.terminal(line))
        lines.extend(escape.terminal(f"  notice {code}: {message}") for code, message in row.notices)
    lines.extend(escape.terminal(f"notice {code}: {message}") for code, _path, message in result.notices)
    lines.extend(escape.terminal(f"error {code}: {message}") for code, _path, message in result.errors)
    lines.append(f"exit {result.exit_code()}")
    return "\n".join(lines) + "\n"


def _statement(statement: Statement, row: Row) -> dict:
    predicate = statement.predicate
    entry = row.entry or {}
    admission = statement.kind == "admission"
    facts = predicate["facts"] if admission else {}
    organisation = predicate["registry"]["organisation"] if admission else None
    return {
        "file": statement.file, "predicate_type": statement.document["predicateType"], "signer": statement.signer,
        "keyid": statement.keyid, "signature_checked": "outside" if statement.outside else "spellwarden",
        "scanned_at": predicate.get("scanned_at"), "issued_at": predicate.get("issued_at"),
        "valid_until": predicate.get("valid_until"), "statement_id": predicate.get("statement_id"),
        "basis": predicate.get("basis"),
        "organisation": None if organisation is None else {"id": organisation["id"], "slug": organisation["slug"]},
        "result": entry.get("result"),
        "open_counts": entry.get("open_counts", facts.get("open_counts")),
        "accepted_counts": entry.get("accepted_counts"), "reviewed_counts": entry.get("reviewed_counts"),
        "payload_sha256": statement.payload_sha256,
    }


def to_dict(result: Result) -> dict:
    items = []
    for row in result.rows:
        items.append({
            "kind": row.kind, "path": row.path, "name": row.name, "digest": row.digest or None, "status": row.status,
            "reason": row.reason, "files_outside_digest": list(row.files_outside),
            "statement": None if row.statement is None else _statement(row.statement, row),
            "notices": [{"code": code, "message": message} for code, message in row.notices]})
    return {"schema": 1, "scanner_version": result.scanner_version, "as_of": result.as_of, "require": result.require,
            "org": result.org, "gate": list(result.gate), "trust_accepted": result.trust_accepted, "fail_on": result.fail_on,
            "items": items,
            "notices": [{"code": code, "path": path, "message": message} for code, path, message in result.notices],
            "errors": [{"code": code, "path": path, "message": message} for code, path, message in result.errors],
            "exit_code": result.exit_code()}


def render_json(result: Result) -> str:
    # a name that is not UTF-8 is written with JSON's own escape
    body = json.dumps(to_dict(result), indent=2, ensure_ascii=False)
    return body.encode("utf-8", "backslashreplace").decode("utf-8") + "\n"
