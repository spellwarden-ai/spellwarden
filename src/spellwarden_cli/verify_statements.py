"""The statement files of `spellwarden verify` (1.43.0): which files there are, what each one is, and whether to trust it.
A file is a Sigstore bundle. One whose key hint names a Spellwarden key is checked here against the trusted key list;
one that holds a certificate was signed in CI and is only read when the user passes it as `--trusted-statement`, which
says they checked it with `gh` or `cosign` (nothing here checks a keyless signature). Every file ends as a `Statement`
the matcher may use, a `Problem` (what is wrong, and the subject digests it names so the item they cover is `invalid`
and not just `missing`), or a skipped keyless file. A statement's content is parsed only after its signature verified,
and never read again from the envelope."""
from __future__ import annotations

import hashlib
import os
from base64 import b64decode
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from spellwarden_scan import attestation as att
from spellwarden_scan._json import Refused, load_json
from spellwarden_scan.jcs import JcsError, jcs_canonicalize
from spellwarden_scan.sigbundle import BUNDLE_MAX_BYTES, BundleError, parse_bundle

from spellwarden_cli import jws
from spellwarden_cli.keylist import KeyList

SUFFIX = ".sigstore.json"
FILES_MAX = 2000
BYTES_MAX = 64 * 2**20
NO_STATEMENTS = "No attestation files were found in {dir}. Pass --attestations with a file or a directory."
TOO_MANY = "More than 2,000 attestation files in {dir}. Pass a narrower directory."
TRUSTED_FORM = ("{file} is not the output of gh attestation verify --format json or a Sigstore bundle. Pass what the tool "
                "verified.")
KEYLESS = ("{file} is signed in CI. Check it with gh attestation verify or cosign, then pass the verified output with "
           "--trusted-statement.")
OUTSIDE = "Signature checked outside Spellwarden, by you"
REASON_WORDS = {
    "bad_signature": "the signature does not match",
    "unknown_key": "signed by a key this scanner does not trust; a newer release of the scanner may",
    "key_revoked": "signed by a revoked key",
    "malformed": "the file is not a valid attestation",
    "unknown_predicate": "a kind of attestation this scanner does not know",
    "invalid_predicate": "the statement does not follow its published schema",
    "subject_mismatch": "the statement names content it does not describe",
    "signer_mismatch": "the statement claims another signer",
    "not_known": "Spellwarden has no record of it",  # 1.46.0, only with `--online`
}


@dataclass(frozen=True)
class Statement:
    """A statement that passed every check of reading. `kind` is `scan` or `admission`; `when` is its `scanned_at` or
    `issued_at`; `keyid` is the key that verified (None for a statement checked outside Spellwarden); `file` is the path as it
    was given."""
    file: str
    kind: str
    document: dict[str, Any]
    signer: str
    keyid: str | None
    payload_sha256: str
    when: datetime
    outside: bool = False
    digests: frozenset[str] = field(default_factory=frozenset)

    @property
    def predicate(self) -> dict[str, Any]:
        return self.document["predicate"]


@dataclass(frozen=True)
class Problem:
    """A file that cannot be used: `reason` is a key of `REASON_WORDS`, `digests` the subject digests it names when its payload
    could be read at all (unverified: they only decide which item is told the statement for it is not valid)."""
    file: str
    reason: str
    digests: frozenset[str] = frozenset()


@dataclass
class Loaded:
    statements: list[Statement] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)
    keyless: list[str] = field(default_factory=list)
    unavailable: str | None = None  # why `cryptography` could not be imported, when a signature had to be checked


def list_files(arguments: Sequence[str]) -> tuple[list[str], str | None]:
    """The statement files the `--attestations` arguments name: a file as it is, a directory as its `*.sigstore.json` files (not
    below it), sorted. The second value is the error text when there are more than `FILES_MAX` or `BYTES_MAX` bytes of them."""
    found: list[str] = []
    for argument in arguments:
        if os.path.isdir(argument):
            names = sorted(name for name in os.listdir(argument) if name.endswith(SUFFIX)
                           and os.path.isfile(os.path.join(argument, name)))
            found.extend(os.path.join(argument, name) for name in names[:FILES_MAX + 1])
        elif os.path.isfile(argument):
            found.append(argument)
        if len(found) > FILES_MAX:
            return found[:FILES_MAX], TOO_MANY.format(dir=argument)
    total = sum(os.path.getsize(path) for path in found)
    if total > BYTES_MAX:
        return found, TOO_MANY.format(dir=os.path.dirname(found[0]) or ".")
    return list(dict.fromkeys(found)), None


def _digests(document: Any) -> frozenset[str]:
    if not isinstance(document, dict) or not isinstance(document.get("subject"), list):
        return frozenset()
    return frozenset(subject["digest"]["sha256"] for subject in document["subject"]
                     if isinstance(subject, dict) and isinstance(subject.get("digest"), dict)
                     and isinstance(subject["digest"].get("sha256"), str))


def _parse(payload: bytes) -> Any:
    try:
        return load_json(payload, strict=True, max_depth=32, max_bytes=BUNDLE_MAX_BYTES)
    except Refused:
        return None


def _when(document: dict[str, Any]) -> datetime | None:
    predicate = document["predicate"]
    return att.parse_time(predicate.get("scanned_at") if document["predicateType"] != att.ADMISSION_PREDICATE_TYPE
                          else predicate.get("issued_at"))


def _checked(file: str, payload: bytes, document: Any, *, signer: str, outside: bool, moment: datetime) -> Statement | Problem:
    """The checks of a parsed statement: its form, the signer it claims, and a date that is not in the future."""
    digests = _digests(document)
    if not isinstance(document, dict):
        return Problem(file, "malformed")
    found = att.check_statement(document)
    if found:
        return Problem(file, found[0].split(" ")[0], digests)
    claimed = document["predicate"].get("signer", "spellwarden")  # an admission statement is always Spellwarden's
    if claimed != signer:
        return Problem(file, "signer_mismatch", digests)
    when = _when(document)
    if when is None or when > moment + timedelta(seconds=att.FUTURE_SECONDS):
        return Problem(file, "invalid_predicate", digests)
    kind = "admission" if document["predicateType"] == att.ADMISSION_PREDICATE_TYPE else "scan"
    return Statement(file, kind, document, claimed, None, hashlib.sha256(payload).hexdigest(), when, outside, digests)


def read_signed(file: str, content: bytes, keys: KeyList, loaded: Loaded, *, moment: datetime) -> None:
    """Read one file of `--attestations` into `loaded`: a Spellwarden statement is checked against `keys`, a keyless one is
    noted as skipped."""
    try:
        bundle = parse_bundle(content)
    except BundleError:
        loaded.problems.append(Problem(file, "malformed"))
        return
    if bundle.kind == "certificate":
        loaded.keyless.append(file)
        return
    document = _parse(bundle.payload)
    try:
        canonical = isinstance(document, dict) and jcs_canonicalize(document) == bundle.payload
    except JcsError:
        canonical = False
    digests = _digests(document)  # unverified: they only decide which item is told the statement for it is not valid
    if not canonical:  # two byte strings must not carry one statement
        loaded.problems.append(Problem(file, "malformed", digests))
        return
    signed = att.pae(att.PAYLOAD_TYPE, bundle.payload)
    ordered = sorted(keys.keys, key=lambda key: key.keyid != bundle.hint)  # the hinted key first, then the others
    try:
        decided = next((key for key in ordered if jws.verify_dsse(key.spki, signed, bundle.signature)), None)
    except jws.CheckUnavailable as unavailable:
        loaded.unavailable = str(unavailable)
        return
    if decided is None:
        loaded.problems.append(Problem(file, "bad_signature" if keys.find(bundle.hint or "") else "unknown_key", digests))
        return
    if decided.status == "revoked":
        loaded.problems.append(Problem(file, "key_revoked", digests))
        return
    # the statement is checked only now that its signature verified: a forged file is told by its signature, not its content
    result = _checked(file, bundle.payload, document, signer="spellwarden", outside=False, moment=moment)
    if isinstance(result, Problem):
        loaded.problems.append(result)
        return
    retired = att.parse_time(decided.retired_at) if decided.status == "retired" else None
    if decided.status == "retired" and (retired is None or result.when >= retired):  # made after the key was retired
        loaded.problems.append(Problem(file, "unknown_key", result.digests))
        return
    loaded.statements.append(Statement(file, result.kind, result.document, result.signer, decided.keyid, result.payload_sha256,
                                       result.when, False, result.digests))


def _member(value: Any, name: str) -> dict:
    """`value[name]` when both are JSON objects, else an empty one: a member of another type is no envelope."""
    found = value.get(name) if isinstance(value, dict) else None
    return found if isinstance(found, dict) else {}


def read_trusted(file: str, content: bytes, loaded: Loaded, *, moment: datetime) -> bool:
    """Read one `--trusted-statement` file: the output of `gh attestation verify --format json` or the Sigstore bundle a keyless
    tool verified. Only a `signer: ci` statement is accepted this way. False when the file is neither."""
    payloads: list[tuple[bytes, Any]] = []
    try:
        bundle = parse_bundle(content)
    except BundleError:
        bundle = None
    if bundle is not None:
        if bundle.kind != "certificate":
            return False
        payloads.append((bundle.payload, _parse(bundle.payload)))
    else:
        document = _parse(content)
        if not isinstance(document, list) or not document:
            return False
        for entry in document:
            result = entry.get("verificationResult") if isinstance(entry, dict) else None
            statement = result.get("statement") if isinstance(result, dict) else None
            if not isinstance(statement, dict):
                return False
            envelope = _member(_member(_member(entry, "attestation"), "bundle"), "dsseEnvelope")
            if "payload" not in envelope:
                try:
                    payloads.append((jcs_canonicalize(statement), statement))
                except JcsError:
                    loaded.problems.append(Problem(file, "malformed", _digests(statement)))
                continue
            # the statement that is judged must be the payload gh verified, and the printed hash is of that payload
            try:
                raw = b64decode(envelope["payload"], validate=True)
                same = jcs_canonicalize(_parse(raw)) == jcs_canonicalize(statement)
            except (ValueError, TypeError, JcsError):
                same = False
            if not same:
                loaded.problems.append(Problem(file, "malformed", _digests(statement)))
                continue
            payloads.append((raw, statement))
    for raw, statement in payloads:
        checked = _checked(file, raw, statement, signer="ci", outside=True, moment=moment)
        (loaded.problems if isinstance(checked, Problem) else loaded.statements).append(checked)
    return True
