"""The key list of signed attestations (1.43.0): the keys a verifier trusts to have signed a Spellwarden statement, and how a
published copy of the list may change them.

The embedded list (`attestation-keys.json`, package data of this release) is the only source of trust; `--keys FILE` replaces it
by a list the verifier chose. A copy fetched with `--online` is merged by `merge_published` and can only take trust away: it
revokes or retires a key the trusted list holds, and a key only it names is ignored. This module reads and merges lists and
computes a key's id; it imports no `cryptography` (the signature is checked in `jws_verify`), so a run that checks no signature
never loads it. A list is at most 64 KiB and 20 keys; one that cannot be read is `KeyListError`."""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
from dataclasses import dataclass, replace

from spellwarden_scan._json import Refused, load_json
from spellwarden_scan.attestation import parse_time

KEYS_MAX_BYTES = 64 * 1024
KEYS_MAX = 20
ALGORITHM = "ecdsa-p256-sha256"
STATUSES = ("active", "standby", "retired", "revoked")
EMBEDDED_NAME = "attestation-keys.json"
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")  # SubjectPublicKeyInfo of a P-256 key
_PEM = re.compile(r"-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----\s*")


class KeyListError(ValueError):
    """A key list that cannot be read; `args[0]` says why, without quoting the file."""


@dataclass(frozen=True)
class TrustedKey:
    keyid: str
    spki: bytes
    status: str
    retired_at: str | None = None
    revoked_at: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class KeyList:
    keys: tuple[TrustedKey, ...]

    def find(self, keyid: str) -> TrustedKey | None:
        return next((key for key in self.keys if key.keyid == keyid), None)


def keyid_of(spki_der: bytes) -> str:
    """`spellwarden-` and the first 16 hex characters of the SHA-256 of the DER `SubjectPublicKeyInfo`."""
    return "spellwarden-" + hashlib.sha256(spki_der).hexdigest()[:16]


def spki_of(pem: str) -> bytes:
    """The DER `SubjectPublicKeyInfo` of a PEM `PUBLIC KEY` that holds an ECDSA P-256 key's 65-byte uncompressed point.
    Raises `KeyListError`. Whether the point lies on the curve is `jws_verify.load_p256_spki`'s to say."""
    found = _PEM.fullmatch(pem) if isinstance(pem, str) else None
    if found is None:
        raise KeyListError("a key is not a PEM public key")
    try:
        der = base64.b64decode("".join(found.group(1).split()), validate=True)
    except (binascii.Error, ValueError):
        raise KeyListError("a key is not base64") from None
    if len(der) != len(_P256_SPKI_PREFIX) + 65 or not der.startswith(_P256_SPKI_PREFIX) or der[len(_P256_SPKI_PREFIX)] != 4:
        raise KeyListError("a key is not an ECDSA P-256 public key")
    return der


def _time_or_none(value: object, what: str) -> str | None:
    if value is None:
        return None
    if parse_time(value) is None:
        raise KeyListError(f"{what} is not a time")
    return value  # type: ignore[return-value]


def load_key_list(content: bytes) -> KeyList:
    """The list in `content`: strict JSON of at most 64 KiB and 20 keys, `schema` 1, each key's id the one its PEM gives,
    `algorithm` `ecdsa-p256-sha256`, a known `status`, and the time the status needs (`retired_at` for a retired key and
    `revoked_at` for a revoked one). Raises `KeyListError`."""
    try:
        document = load_json(content, strict=True, max_depth=8, max_bytes=KEYS_MAX_BYTES)
    except Refused as refused:
        raise KeyListError(f"the file is not strict JSON within {KEYS_MAX_BYTES // 1024} KiB ({refused.code})") from None
    if not isinstance(document, dict) or document.get("schema") != 1 or not isinstance(document.get("keys"), list):
        raise KeyListError("the file is not a key list of schema 1")
    if len(document["keys"]) > KEYS_MAX:
        raise KeyListError(f"the list holds more than {KEYS_MAX} keys")
    keys: list[TrustedKey] = []
    for entry in document["keys"]:
        if not isinstance(entry, dict) or entry.get("algorithm") != ALGORITHM or entry.get("status") not in STATUSES:
            raise KeyListError("a key has an unknown algorithm or status")
        spki = spki_of(entry.get("public_key_pem"))
        if entry.get("keyid") != keyid_of(spki):
            raise KeyListError("a key's id is not the one its public key gives")
        key = TrustedKey(entry["keyid"], spki, entry["status"], _time_or_none(entry.get("retired_at"), "retired_at"),
                         _time_or_none(entry.get("revoked_at"), "revoked_at"),
                         entry["reason"] if isinstance(entry.get("reason"), str) else None)
        if (key.status == "retired" and key.retired_at is None) or (key.status == "revoked" and key.revoked_at is None):
            raise KeyListError("a retired or revoked key has no time for it")
        if any(other.keyid == key.keyid for other in keys):
            raise KeyListError("a key is listed twice")
        keys.append(key)
    return KeyList(tuple(keys))


def embedded_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), EMBEDDED_NAME)


def load_embedded() -> KeyList:
    """The list this release ships. Raises `KeyListError` when the file is missing or unreadable."""
    try:
        with open(embedded_path(), "rb") as handle:
            return load_key_list(handle.read(KEYS_MAX_BYTES + 1))
    except OSError as error:
        raise KeyListError(f"the embedded key list cannot be read ({type(error).__name__})") from None


def merge_published(trusted: KeyList, published: KeyList) -> tuple[KeyList, tuple[str, ...]]:
    """`trusted` after the published copy took trust away from it, and the ids the copy names that `trusted` does not hold.
    A trusted key the copy marks revoked is revoked, with the copy's time and reason, unless it is revoked already; one it marks
    retired becomes retired (the earlier time when both give one) unless it is revoked. Nothing makes a key `active` or `standby`
    again, and no key is added."""
    merged = []
    for key in trusted.keys:
        other = published.find(key.keyid)
        if other is not None and key.status != "revoked":
            if other.status == "revoked":
                key = replace(key, status="revoked", revoked_at=other.revoked_at, reason=other.reason)
            elif other.status == "retired":
                times = [moment for moment in (key.retired_at, other.retired_at) if moment is not None]
                key = replace(key, status="retired", retired_at=min(times), reason=key.reason or other.reason)
        merged.append(key)
    ignored = tuple(key.keyid for key in published.keys if trusted.find(key.keyid) is None)
    return KeyList(tuple(merged)), ignored
