"""The Sigstore bundle of a signed attestation (1.43.0), read and written without any signature check: this module is pure and
holds no key. A Spellwarden statement is a bundle whose `verificationMaterial` holds a `publicKey` hint (the key's id) and no log
entry; a statement signed in CI holds a certificate. One reader handles both. The DSSE envelope has exactly one signature, and
the signature of a Spellwarden statement carries no `keyid` member: the hint names the key, and DSSE says a `keyid` selects a
key and never decides trust, so a reader accepts an envelope with one and never reads it."""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Any

from spellwarden_scan._json import Refused, load_json
from spellwarden_scan.attestation import PAYLOAD_TYPE

BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
MEDIA_TYPES = (BUNDLE_MEDIA_TYPE, "application/vnd.dev.sigstore.bundle+json;version=0.2",
               "application/vnd.dev.sigstore.bundle+json;version=0.1")
BUNDLE_MAX_BYTES = 2**20
_MATERIAL = ("publicKey", "x509CertificateChain", "certificate")


class BundleError(ValueError):
    """A file that is not a bundle this module reads; `code` is always `malformed`, `args[0]` says what is wrong (never what the
    file holds)."""

    code = "malformed"


@dataclass(frozen=True)
class SigBundle:
    """`kind` is `key` (a `publicKey` hint, `hint` is its text) or `certificate` (a certificate, `hint` is None). `envelope` is
    the DSSE envelope as read, `payload` and `signature` its decoded bytes."""
    kind: str
    hint: str | None
    envelope: dict[str, Any]
    payload: bytes
    signature: bytes


def _decode(text: Any, what: str) -> bytes:
    """Base64 of either alphabet, with or without padding."""
    if not isinstance(text, str):
        raise BundleError(f"{what} is not text")
    try:
        return base64.b64decode(text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise BundleError(f"{what} is not base64") from None


def parse_bundle(content: bytes) -> SigBundle:
    """The bundle in `content`: at most 1 MiB of strict UTF-8 JSON, a media type this module knows, exactly one of a public key
    hint and a certificate, and a DSSE envelope of the in-toto payload type with exactly one signature. Raises `BundleError`."""
    try:
        document = load_json(content, strict=True, max_depth=16, max_bytes=BUNDLE_MAX_BYTES)
    except Refused as refused:
        raise BundleError(f"the file is not strict JSON ({refused.code})") from None
    if not isinstance(document, dict) or document.get("mediaType") not in MEDIA_TYPES:
        raise BundleError("the file is not a Sigstore bundle of a known version")
    material = document.get("verificationMaterial")
    held = [name for name in _MATERIAL if isinstance(material, dict) and name in material]
    if len(held) != 1:
        raise BundleError("the verification material holds none or more than one of a key hint and a certificate")
    hint = None
    if held[0] == "publicKey":
        key = material["publicKey"]
        hint = key.get("hint") if isinstance(key, dict) else None
        if not isinstance(hint, str) or not hint:
            raise BundleError("the public key has no hint")
    envelope = document.get("dsseEnvelope")
    if not isinstance(envelope, dict) or envelope.get("payloadType") != PAYLOAD_TYPE:
        raise BundleError("the envelope is not a DSSE envelope of an in-toto statement")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or len(signatures) != 1 or not isinstance(signatures[0], dict):
        raise BundleError("the envelope does not hold exactly one signature")
    return SigBundle("key" if hint is not None else "certificate", hint, dict(envelope),
                     _decode(envelope.get("payload"), "the payload"), _decode(signatures[0].get("sig"), "the signature"))


def dsse_envelope(payload: bytes, signature: bytes) -> dict[str, Any]:
    """The DSSE envelope of `payload` and its signature, in standard base64 with padding, with no `keyid` member."""
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [{"sig": base64.b64encode(signature).decode("ascii")}]}


def key_bundle(envelope: dict[str, Any], keyid: str) -> dict[str, Any]:
    """The bundle of a Spellwarden-signed statement: the envelope, the key's id as the hint and no log entry."""
    return {"mediaType": BUNDLE_MEDIA_TYPE, "verificationMaterial": {"publicKey": {"hint": keyid}, "tlogEntries": []},
            "dsseEnvelope": envelope}
