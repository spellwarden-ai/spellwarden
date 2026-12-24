"""Key sets and signature verification for A2A agent cards (O4 spec 6.6). Since 1.34.0 (engine 1.34.0 spec 11) this module is
pure: it imports no `cryptography`, so every command but a signature check runs where that package cannot be imported. The
checks that need it live in `jws_verify.py`, the only module of the scanner that imports `cryptography`
(`tests/test_network_boundary.py` walks the import graph for it), and `verify` here imports that module when it is called. It
exposes `load_jwks`, `candidates`, `verify` and `jwk_thumbprint` and nothing that signs.

A key set is read with the strict JSON reader, at most 64 KiB and 20 keys. A key is kept only when it has a `kid` (keys are
matched to signatures by `kid` alone) and no private member (a published key set must not hold one); an entry the scanner
cannot use (a key type or curve it does not know, numbers that are not a point or a modulus) is counted and left out.
Verification is RFC 7515 over the signing input `spellwarden_scan.a2a_signing` builds: ECDSA with the fixed-length `R || S`
of RFC 7518 3.4, RSASSA-PKCS1-v1_5 and RSASSA-PSS (salt as long as the hash, RFC 7518 3.5) and Ed25519 (RFC 8037)."""
from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass

from spellwarden_scan._json import Obj, Refused, load_json
from spellwarden_scan.a2a_signing import b64url_decode, b64url_encode

KEYS_MAX_BYTES = 64 * 1024
KEYS_MAX = 20
RSA_MIN_BITS = 2048
PRIVATE_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
VERIFIED_ALGS = ("ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "Ed25519", "EdDSA")
SHARED_SECRET_ALGS = ("HS256", "HS384", "HS512")
_CURVES = {"P-256": 32, "P-384": 48, "P-521": 66}  # the curve's coordinate size in bytes
_EC_ALG = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}
_ED25519_BYTES = 32
DER_DETAIL = "DER-encoded ECDSA signature; JWS needs the fixed-length R || S form (RFC 7518 3.4)"


class CheckUnavailable(Exception):
    """`jws_verify` could not be imported (`cryptography` is missing or fails to load): `args[0]` is what the import said."""


class JwksError(ValueError):
    """The bytes are not a key set: `args[0]` is a document error code of `_json` or `not_a_key_set` or `too_many_keys`."""


@dataclass(frozen=True)
class Jwk:
    """A public key of a key set as its members say it (1.34.0: no key object, so no `cryptography` here; `jws_verify.public_key`
    makes one). `x` and `y` are an EC point's coordinates, `n` and `e` an RSA key's numbers, `raw` an Ed25519 key's 32 bytes; an
    Ed448 key holds none of them (this release does not verify it: `crv == "Ed448"`). `bits` is the modulus size of an RSA key."""
    kid: str
    kty: str
    crv: str | None
    use: str | None
    key_ops: tuple[str, ...] | None
    alg: str | None
    x: int | None = None
    y: int | None = None
    n: int | None = None
    e: int | None = None
    raw: bytes | None = None
    bits: int | None = None


@dataclass(frozen=True)
class KeySet:
    """The usable keys and what was left out: `without_kid` keys (never used), `private` keys with a private member (dropped)
    and `unusable` entries that are not a key this scanner can use."""
    keys: tuple[Jwk, ...]
    without_kid: int = 0
    private: int = 0
    unusable: int = 0


def _number(member: object) -> int | None:
    raw = b64url_decode(member) if isinstance(member, str) and member else None
    return int.from_bytes(raw, "big") if raw else None


def _key(entry: Obj) -> Jwk | None:
    """The key `entry` holds, or None when it is not one this scanner can use. Only what needs no `cryptography` is checked: the
    members are present and decode, an Ed25519 key is 32 bytes. Whether an EC point is on its curve is for `public_key`."""
    kid, kty, crv = entry.get("kid"), entry.get("kty"), entry.get("crv")
    ops = entry.get("key_ops")
    common = {"kid": kid, "kty": kty, "crv": crv if isinstance(crv, str) else None,
              "use": entry.get("use") if isinstance(entry.get("use"), str) else None,
              "key_ops": tuple(ops) if isinstance(ops, list) and all(isinstance(op, str) for op in ops) else None,
              "alg": entry.get("alg") if isinstance(entry.get("alg"), str) else None}
    if kty == "EC" and crv in _CURVES:
        x, y = _number(entry.get("x")), _number(entry.get("y"))
        return None if x is None or y is None else Jwk(x=x, y=y, **common)
    if kty == "RSA":
        n, e = _number(entry.get("n")), _number(entry.get("e"))
        return None if n is None or e is None else Jwk(n=n, e=e, bits=n.bit_length(), **common)
    if kty == "OKP" and crv == "Ed25519":
        raw = b64url_decode(entry.get("x")) if isinstance(entry.get("x"), str) else None
        return Jwk(raw=raw, **common) if raw is not None and len(raw) == _ED25519_BYTES else None
    if kty == "OKP" and crv == "Ed448":
        return Jwk(**common)  # kept so that the outcome can say Ed448 is not verified by this release
    return None


def load_jwks(content: bytes, *, max_keys: int = KEYS_MAX) -> KeySet:
    """The key set in `content`. Raises `JwksError` when it is not a JWKS (`{"keys": [...]}`), is over 64 KiB or lists more
    than `max_keys` keys."""
    try:
        root = load_json(content, strict=True, max_depth=8, max_bytes=KEYS_MAX_BYTES)
    except Refused as refused:
        raise JwksError(refused.code) from None
    entries = root.get("keys") if isinstance(root, Obj) else None
    if not isinstance(entries, list):
        raise JwksError("not_a_key_set")
    if len(entries) > max_keys:
        raise JwksError("too_many_keys")
    keys: list[Jwk] = []
    without_kid = private = unusable = 0
    for entry in entries:
        if not isinstance(entry, Obj):
            unusable += 1
        elif any(member in entry for member in PRIVATE_MEMBERS):
            private += 1
        elif not isinstance(entry.get("kid"), str) or not entry["kid"]:
            without_kid += 1
        else:
            key = _key(entry)
            if key is None:
                unusable += 1
            else:
                keys.append(key)
    return KeySet(tuple(keys), without_kid, private, unusable)


def _minimal(number: int) -> bytes:
    return number.to_bytes(max(1, (number.bit_length() + 7) // 8), "big")


def jwk_thumbprint(jwk: Jwk) -> str | None:
    """RFC 7638, SHA-256, base64url without padding (43 characters); None for an Ed448 key."""
    # The members a key type requires, written back from the key's numbers, so that a key set which leaves out a coordinate's
    # leading zero bytes names the same key: EC coordinates at the curve's full length, RSA numbers with the fewest bytes.
    if jwk.kty == "EC" and jwk.crv in _CURVES and jwk.x is not None and jwk.y is not None:
        size = _CURVES[jwk.crv]
        if max(jwk.x, jwk.y).bit_length() > 8 * size:  # kept at load, but no point of its curve: no signature verifies with it
            return None
        members = {"crv": jwk.crv, "x": jwk.x.to_bytes(size, "big"), "y": jwk.y.to_bytes(size, "big")}
    elif jwk.kty == "RSA" and jwk.n is not None and jwk.e is not None:
        members = {"e": _minimal(jwk.e), "n": _minimal(jwk.n)}
    elif jwk.crv == "Ed25519" and jwk.raw is not None:
        members = {"crv": jwk.crv, "x": jwk.raw}
    else:
        return None
    required = {name: b64url_encode(value) if isinstance(value, bytes) else value for name, value in members.items()}
    text = json.dumps({**required, "kty": jwk.kty}, sort_keys=True, separators=(",", ":"))
    return b64url_encode(hashlib.sha256(text.encode("utf-8")).digest())


def candidates(keyset: KeySet, alg: str, kid: str) -> tuple[Jwk, ...]:
    """The keys that may verify a signature with `alg` and `kid` (6.6 step 2): the `kid` matches, the key type and curve fit
    the algorithm, an RSA modulus has at least 2048 bits, `use` is `sig` and `key_ops` holds `verify` when present, and a
    key `alg` equals the header's. For `EdDSA` an Ed448 key is a candidate too (it is reported, not verified)."""
    found = []
    for key in keyset.keys:
        if key.kid != kid or (key.use is not None and key.use != "sig") or (key.alg is not None and key.alg != alg):
            continue
        if key.key_ops is not None and "verify" not in key.key_ops:
            continue
        if alg in _EC_ALG:
            fits = key.kty == "EC" and key.crv == _EC_ALG[alg]
        elif alg.startswith(("RS", "PS")):
            fits = key.kty == "RSA" and (key.bits or 0) >= RSA_MIN_BITS
        elif alg == "Ed25519":
            fits = key.kty == "OKP" and key.crv == "Ed25519"
        elif alg == "EdDSA":
            fits = key.kty == "OKP" and key.crv in ("Ed25519", "Ed448")
        else:
            fits = False
        if fits:
            found.append(key)
    return tuple(found)


def ecdsa_problem(alg: str, signature: bytes) -> str | None:
    """Why `signature` cannot be an ECDSA signature of `alg` in the JWS form, or None: the fixed length is twice the coordinate
    size; a DER `SEQUENCE` of two integers (what cloud KMS and HSM signing APIs return) is named as such."""
    if alg not in _EC_ALG:
        return None
    size = _CURVES[_EC_ALG[alg]]
    if len(signature) == 2 * size:
        return None
    if _is_der_pair(signature):
        return DER_DETAIL
    return f"ECDSA signature of {len(signature)} bytes; {alg} needs {2 * size} bytes, R || S (RFC 7518 3.4)"


def _is_der_pair(data: bytes) -> bool:
    """A DER `SEQUENCE` that holds exactly two `INTEGER`s and nothing else."""
    if len(data) < 8 or data[0] != 0x30:
        return False
    length, offset = data[1], 2
    if length & 0x80:
        count = length & 0x7F
        if count not in (1, 2) or len(data) < 2 + count:
            return False
        length, offset = int.from_bytes(data[2:2 + count], "big"), 2 + count
    if offset + length != len(data):
        return False
    for _ in range(2):
        if offset + 2 > len(data) or data[offset] != 0x02:
            return False
        size = data[offset + 1]
        if size & 0x80 or size == 0:
            return False
        offset += 2 + size
    return offset == len(data)


def verify(alg: str, key: Jwk, signing_input: bytes, signature: bytes) -> bool:
    """Whether `signature` is `alg` over `signing_input` by `key`. Never raises for a bad key or signature: a key of the wrong
    type, a point off its curve, a signature of the wrong length or a failed check is False. `Ed448` and the `HS*` algorithms
    are never verified here. Raises `CheckUnavailable` when `cryptography` cannot be imported (the check could not
    be made)."""
    try:
        from spellwarden_cli.jws_verify import verify as checked
    except ImportError as exc:
        raise CheckUnavailable(f"{type(exc).__name__}: {exc}") from exc
    return checked(alg, key, signing_input, signature)


def verify_dsse(spki: bytes, pae: bytes, signature: bytes) -> bool:
    """1.43.0: whether `signature`, DER-encoded ECDSA P-256 with SHA-256, is by the key whose `SubjectPublicKeyInfo` is `spki`
    over `pae`, the pre-authentication encoding of a signed attestation. DER is accepted here only: `verify` above still refuses
    it. Never raises for a bad key or signature. Raises `CheckUnavailable` when `cryptography` cannot be imported."""
    try:
        from spellwarden_cli.jws_verify import load_p256_spki, verify_dsse_p256
    except ImportError as exc:
        raise CheckUnavailable(f"{type(exc).__name__}: {exc}") from exc
    public = load_p256_spki(spki)
    return public is not None and verify_dsse_p256(public, pae, signature)


def usable(key: Jwk) -> bool:
    """Whether `key` makes a `cryptography` key (`jws_verify.public_key`): an EC point off its curve does not, and is skipped as a
    candidate, as 1.33.0 dropped it at load (spec 11). Raises `CheckUnavailable` as `verify` does."""
    try:
        from spellwarden_cli.jws_verify import public_key
    except ImportError as exc:
        raise CheckUnavailable(f"{type(exc).__name__}: {exc}") from exc
    return public_key(key) is not None


def unavailable_message(reason: str) -> str:
    """The error `signature_check_unavailable` (spec 11): what to do about a `cryptography` that cannot be imported."""
    version = ".".join(str(part) for part in sys.version_info[:3])
    return (f"Checking agent card signatures needs the Python package `cryptography`, which could not be imported on this Python "
            f"({version}): {reason}. Install a `cryptography` build for this Python, or scan without `a2a.keys` and `--probe`.")
