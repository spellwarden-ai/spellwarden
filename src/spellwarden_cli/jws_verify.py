"""Signature verification for A2A agent cards (O4 spec 6.6): the only module of the scanner that imports `cryptography`
(`tests/test_network_boundary.py` walks the import graph for it). `jws.verify` imports it when a signature is checked, so no other
command needs the package (engine 1.34.0 spec 11). It verifies and signs nothing else: ECDSA with the fixed-length `R || S` of RFC
7518 3.4, RSASSA-PKCS1-v1_5 and RSASSA-PSS (salt as long as the hash, RFC 7518 3.5) and Ed25519 (RFC 8037); and, since 1.43.0, the
DER-encoded ECDSA P-256 signature of a signed attestation (`verify_dsse_p256`), which JWS verification keeps refusing."""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from spellwarden_cli.jws import _CURVES, _EC_ALG, Jwk, ecdsa_problem

_CURVE_CLASS = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}
_EC_HASH = {"ES256": hashes.SHA256, "ES384": hashes.SHA384, "ES512": hashes.SHA512}
_HASH = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}


def public_key(jwk: Jwk) -> object | None:
    """The `cryptography` public key of `jwk`, or None for an entry that is no key: an EC point off its curve, an RSA exponent or
    modulus the library refuses, an Ed25519 key it refuses, or Ed448 (which this release does not verify)."""
    try:
        if jwk.kty == "EC" and jwk.crv in _CURVE_CLASS and jwk.x is not None and jwk.y is not None:
            return ec.EllipticCurvePublicNumbers(jwk.x, jwk.y, _CURVE_CLASS[jwk.crv]()).public_key()
        if jwk.kty == "RSA" and jwk.n is not None and jwk.e is not None:
            return rsa.RSAPublicNumbers(jwk.e, jwk.n).public_key()
        if jwk.kty == "OKP" and jwk.crv == "Ed25519" and jwk.raw is not None:
            return ed25519.Ed25519PublicKey.from_public_bytes(jwk.raw)
    except (ValueError, TypeError):
        return None
    return None


def verify(alg: str, key: Jwk, signing_input: bytes, signature: bytes) -> bool:
    """`jws.verify` with `cryptography` imported: never raises for a bad key or signature."""
    public = public_key(key)
    try:
        if alg in _EC_ALG:
            if not isinstance(public, ec.EllipticCurvePublicKey) or ecdsa_problem(alg, signature) is not None:
                return False
            size = _CURVES[_EC_ALG[alg]]
            der = encode_dss_signature(int.from_bytes(signature[:size], "big"), int.from_bytes(signature[size:], "big"))
            public.verify(der, signing_input, ec.ECDSA(_EC_HASH[alg]()))
        elif alg.startswith("RS") and alg[2:] in _HASH:
            if not isinstance(public, rsa.RSAPublicKey):
                return False
            public.verify(signature, signing_input, padding.PKCS1v15(), _HASH[alg[2:]]())
        elif alg.startswith("PS") and alg[2:] in _HASH:
            if not isinstance(public, rsa.RSAPublicKey):
                return False
            digest = _HASH[alg[2:]]()
            public.verify(signature, signing_input, padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size), digest)
        elif alg in ("Ed25519", "EdDSA"):
            if not isinstance(public, ed25519.Ed25519PublicKey):
                return False
            public.verify(signature, signing_input)
        else:
            return False
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def load_p256_spki(der: bytes) -> object | None:
    """1.43.0: the `cryptography` public key of a DER `SubjectPublicKeyInfo`, or None when it is not an ECDSA P-256 key (or not a
    point on the curve)."""
    try:
        key = serialization.load_der_public_key(der)
    except (ValueError, TypeError):
        return None
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        return key
    return None


def verify_dsse_p256(public: object, pae: bytes, der_signature: bytes) -> bool:
    """1.43.0: whether `der_signature`, ANSI X9.62 DER, is ECDSA with SHA-256 over `pae` by `public` (`load_p256_spki`). Never
    raises for a bad key or signature."""
    if not isinstance(public, ec.EllipticCurvePublicKey):
        return False
    try:
        public.verify(der_signature, pae, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True
