"""Engine 1.43.0 (bundles and keys): the Sigstore bundle reader and writer, the DER ECDSA check of a DSSE signature that JWS keeps
refusing, the key list (its schema, its keyids, the embedded copy) and the merge of a published copy, which can only take trust away."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

import jsonschema
import pytest
from attestation_support import TestKey, key_list_bytes, scan_facts, signed_bundle

from spellwarden_cli import jws, jws_verify, keylist
from spellwarden_scan import attestation as att
from spellwarden_scan import sigbundle

ROOT = Path(__file__).resolve().parents[1]
KEYS_SCHEMA = json.loads((ROOT / "schemas" / "attestation-keys.schema.json").read_text(encoding="utf-8"))
STATEMENT = att.scan_statement(scan_facts())


@pytest.fixture(scope="module")
def key() -> TestKey:
    return TestKey()


# --- the bundle ---------------------------------------------------------------------------------------------------------------

def test_a_spellwarden_bundle_is_read_back_to_the_payload_and_the_signature(key):
    read = sigbundle.parse_bundle(signed_bundle(STATEMENT, key))
    assert (read.kind, read.hint) == ("key", key.keyid)
    assert read.payload == att.statement_bytes(STATEMENT)
    assert jws_verify.verify_dsse_p256(jws_verify.load_p256_spki(key.spki), att.pae(att.PAYLOAD_TYPE, read.payload), read.signature)


def test_the_written_bundle_has_no_keyid_member_and_no_log_entry_and_a_reader_accepts_one(key):
    written = json.loads(signed_bundle(STATEMENT, key))
    assert written["mediaType"] == "application/vnd.dev.sigstore.bundle.v0.3+json"
    assert written["verificationMaterial"] == {"publicKey": {"hint": key.keyid}, "tlogEntries": []}
    assert set(written["dsseEnvelope"]["signatures"][0]) == {"sig"} and written["dsseEnvelope"]["payloadType"] == att.PAYLOAD_TYPE
    with_keyid = sigbundle.parse_bundle(signed_bundle(STATEMENT, key, keyid_member="anything"))
    assert (with_keyid.kind, with_keyid.hint, with_keyid.payload) == ("key", key.keyid, att.statement_bytes(STATEMENT))


def test_a_certificate_bundle_is_told_apart_from_a_key_bundle(key):
    document = json.loads(signed_bundle(STATEMENT, key))
    document["verificationMaterial"] = {"certificate": {"rawBytes": "AAAA"}, "tlogEntries": []}
    assert sigbundle.parse_bundle(json.dumps(document).encode()).kind == "certificate"
    document["verificationMaterial"] = {"x509CertificateChain": {"certificates": []}}
    assert sigbundle.parse_bundle(json.dumps(document).encode()).hint is None


def _broken(key, change) -> bytes:
    document = json.loads(signed_bundle(STATEMENT, key))
    change(document)
    return json.dumps(document).encode()


@pytest.mark.parametrize("change", [
    lambda d: d.update(mediaType="application/json"),
    lambda d: d["verificationMaterial"].update(certificate={"rawBytes": "AA"}),
    lambda d: d["verificationMaterial"].pop("publicKey"),
    lambda d: d["verificationMaterial"]["publicKey"].update(hint=""),
    lambda d: d["dsseEnvelope"].update(payloadType="text/plain"),
    lambda d: d["dsseEnvelope"]["signatures"].append(d["dsseEnvelope"]["signatures"][0]),
    lambda d: d["dsseEnvelope"].update(signatures=[]),
    lambda d: d["dsseEnvelope"].update(payload="not base64!"),
    lambda d: d["dsseEnvelope"]["signatures"][0].update(sig=5),
    lambda d: d.pop("dsseEnvelope"),
])
def test_a_file_that_is_not_one_bundle_of_one_signature_is_malformed(key, change):
    with pytest.raises(sigbundle.BundleError) as caught:
        sigbundle.parse_bundle(_broken(key, change))
    assert caught.value.code == "malformed"


@pytest.mark.parametrize("content", [b"", b"[]", b"{\"a\": 1,}", b"// c\n{}", b"\xef\xbb\xbf{}", b"x" * (2**20 + 1)])
def test_a_file_that_is_not_strict_json_within_a_mebibyte_is_malformed(content):
    with pytest.raises(sigbundle.BundleError):
        sigbundle.parse_bundle(content)


def test_the_url_safe_alphabet_and_missing_padding_are_read(key):
    document = json.loads(signed_bundle(STATEMENT, key))
    original = sigbundle.parse_bundle(json.dumps(document).encode())
    document["dsseEnvelope"]["signatures"][0]["sig"] = base64.urlsafe_b64encode(original.signature).decode().rstrip("=")
    document["dsseEnvelope"]["payload"] = base64.urlsafe_b64encode(original.payload).decode().rstrip("=")
    again = sigbundle.parse_bundle(json.dumps(document).encode())
    assert (again.signature, again.payload) == (original.signature, original.payload)


# --- the signature -----------------------------------------------------------------------------------------------------------

def test_a_der_signature_over_the_encoding_verifies_and_nothing_else_does(key):
    message = att.pae(att.PAYLOAD_TYPE, b"{}")
    public = jws_verify.load_p256_spki(key.spki)
    signature = key.sign(message)
    assert jws_verify.verify_dsse_p256(public, message, signature)
    assert not jws_verify.verify_dsse_p256(public, message + b"x", signature)
    assert not jws_verify.verify_dsse_p256(public, message, signature[:-1] + bytes([signature[-1] ^ 1]))
    assert not jws_verify.verify_dsse_p256(public, message, b"")
    assert not jws_verify.verify_dsse_p256(jws_verify.load_p256_spki(TestKey().spki), message, signature)
    assert not jws_verify.verify_dsse_p256(None, message, signature)


def test_only_a_p256_key_loads_and_jws_keeps_refusing_a_der_signature(key):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    other = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(serialization.Encoding.DER,
                                                                              serialization.PublicFormat.SubjectPublicKeyInfo)
    assert jws_verify.load_p256_spki(other) is None and jws_verify.load_p256_spki(b"junk") is None
    assert jws_verify.load_p256_spki(key.spki) is not None
    assert jws.ecdsa_problem("ES256", key.sign(b"m")) == jws.DER_DETAIL


# --- the key list ------------------------------------------------------------------------------------------------------------

def test_a_key_list_is_read_with_the_ids_its_keys_give(key):
    loaded = keylist.load_key_list(key_list_bytes(key.entry(), TestKey().entry("standby")))
    assert [entry.status for entry in loaded.keys] == ["active", "standby"]
    assert loaded.find(key.keyid).spki == key.spki and keylist.keyid_of(key.spki) == key.keyid
    assert key.keyid.startswith("spellwarden-") and len(key.keyid) == len("spellwarden-") + 16
    assert keylist.spki_of(key.pem) == key.spki
    jsonschema.validate(json.loads(key_list_bytes(key.entry(), key.entry("retired", keyid="spellwarden-0123456789abcdef"))), KEYS_SCHEMA)


@pytest.mark.parametrize("change", [
    lambda e: e.update(keyid="spellwarden-0000000000000000"), lambda e: e.update(algorithm="rsa"),
    lambda e: e.update(status="paused"), lambda e: e.update(public_key_pem="-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"),
    lambda e: e.update(status="revoked", revoked_at=None), lambda e: e.update(status="retired", retired_at="yesterday"),
])
def test_a_key_list_with_a_wrong_entry_is_unreadable(key, change):
    entry = key.entry()
    change(entry)
    with pytest.raises(keylist.KeyListError):
        keylist.load_key_list(key_list_bytes(entry))


def test_a_list_past_twenty_keys_or_64_kib_or_with_a_key_twice_is_unreadable(key):
    with pytest.raises(keylist.KeyListError):
        keylist.load_key_list(key_list_bytes(*[TestKey().entry() for _ in range(21)]))
    with pytest.raises(keylist.KeyListError):
        keylist.load_key_list(key_list_bytes(key.entry(), key.entry()))
    with pytest.raises(keylist.KeyListError):
        keylist.load_key_list(key_list_bytes(key.entry(reason="x" * 70_000)))
    assert len(keylist.load_key_list(key_list_bytes(*[TestKey().entry() for _ in range(20)])).keys) == 20


def _merged(trusted_entry: dict, published_entry: dict | None, extra: tuple[dict, ...] = ()):
    trusted = keylist.load_key_list(key_list_bytes(trusted_entry))
    published = keylist.load_key_list(key_list_bytes(*([published_entry] if published_entry else []), *extra))
    return keylist.merge_published(trusted, published)


def test_a_published_copy_can_revoke_or_retire_a_trusted_key(key):
    revoked, _ = _merged(key.entry(), key.entry("revoked", reason="stolen"))
    assert (revoked.keys[0].status, revoked.keys[0].revoked_at, revoked.keys[0].reason) == ("revoked", "2026-12-20T00:00:00Z", "stolen")
    retired, _ = _merged(key.entry("standby"), key.entry("retired"))
    assert (retired.keys[0].status, retired.keys[0].retired_at) == ("retired", "2026-12-20T00:00:00Z")
    earlier, _ = _merged(key.entry("retired", retired_at="2026-12-10T00:00:00Z"), key.entry("retired"))
    assert earlier.keys[0].retired_at == "2026-12-10T00:00:00Z"
    earlier, _ = _merged(key.entry("retired"), key.entry("retired", retired_at="2026-12-01T00:00:00Z"))
    assert earlier.keys[0].retired_at == "2026-12-01T00:00:00Z"


def test_a_published_copy_never_trusts_more_than_the_trusted_list_does(key):
    for status in ("active", "standby"):
        merged, _ = _merged(key.entry("revoked"), key.entry(status))
        assert merged.keys[0].status == "revoked"
        merged, _ = _merged(key.entry("retired"), key.entry(status))
        assert merged.keys[0].status == "retired"
    merged, _ = _merged(key.entry("revoked", revoked_at="2026-12-01T00:00:00Z"), key.entry("revoked"))
    assert merged.keys[0].revoked_at == "2026-12-01T00:00:00Z"
    merged, _ = _merged(key.entry("revoked"), key.entry("retired"))
    assert merged.keys[0].status == "revoked"
    merged, _ = _merged(key.entry(), key.entry())
    assert merged.keys[0].status == "active"


def test_a_key_only_the_published_copy_names_is_ignored_and_named(key):
    added = TestKey()
    merged, ignored = _merged(key.entry(), None, (added.entry(),))
    assert ignored == (added.keyid,) and merged.find(added.keyid) is None and merged.find(key.keyid).status == "active"


# --- the embedded list --------------------------------------------------------------------------------------------------------

# 1.44.0: Spellwarden's signing key and its standby, ECDSA P-256 keys in AWS KMS (eu-central-1), the same bytes as the published copy at
# https://spellwarden.ai/.well-known/spellwarden-attestation-keys.json (the landing page's test pins the same digest).
EMBEDDED_KEYS = (("spellwarden-b16f8890ccc74652", "active"), ("spellwarden-66d7a3d6a192c283", "standby"))
EMBEDDED_SHA256 = "7304fdde47a6d2068b947b86bb520f30b1c8c4aae5ae2fc83551524a595f644a"


def test_the_embedded_list_validates_holds_the_active_key_and_the_standby_and_each_key_has_its_id():
    content = Path(keylist.embedded_path()).read_bytes()
    jsonschema.validate(json.loads(content), KEYS_SCHEMA)
    loaded = keylist.load_embedded()
    assert tuple((key.keyid, key.status) for key in loaded.keys) == EMBEDDED_KEYS
    assert len(content) == 1008 and hashlib.sha256(content).hexdigest() == EMBEDDED_SHA256
    for entry in json.loads(content)["keys"]:
        assert entry["keyid"] == keylist.keyid_of(keylist.spki_of(entry["public_key_pem"]))
        assert entry["algorithm"] == "ecdsa-p256-sha256" and entry["revoked_at"] is None and entry["retired_at"] is None


@pytest.mark.skipif(not os.environ.get("SPELLWARDEN_LANDING_KEYS"), reason="SPELLWARDEN_LANDING_KEYS names the landing page's copy")
def test_the_embedded_list_equals_the_published_copy_given_to_the_test():
    assert Path(keylist.embedded_path()).read_bytes() == Path(os.environ["SPELLWARDEN_LANDING_KEYS"]).read_bytes()


def test_the_embedded_list_is_package_data_of_the_wheel_and_the_sdist():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'packages = ["src/spellwarden_scan", "src/spellwarden_cli"]' in pyproject
    assert (ROOT / "src" / "spellwarden_cli" / keylist.EMBEDDED_NAME).is_file()


@pytest.mark.slow
@pytest.mark.skipif(shutil.which("uv") is None, reason="uv builds the wheel")
def test_the_built_wheel_holds_the_embedded_list(tmp_path):
    done = subprocess.run(["uv", "build", "--wheel", "--out-dir", str(tmp_path)], cwd=ROOT, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr[-1500:]
    wheel = next(tmp_path.glob("spellwarden-*.whl"))
    with zipfile.ZipFile(wheel) as archive:
        listed = archive.read("spellwarden_cli/attestation-keys.json")
    assert tuple((key.keyid, key.status) for key in keylist.load_key_list(listed).keys) == EMBEDDED_KEYS
