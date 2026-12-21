"""Reading the statement files of `spellwarden verify`: which files there are, a signed statement checked against the trusted
keys, every reason a file is refused, the retired and standby keys, the statements checked outside Spellwarden, and that the
signature check imports `cryptography` only when there is a signature to check."""
from __future__ import annotations

import base64
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from attestation_support import (
    SHA_A, SHA_B, TestKey, admission_facts, incomplete_item, item, key_list_bytes, scan_facts, signed_bundle,
)

from spellwarden_scan import attestation as att
from spellwarden_scan import sigbundle

from spellwarden_cli import jws, keylist
from spellwarden_cli import verify_statements as vs

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 21, tzinfo=UTC)
STATEMENT_ID = "att_k7q2m4x5c3v6b2n5r6t2w3y4za"


@pytest.fixture(scope="module")
def key() -> TestKey:
    return TestKey()


@pytest.fixture(scope="module")
def other() -> TestKey:
    return TestKey()


def trusted(*keys: TestKey, status: str = "active") -> keylist.KeyList:
    return keylist.load_key_list(key_list_bytes(*(one.entry(status) for one in keys)))


def hosted(**over) -> dict:
    """A scan statement as Spellwarden signs it for a hosted scan."""
    return att.scan_statement(scan_facts(signer="spellwarden", statement_id=STATEMENT_ID, **over))


def read(content: bytes, keys: keylist.KeyList, name: str = "a.sigstore.json") -> vs.Loaded:
    loaded = vs.Loaded()
    vs.read_signed(name, content, keys, loaded, moment=NOW)
    return loaded


def test_a_signed_statement_is_read_with_the_key_that_verified_it(key):
    loaded = read(signed_bundle(hosted(), key), trusted(key))
    assert loaded.problems == [] and loaded.unavailable is None
    (statement,) = loaded.statements
    assert (statement.kind, statement.signer, statement.keyid, statement.outside) == ("scan", "spellwarden", key.keyid, False)
    assert statement.digests == {SHA_A} and statement.when == datetime(2026, 12, 21, 10, tzinfo=UTC)
    assert len(statement.payload_sha256) == 64


def test_an_admission_statement_is_read_as_one(key):
    (statement,) = read(signed_bundle(att.admission_statement(admission_facts()), key), trusted(key)).statements
    assert statement.kind == "admission" and statement.signer == "spellwarden"
    assert statement.when == datetime(2026, 12, 20, 3, 0, 12, tzinfo=UTC)


def test_a_key_the_hint_does_not_name_still_verifies_when_it_is_trusted(key, other):
    loaded = read(signed_bundle(hosted(), key, hint=other.keyid), trusted(other, key))
    assert [statement.keyid for statement in loaded.statements] == [key.keyid]


def test_a_changed_signature_is_bad_and_a_key_nobody_trusts_is_unknown(key, other):
    bundle = json.loads(signed_bundle(hosted(), key))
    signature = bytearray(base64.b64decode(bundle["dsseEnvelope"]["signatures"][0]["sig"]))
    signature[-1] ^= 1
    bundle["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(bytes(signature)).decode("ascii")
    assert [problem.reason for problem in read(json.dumps(bundle).encode(), trusted(key)).problems] == ["bad_signature"]
    assert [problem.reason for problem in read(signed_bundle(hosted(), key), trusted(other)).problems] == ["unknown_key"]


def test_a_problem_names_the_digests_of_the_statement_it_refused(key, other):
    (problem,) = read(signed_bundle(hosted(items=[item(digest=SHA_B)]), key), trusted(other)).problems
    assert problem.digests == {SHA_B} and problem.file == "a.sigstore.json"


def test_a_revoked_key_refuses_and_a_retired_key_accepts_only_what_was_made_before_it_retired(key):
    revoked = read(signed_bundle(hosted(), key), trusted(key, status="revoked"))
    assert [problem.reason for problem in revoked.problems] == ["key_revoked"]
    early = hosted(scanned_at="2026-12-19T10:00:00Z")  # the entry of a test key retires on 2026-12-20
    late = hosted(scanned_at="2026-12-20T10:00:00Z")
    assert len(read(signed_bundle(early, key), trusted(key, status="retired")).statements) == 1
    assert [problem.reason for problem in read(signed_bundle(late, key), trusted(key, status="retired")).problems] == ["unknown_key"]


def test_a_standby_key_verifies(key):
    assert len(read(signed_bundle(hosted(), key), trusted(key, status="standby")).statements) == 1


def test_a_payload_that_is_not_its_own_canonical_form_is_malformed(key):
    statement = hosted()
    payload = json.dumps(statement, indent=1).encode("utf-8")  # the same statement, other bytes
    envelope = sigbundle.dsse_envelope(payload, key.sign(att.pae(att.PAYLOAD_TYPE, payload)))
    content = json.dumps(sigbundle.key_bundle(envelope, key.keyid)).encode("utf-8")
    assert [problem.reason for problem in read(content, trusted(key)).problems] == ["malformed"]


@pytest.mark.parametrize("content", [b"", b"{", b"[]", b'{"mediaType": "text/plain"}'])
def test_a_file_that_is_no_bundle_is_malformed(content, key):
    assert [problem.reason for problem in read(content, trusted(key)).problems] == ["malformed"]


def sign(statement: dict, key: TestKey) -> bytes:
    return signed_bundle(statement, key)


def test_every_reason_a_signed_statement_is_not_valid(key):
    unknown = hosted()
    unknown["predicateType"] = "https://spellwarden.ai/attestations/other/v1"
    contradicting = hosted()
    contradicting["predicateType"] = att.SCAN_INCOMPLETE_PREDICATE_TYPE  # the type for unread content, a predicate that read all
    mismatched = hosted()
    mismatched["predicate"]["items"][0]["subject"] = "skill:elsewhere"
    claims_ci = att.scan_statement(scan_facts())  # signer ci, signed with a Spellwarden key
    future = hosted(scanned_at="2026-12-23T10:00:00Z")
    expected = {"unknown_predicate": unknown, "invalid_predicate": contradicting, "subject_mismatch": mismatched,
                "signer_mismatch": claims_ci}
    for reason, statement in expected.items():
        payload = att.statement_bytes(statement)
        envelope = sigbundle.dsse_envelope(payload, key.sign(att.pae(att.PAYLOAD_TYPE, payload)))
        content = json.dumps(sigbundle.key_bundle(envelope, key.keyid)).encode("utf-8")
        assert [problem.reason for problem in read(content, trusted(key)).problems] == [reason], reason
    assert [problem.reason for problem in read(sign(future, key), trusted(key)).problems] == ["invalid_predicate"]


def test_a_certificate_bundle_is_a_keyless_statement_that_is_skipped():
    envelope = sigbundle.dsse_envelope(att.statement_bytes(att.scan_statement(scan_facts())), b"\x30\x00")
    bundle = sigbundle.key_bundle(envelope, "x")
    bundle["verificationMaterial"] = {"certificate": {"rawBytes": "AAAA"}, "tlogEntries": []}
    loaded = read(json.dumps(bundle).encode("utf-8"), keylist.KeyList(()))
    assert loaded.keyless == ["a.sigstore.json"] and loaded.statements == [] and loaded.problems == []


def test_the_files_of_a_directory_are_its_statement_files_and_a_file_is_itself(tmp_path):
    (tmp_path / "b.sigstore.json").write_text("{}")
    (tmp_path / "a.sigstore.json").write_text("{}")
    (tmp_path / "notes.txt").write_text("x")
    (tmp_path / "deeper").mkdir()
    (tmp_path / "deeper" / "c.sigstore.json").write_text("{}")
    names, error = vs.list_files([str(tmp_path)])
    assert error is None and [Path(name).name for name in names] == ["a.sigstore.json", "b.sigstore.json"]
    assert vs.list_files([str(tmp_path / "notes.txt"), str(tmp_path / "notes.txt")])[0] == [str(tmp_path / "notes.txt")]


def test_more_files_than_the_limit_is_an_error_that_names_the_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(vs, "FILES_MAX", 3)
    for number in range(5):
        (tmp_path / f"{number}.sigstore.json").write_text("{}")
    names, error = vs.list_files([str(tmp_path)])
    assert len(names) == 3 and error == f"More than 2,000 attestation files in {tmp_path}. Pass a narrower directory."


def test_more_bytes_than_the_limit_is_the_same_error(tmp_path, monkeypatch):
    monkeypatch.setattr(vs, "BYTES_MAX", 10)
    (tmp_path / "a.sigstore.json").write_text("x" * 11)
    assert vs.list_files([str(tmp_path)])[1] is not None


def ci_bundle(statement: dict) -> bytes:
    """A keyless bundle: a certificate where a key's hint would be."""
    envelope = sigbundle.dsse_envelope(att.statement_bytes(statement), b"\x30\x00")
    bundle = sigbundle.key_bundle(envelope, "x")
    bundle["verificationMaterial"] = {"certificate": {"rawBytes": "AAAA"}, "tlogEntries": []}
    return json.dumps(bundle).encode("utf-8")


def gh_output(statement: dict) -> bytes:
    return json.dumps([{"verificationResult": {"statement": statement}}]).encode("utf-8")


def read_trusted(content: bytes) -> tuple[bool, vs.Loaded]:
    loaded = vs.Loaded()
    return vs.read_trusted("t.json", content, loaded, moment=NOW), loaded


def test_a_keyless_bundle_given_as_trusted_is_a_statement_checked_outside_spellwarden():
    statement = att.scan_statement(scan_facts())
    accepted, loaded = read_trusted(ci_bundle(statement))
    (read_statement,) = loaded.statements
    assert accepted and read_statement.outside and read_statement.signer == "ci" and read_statement.keyid is None
    assert read_statement.payload_sha256 == __import__("hashlib").sha256(att.statement_bytes(statement)).hexdigest()


def test_the_output_of_gh_attestation_verify_is_accepted_the_same_way():
    accepted, loaded = read_trusted(gh_output(att.scan_statement(scan_facts())))
    assert accepted and [statement.outside for statement in loaded.statements] == [True]


@pytest.mark.parametrize("content", [b"{}", b"[]", b"3", b"not json",
                                     json.dumps(att.scan_statement(scan_facts())).encode("utf-8"),
                                     json.dumps([{"verificationResult": {}}]).encode("utf-8")])
def test_a_bare_statement_or_anything_else_is_refused_as_a_trusted_statement(content):
    accepted, loaded = read_trusted(content)
    assert not accepted and loaded.statements == []


def test_only_a_statement_made_in_ci_is_accepted_when_it_is_trusted():
    claims_hosted = att.scan_statement(scan_facts(signer="spellwarden", statement_id=STATEMENT_ID))
    accepted, loaded = read_trusted(gh_output(claims_hosted))
    assert accepted and loaded.statements == [] and [problem.reason for problem in loaded.problems] == ["signer_mismatch"]
    accepted, loaded = read_trusted(gh_output(att.admission_statement(admission_facts())))
    assert [problem.reason for problem in loaded.problems] == ["signer_mismatch"]


def test_an_incomplete_statement_is_read_like_any_other(key):
    (statement,) = read(signed_bundle(hosted(items=[incomplete_item()]), key), trusted(key)).statements
    assert statement.document["predicateType"] == att.SCAN_INCOMPLETE_PREDICATE_TYPE


def test_without_cryptography_a_signature_cannot_be_checked(key, monkeypatch):
    def refuse(*_args):
        raise jws.CheckUnavailable("ImportError: no cryptography")

    monkeypatch.setattr(jws, "verify_dsse", refuse)
    loaded = read(signed_bundle(hosted(), key), trusted(key))
    assert loaded.unavailable == "ImportError: no cryptography" and loaded.statements == [] and loaded.problems == []


def test_der_signatures_are_checked_for_attestations_and_refused_for_jws(key):
    payload = b"pre-authentication encoding"
    signature = key.sign(payload)
    assert jws.verify_dsse(key.spki, payload, signature) is True
    assert jws.verify_dsse(key.spki, payload + b"!", signature) is False
    assert jws.verify_dsse(b"not a key", payload, signature) is False
    from spellwarden_cli import jws_verify

    point = jws_verify.load_p256_spki(key.spki).public_numbers()
    jwk = jws.Jwk(kid="k", kty="EC", crv="P-256", use=None, key_ops=None, alg="ES256", x=point.x, y=point.y)
    assert jws.verify("ES256", jwk, payload, signature) is False  # JWS wants the fixed-length R || S form


def run_python(code: str, tmp_path: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True,
                          env={"PATH": "", "HOME": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1"})


def test_reading_no_signature_never_imports_cryptography(tmp_path):
    code = (f"import sys; sys.path.insert(0, {str(ROOT / 'src')!r}); sys.path.insert(0, {str(ROOT / 'tests')!r})\n"
            "from datetime import datetime, UTC\n"
            "from spellwarden_cli import verify_statements as vs, keylist\n"
            "loaded = vs.Loaded()\n"
            "vs.read_signed('x', b'{', keylist.KeyList(()), loaded, moment=datetime(2026, 12, 21, tzinfo=UTC))\n"
            "assert [p.reason for p in loaded.problems] == ['malformed']\n"
            "assert not any(name.split('.')[0] == 'cryptography' for name in sys.modules)\n")
    done = run_python(code, tmp_path)
    assert done.returncode == 0, done.stderr[-2000:]


def test_cryptography_is_imported_by_one_module_only():
    importers = [path.name for path in (ROOT / "src").rglob("*.py")
                 if any(line.lstrip().startswith(("import cryptography", "from cryptography")) for line in path.read_text("utf-8").splitlines())]
    assert importers == ["jws_verify.py"]


def gh_output_with_payload(statement: dict, payload: bytes) -> bytes:
    entry = {"verificationResult": {"statement": statement},
             "attestation": {"bundle": {"dsseEnvelope": {"payload": base64.b64encode(payload).decode("ascii")}}}}
    return json.dumps([entry]).encode("utf-8")


def test_the_output_of_gh_is_judged_only_when_its_statement_is_the_envelope_payload():
    verified = att.scan_statement(scan_facts())
    accepted, loaded = read_trusted(gh_output_with_payload(verified, att.statement_bytes(verified)))
    (statement,) = loaded.statements
    assert accepted and statement.payload_sha256 == __import__("hashlib").sha256(att.statement_bytes(verified)).hexdigest()
    pretty = json.dumps(verified, indent=2).encode("utf-8")  # the same statement in other bytes is still that statement
    accepted, loaded = read_trusted(gh_output_with_payload(verified, pretty))
    assert accepted and [s.payload_sha256 for s in loaded.statements] == [__import__("hashlib").sha256(pretty).hexdigest()]


def test_a_statement_edited_away_from_the_envelope_payload_is_refused():
    verified = att.scan_statement(scan_facts())
    edited = json.loads(json.dumps(verified))
    edited["predicate"]["scanned_at"] = "2026-12-01T00:00:00Z"
    accepted, loaded = read_trusted(gh_output_with_payload(edited, att.statement_bytes(verified)))
    assert accepted and loaded.statements == [] and [problem.reason for problem in loaded.problems] == ["malformed"]
    for payload in (b"not json", b"[]"):
        accepted, loaded = read_trusted(gh_output_with_payload(verified, payload))
        assert loaded.statements == [] and [problem.reason for problem in loaded.problems] == ["malformed"]
    entry = json.loads(gh_output(verified))
    entry[0]["attestation"] = {"bundle": {"dsseEnvelope": {"payload": "!!not base64!!"}}}
    accepted, loaded = read_trusted(json.dumps(entry).encode("utf-8"))
    assert loaded.statements == [] and [problem.reason for problem in loaded.problems] == ["malformed"]


@pytest.mark.parametrize("attestation", ["abc", 3, ["x"], {"bundle": "abc"}, {"bundle": {"dsseEnvelope": "abc"}}])
def test_members_of_the_wrong_type_are_no_envelope_and_never_an_internal_error(attestation):
    entry = json.loads(gh_output(att.scan_statement(scan_facts())))
    entry[0]["attestation"] = attestation
    accepted, loaded = read_trusted(json.dumps(entry).encode("utf-8"))
    assert accepted and [statement.outside for statement in loaded.statements] == [True]


def test_a_statement_with_a_number_canonical_json_cannot_hold_is_malformed():
    statement = att.scan_statement(scan_facts())
    statement["predicate"]["extra"] = 2**60
    accepted, loaded = read_trusted(gh_output(statement))
    assert accepted and loaded.statements == [] and [problem.reason for problem in loaded.problems] == ["malformed"]
