"""What `scan --save-attestations` asks Spellwarden for, and what a bundle it answers must be before it gets a file name. The bundle
is a remote party's: it is refused unless it is the statement asked for, and no part of it reaches a name or an error unchecked."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re

import pytest
from attestation_support import SHA_A, SHA_B, TestKey, admission_facts, incomplete_item, item, scan_facts, signed_bundle

from spellwarden_scan import attestation as att
from spellwarden_scan import sigbundle
from spellwarden_scan.jcs import jcs_canonicalize

from spellwarden_cli import attestation_files, verify
from spellwarden_cli.attestation_files import InvalidBundle, NamedFile, Wanted, admission_file, lies_inside, scan_file, wanted
from spellwarden_cli.identities import _Candidate

SCAN_ID = "att_" + "b" * 26
OTHER_ID = "att_" + "c" * 26
SERVER = hashlib.sha256(b"https://tools.example.com/mcp").hexdigest()
COMMAND = "cmd:npx @acme/tools@1.2.3"
PLUGIN = "git:https://github.com/acme/tools@" + "ab" * 20
FILE_NAME = r"spellwarden-(admission|scan)-[a-z-]+-[a-z0-9-]{1,40}-[0-9a-f]{12}-[0-9]{8}\.sigstore\.json"


@pytest.fixture(scope="module")
def key() -> TestKey:
    return TestKey()


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def candidate(kind: str, item_key: str, identity: str | None) -> _Candidate:
    return _Candidate(kind, item_key.partition("#")[0], None, item_key.rpartition("#")[2], item_key, identity)


def asked(kind: str = "skill", identity: str = SHA_A, digest: str = SHA_A, statement_kind: str = "skill") -> Wanted:
    return Wanted(kind, identity, digest, statement_kind, ("skills/deploy",))


def admission(**over) -> dict:
    return att.admission_statement(admission_facts(**over))


def hosted_scan(items=None, **over) -> dict:
    """The statement Spellwarden signs for a scan it made."""
    return att.scan_statement(scan_facts(items, **{"signer": "spellwarden", "statement_id": SCAN_ID, **over}))


def text(statement: dict, key: TestKey) -> str:
    """The answer's member for `statement`: the text of its bundle file."""
    return signed_bundle(statement, key).decode("utf-8")


def unsigned(payload: bytes | dict) -> str:
    """A bundle of any payload, one no writer of this repository makes included. A dict is written in its canonical form. The
    signature is not one: nothing here may depend on it."""
    raw = jcs_canonicalize(payload) if isinstance(payload, dict) else payload
    return json.dumps(sigbundle.key_bundle(sigbundle.dsse_envelope(raw, b"no signature"), "spellwarden-0123456789abcdef"))


def changed(statement: dict, change) -> dict:
    copy = json.loads(json.dumps(statement))  # a statement shares its settings with the facts every test starts from
    change(copy)
    return copy


def values_of(value: object) -> set[str]:
    """Every string value in an answer, with those of the statement in its payload."""
    if isinstance(value, dict):
        return set().union(*(values_of(member) for member in value.values()))
    if isinstance(value, list):
        return set().union(*(values_of(member) for member in value))
    if not isinstance(value, str):
        return set()
    found = {value}
    try:
        inner = json.loads(value)
    except ValueError:
        try:
            inner = json.loads(base64.b64decode(value, validate=True))
        except ValueError:
            inner = None
    return found | values_of(inner) if isinstance(inner, (dict, list)) else found


def refused(call) -> str:
    """The text of the refusal. An error that quotes the answer must not come along in the traceback either."""
    with pytest.raises(InvalidBundle) as caught:
        call()
    assert caught.value.__cause__ is None and (caught.value.__context__ is None or caught.value.__suppress_context__)
    return str(caught.value)


# --- what is asked for ----------------------------------------------------------------------------------------------------------

def test_each_kind_is_asked_for_by_its_wire_name_with_the_digest_its_admission_names():
    rows = [candidate("skill", "skills/deploy", SHA_A), candidate("server", ".mcp.json#tools", SERVER),
            candidate("stdio", ".mcp.json#local", COMMAND), candidate("plugin", ".claude/settings.json#lint", PLUGIN),
            candidate("marketplace", ".claude/settings.json#acme", PLUGIN)]
    found, left = wanted(rows)
    assert left == ()
    assert set(found) == {
        Wanted("skill", SHA_A, SHA_A, "skill", ("skills/deploy",)),
        Wanted("server", SERVER, SERVER, "mcp-server", (".mcp.json#tools",)),
        Wanted("command", COMMAND, sha256(COMMAND), "mcp-command", (".mcp.json#local",)),
        Wanted("plugin", PLUGIN, sha256(PLUGIN), "plugin", (".claude/settings.json#lint",)),
        Wanted("marketplace", PLUGIN, sha256(PLUGIN), "marketplace", (".claude/settings.json#acme",))}


def test_two_entries_of_one_identity_are_asked_for_once():
    rows = [candidate("server", "z/.mcp.json#tools", SERVER), candidate("server", ".mcp.json#tools", SERVER),
            candidate("server", ".mcp.json#tools", SERVER)]
    assert wanted(rows) == ((Wanted("server", SERVER, SERVER, "mcp-server", (".mcp.json#tools", "z/.mcp.json#tools")),), ())


def test_the_order_is_stable():
    rows = [candidate("stdio", ".mcp.json#a", COMMAND), candidate("skill", "skills/b", SHA_B), candidate("skill", "skills/a", SHA_A),
            candidate("server", ".mcp.json#c", SERVER), candidate("marketplace", "s.json#d", PLUGIN), candidate("skill", "z", None),
            candidate("skill", "y", None)]
    found, left = wanted(rows)
    assert [(one.kind, one.identity) for one in found] == [
        ("command", COMMAND), ("marketplace", PLUGIN), ("server", SERVER), ("skill", SHA_A), ("skill", SHA_B)]
    assert left == ("y", "z")
    assert wanted(reversed(rows)) == (found, left)


def test_what_has_no_identity_or_too_long_a_one_is_not_asked_for():
    longest = "cmd:npx " + "a" * 1016
    assert len(longest) == attestation_files.IDENTITY_MAX == 1024
    rows = [candidate("stdio", ".mcp.json#fits", longest), candidate("stdio", ".mcp.json#long", longest + "a"),
            candidate("stdio", ".mcp.json#unpinned", None), candidate("stdio", ".mcp.json#un\u200bpinned", None)]
    found, left = wanted(rows)
    assert [one.items for one in found] == [(".mcp.json#fits",)]
    assert left == (".mcp.json#long", ".mcp.json#unpinned")


def test_nothing_to_ask_for_is_two_empty_answers():
    assert wanted([]) == ((), ())


# --- the names --------------------------------------------------------------------------------------------------------------------

def test_an_admission_is_named_by_its_kind_name_digest_and_day(key):
    answered = text(admission(), key)
    named, scan = admission_file(answered, asked(), "acme")
    assert named == NamedFile("spellwarden-admission-skill-deploy-aaaaaaaaaaaa-20261220.sigstore.json", answered.encode("utf-8"))
    assert scan is None


@pytest.mark.parametrize(("subject", "row", "name"), [
    (f"mcp-server:{SERVER}", asked("server", SERVER, SERVER, "mcp-server"), f"mcp-server-{SERVER[:40]}-{SERVER[:12]}"),
    ("mcp-command:npx @acme/tools@1.2.3", asked("command", COMMAND, sha256(COMMAND), "mcp-command"),
     f"mcp-command-npx-acme-tools-1-2-3-{sha256(COMMAND)[:12]}"),
    ("plugin:https://github.com/acme/tools", asked("plugin", PLUGIN, sha256(PLUGIN), "plugin"),
     f"plugin-https-github-com-acme-tools-{sha256(PLUGIN)[:12]}"),
    ("marketplace:https://github.com/acme/tools", asked("marketplace", PLUGIN, sha256(PLUGIN), "marketplace"),
     f"marketplace-https-github-com-acme-tools-{sha256(PLUGIN)[:12]}"),
])
def test_an_admission_of_every_other_kind_has_its_name(key, subject, row, name):
    statement = admission(subject=subject, digest=row.digest, subject_kind=row.statement_kind)
    assert admission_file(text(statement, key), row, "acme")[0].name == f"spellwarden-admission-{name}-20261220.sigstore.json"


@pytest.mark.parametrize(("facts", "expected"), [
    ({"scan_statement_id": SCAN_ID}, SCAN_ID), ({"scan_statement_id": None}, None), ({}, None), ({"scan_statement_id": 7}, None),
    ({"scan_statement_id": [SCAN_ID]}, None),
])
def test_an_admission_gives_the_id_of_the_scan_statement_it_names(key, facts, expected):
    assert admission_file(text(admission(facts=facts), key), asked(), "acme")[1] == expected


def test_a_scan_statement_is_named_by_the_item_of_its_first_subject(key):
    uploaded = hosted_scan([item("upload:deploy.zip", SHA_B, kind="upload", name="deploy.zip", digest_form="file-sha256-v1"),
                            item("skill:deploy", SHA_A, name="Deploy Prod")])
    answered = text(uploaded, key)
    assert scan_file(answered, SCAN_ID) == NamedFile(
        "spellwarden-scan-skill-deploy-prod-aaaaaaaaaaaa-20261221.sigstore.json", answered.encode("utf-8"))


def test_a_scan_that_did_not_read_everything_is_kept_under_the_same_rule(key):
    statement = hosted_scan([incomplete_item()])
    assert statement["predicateType"] == att.SCAN_INCOMPLETE_PREDICATE_TYPE
    assert scan_file(text(statement, key), SCAN_ID).name == "spellwarden-scan-skill-big-bbbbbbbbbbbb-20261221.sigstore.json"


@pytest.mark.parametrize(("name", "short"), [
    ("deploy", "deploy"), ("Deploy  Prod_2", "deploy-prod-2"), ("--x--", "x"), ("../../etc/passwd", "etc-passwd"), ("C:\\x", "c-x"),
    ("/etc/cron.d/x", "etc-cron-d-x"), ("con", "con"), ("NUL\0", "nul"), ("deploy.sigstore.json\n", "deploy-sigstore-json"),
    ("", "item"), ("...", "item"), ("\u0645\u0647\u0627\u0631\u0629", "item"), ("a" * 40, "a" * 40), ("a" * 41, "a" * 40),
    ("a" * 39 + "-b", "a" * 39), ("-" * 50 + "b", "b"),
])
def test_the_short_name_rule(key, name, short):
    named, _scan = admission_file(text(admission(subject=f"skill:{name}"), key), asked(), "acme")
    assert named.name == f"spellwarden-admission-skill-{short}-aaaaaaaaaaaa-20261220.sigstore.json"
    scanned = scan_file(text(hosted_scan([item(name=name)]), key), SCAN_ID)
    assert scanned.name == f"spellwarden-scan-skill-{short}-aaaaaaaaaaaa-20261221.sigstore.json"
    assert re.fullmatch(FILE_NAME, named.name) and re.fullmatch(FILE_NAME, scanned.name)


def test_a_name_that_is_not_of_the_form_is_never_returned():
    """The dates are matched by a pattern that takes the digits of every script, so the name is checked once more as a whole."""
    fullwidth = "\uff12\uff10\uff12\uff16-12-20T03:00:12Z"
    signed = changed(admission(), lambda one: one["predicate"].update(issued_at=fullwidth))
    assert att.check_statement(signed) == []
    refused(lambda: admission_file(unsigned(signed), asked(), "acme"))
    scanned = changed(hosted_scan(), lambda one: one["predicate"].update(scanned_at=fullwidth))
    assert att.check_statement(scanned) == []
    refused(lambda: scan_file(unsigned(scanned), SCAN_ID))


def test_two_items_of_one_name_have_two_files(key):
    first = admission_file(text(admission(), key), asked(), "acme")[0]
    second = admission_file(text(admission(digest=SHA_B), key), asked(identity=SHA_B, digest=SHA_B), "acme")[0]
    assert (first.name, second.name) == ("spellwarden-admission-skill-deploy-aaaaaaaaaaaa-20261220.sigstore.json",
                                         "spellwarden-admission-skill-deploy-bbbbbbbbbbbb-20261220.sigstore.json")
    scans = [scan_file(text(hosted_scan([item(digest=digest)]), key), SCAN_ID).name for digest in (SHA_A, SHA_B)]
    assert scans == ["spellwarden-scan-skill-deploy-aaaaaaaaaaaa-20261221.sigstore.json",
                     "spellwarden-scan-skill-deploy-bbbbbbbbbbbb-20261221.sigstore.json"]
    again = text(admission(), key)
    assert admission_file(again, asked(), "acme") == admission_file(again, asked(), "acme")


def test_two_probed_servers_of_one_name_and_tool_list_get_one_scan_file_name(key):
    """One server at two addresses: the digest is the tool list's, so the name cannot tell the two statements apart. Whoever writes
    the files has to see it."""
    def scanned(address: str, statement_id: str) -> NamedFile:
        row = item(f"mcp-server:{sha256(address)}", SHA_A, kind="mcp-server", name="github", digest_form="spellwarden-tools-v1",
                   identity=sha256(address))
        return scan_file(text(hosted_scan([row], statement_id=statement_id), key), statement_id)

    first, second = scanned("https://a.example.com/mcp", SCAN_ID), scanned("https://b.example.com/mcp", OTHER_ID)
    assert first.name == second.name == "spellwarden-scan-mcp-server-github-aaaaaaaaaaaa-20261221.sigstore.json"
    assert first.content != second.content


def test_the_content_is_the_answered_text_byte_for_byte(key):
    document = json.loads(text(admission(), key))
    document["note"] = "caf\u00e9"
    answered = json.dumps(document, indent=3, ensure_ascii=False) + "\r\n\n"
    assert admission_file(answered, asked(), "acme")[0].content == answered.encode("utf-8")


def test_a_signature_is_not_judged_here():
    """`verify` checks signatures, with the keys and the day its reader chooses. This says nothing about trust."""
    assert admission_file(unsigned(admission()), asked(), "acme")[0].name.startswith("spellwarden-admission-skill-deploy-")
    assert scan_file(unsigned(hosted_scan()), SCAN_ID).name.startswith("spellwarden-scan-skill-deploy-")


# --- what is refused ---------------------------------------------------------------------------------------------------------------

def certificate(statement: dict) -> str:
    document = json.loads(unsigned(statement))
    document["verificationMaterial"] = {"certificate": {"rawBytes": "AAAA"}, "tlogEntries": []}
    return json.dumps(document)


def other_order(statement: dict) -> str:
    backwards = dict(reversed(list(statement.items())))
    return unsigned(json.dumps(backwards, separators=(",", ":")).encode("utf-8"))


def two_values(statement: dict) -> str:
    return unsigned(jcs_canonicalize(statement).replace(b'"_type":', b'"_type":"https://in-toto.io/Statement/v0","_type":', 1))


def nested(depth: int) -> dict:
    value: dict = {}
    for _ in range(depth):
        value = {"in": value}
    return value


def padded(answered: str, size: int) -> str:
    return answered + " " * (size - len(answered))


def two_subjects() -> dict:
    return changed(admission(), lambda one: one["subject"].append({"name": "skill:notes", "digest": {"sha256": SHA_B}}))


def digits_for_a_digest(statement: dict) -> str:
    """`statement` of the digest 111... with a JSON number in its place, which reads like a digest once it is turned into text."""
    return unsigned(jcs_canonicalize(statement).replace(b'"' + b"1" * 64 + b'"', b"1" * 64))


def past_every_double(statement: dict) -> str:
    """A whole number that readers round differently, where any value may stand: it has no canonical form."""
    written = jcs_canonicalize(changed(statement, lambda one: one["predicate"]["facts"].update(open_counts={"low": 77777})))
    return unsigned(written.replace(b"77777", b"9007199254740993"))


BAD_ADMISSIONS = {
    "a JSON object": lambda: json.loads(unsigned(admission())),
    "a list": lambda: [unsigned(admission())],
    "a number": lambda: 20261220,
    "null": lambda: None,
    "not JSON": lambda: "spellwarden-admission",
    "nothing": lambda: "",
    "a lone surrogate": lambda: unsigned(admission()) + "\ud800",
    "more than 1 MiB": lambda: padded(unsigned(admission()), 2**20 + 1),
    "a byte-order mark": lambda: "\ufeff" + unsigned(admission()),
    "a certificate": lambda: certificate(admission()),
    "another key order": lambda: other_order(admission()),
    "a duplicate key": lambda: two_values(admission()),
    "white space in the payload": lambda: unsigned(jcs_canonicalize(admission()) + b"\n"),
    "a payload that is no object": lambda: unsigned(b"[]"),
    "a payload that is not JSON": lambda: unsigned(b"\xff"),
    "a deeply nested payload": lambda: unsigned(changed(admission(), lambda one: one["predicate"].update(facts=nested(40)))),
    "a missing member": lambda: unsigned(changed(admission(), lambda one: one["predicate"].pop("valid_until"))),
    "a scan": lambda: unsigned(hosted_scan()),
    "another digest": lambda: unsigned(admission(digest=SHA_B)),
    "another kind": lambda: unsigned(admission(subject_kind="plugin")),
    "another organisation": lambda: unsigned(admission(organisation={"id": "1", "slug": "acme-other", "name": "Acme"})),
    "two subjects": lambda: unsigned(two_subjects()),
    "a digest that is a number": lambda: digits_for_a_digest(admission(digest="1" * 64)),
    "a number without a canonical form": lambda: past_every_double(admission()),
    "a day without a time": lambda: unsigned(changed(admission(), lambda one: one["predicate"].update(issued_at="2026-12-20"))),
    "a path for a date": lambda: unsigned(changed(admission(), lambda one: one["predicate"].update(issued_at="../../../../x"))),
    "a day that is none": lambda: unsigned(
        changed(admission(), lambda one: one["predicate"].update(issued_at="2026-13-45T00:00:00Z"))),
}


@pytest.mark.parametrize("case", BAD_ADMISSIONS)
def test_an_admission_that_is_not_the_one_asked_for_is_refused(case):
    answered = BAD_ADMISSIONS[case]()
    row = asked(identity="1" * 64, digest="1" * 64) if case == "a digest that is a number" else asked()
    said = refused(lambda: admission_file(answered, row, "acme"))
    assert said and not [value for value in values_of(answered) if value and value in said]


def test_what_a_verifier_reads_is_accepted_up_to_its_limits():
    whole = padded(unsigned(admission(facts={**nested(28), "curation_score": 8.5})), 2**20)
    assert len(whole) == sigbundle.BUNDLE_MAX_BYTES
    assert len(admission_file(whole, asked(), "acme")[0].content) == 2**20


def without_first_entry() -> dict:
    statement = hosted_scan([item("skill:deploy", SHA_A), item("upload:deploy.zip", SHA_B, kind="upload", name="deploy.zip")])
    return changed(statement, lambda one: one["predicate"]["items"].pop(0))


BAD_SCANS = {
    "another id": (lambda: unsigned(hosted_scan(statement_id=OTHER_ID)), SCAN_ID),
    "an admission that names no scan": (lambda: unsigned(hosted_scan()), None),
    "a statement made in CI": (lambda: unsigned(att.scan_statement(scan_facts())), None),
    "a statement made in CI for a named scan": (lambda: unsigned(att.scan_statement(scan_facts())), SCAN_ID),
    "an admission": (lambda: unsigned(admission(statement_id=SCAN_ID)), SCAN_ID),
    "a type that contradicts the content": (lambda: unsigned(
        changed(hosted_scan([incomplete_item()]), lambda one: one.update(predicateType=att.SCAN_PREDICATE_TYPE))), SCAN_ID),
    "a first subject without an entry": (lambda: unsigned(without_first_entry()), SCAN_ID),
    "a digest that is a number": (lambda: digits_for_a_digest(hosted_scan([item(digest="1" * 64)])), SCAN_ID),
    "a JSON object": (lambda: json.loads(unsigned(hosted_scan())), SCAN_ID),
    "a certificate": (lambda: certificate(hosted_scan()), SCAN_ID),
    "another key order": (lambda: other_order(hosted_scan()), SCAN_ID),
    "more than 1 MiB": (lambda: padded(unsigned(hosted_scan()), 2**20 + 1), SCAN_ID),
}


@pytest.mark.parametrize("case", BAD_SCANS)
def test_a_scan_statement_the_admission_does_not_name_is_refused(case):
    make, statement_id = BAD_SCANS[case]
    answered = make()
    said = refused(lambda: scan_file(answered, statement_id))
    assert said and not [value for value in values_of(answered) if value and value in said]


# --- a path in a scanned folder ----------------------------------------------------------------------------------------------------

def test_the_path_test_is_verifys(tmp_path, monkeypatch):
    folder = tmp_path / "skills" / "deploy"
    folder.mkdir(parents=True)
    (tmp_path / "skills" / "deploy-old").mkdir()
    root = str(tmp_path)
    assert lies_inside(str(folder), "skills/deploy", root)
    assert lies_inside(str(folder / "attestations" / "new"), "skills/deploy", root)
    assert not lies_inside(str(tmp_path / "skills" / "deploy-old" / "x.sigstore.json"), "skills/deploy", root)
    assert not lies_inside(str(tmp_path / "skills"), "skills/deploy", root)
    assert not lies_inside(str(folder / ".." / ".." / "saved"), "skills/deploy", root)
    assert lies_inside(str(tmp_path / "saved"), ".", root) and lies_inside(root, ".", root)
    assert not lies_inside(str(tmp_path.parent / "saved"), ".", root)
    monkeypatch.chdir(folder)  # a relative path is the caller's, not the scan root's
    assert lies_inside("saved", "skills/deploy", root) and not lies_inside(os.path.join("..", "saved"), "skills/deploy", root)


def test_a_link_into_a_scanned_folder_lies_inside_it(tmp_path):
    (tmp_path / "skills" / "deploy").mkdir(parents=True)
    try:
        (tmp_path / "saved").symlink_to(tmp_path / "skills" / "deploy", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links cannot be created here")
    assert lies_inside(str(tmp_path / "saved" / "new"), "skills/deploy", str(tmp_path))
    assert lies_inside(str(tmp_path / "skills" / "deploy" / "x"), "saved", str(tmp_path))


def test_the_message_of_verify_is_the_one_a_scan_gives():
    assert verify.INSIDE == attestation_files.INSIDE == (
        "{file} lies inside {path}, so it is part of that content and changes its digest. Keep attestation files in a directory "
        "outside it.")
