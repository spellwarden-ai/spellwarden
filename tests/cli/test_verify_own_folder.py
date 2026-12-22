"""`spellwarden verify` given the skill's own folder: the item is `.`, and it is connected with a statement by its own name, the
`name` of its front matter or else the folder's, so a changed skill is `changed` as it is when the folder above is given. The
digest alone still decides what is `verified`. A local plugin's own folder has no second name: unchanged content is
`verified` by its digest there too, changed content is `missing`."""
from __future__ import annotations

import dataclasses
import hashlib
import json
from datetime import UTC, date, datetime
from pathlib import Path

import jsonschema
import pytest
from attestation_support import SHA_A, SHA_B, TestKey, admission_facts, item, key_list_bytes, scan_facts, signed_bundle
from conftest import write_tree
from verify_support import (
    HOSTED_ID, SKILL, hosted, key_file, scan_statement, skill_files, statuses, verify, write_signed,
)

from spellwarden_scan import attestation as att
from spellwarden_scan.frontmatter import FRONTMATTER_MAX_ALIASES

from spellwarden_cli import identities, keylist, run, verify_judge, verify_output, verify_statements
from spellwarden_cli.discover import discover
from spellwarden_cli.files import list_files
from spellwarden_cli.identities import Identified
from spellwarden_cli.settings import Settings
from spellwarden_cli.verify_judge import Options, Row

NOW = datetime(2026, 12, 21, 12, tzinfo=UTC)
VERIFY_SCHEMA = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "verify.schema.json").read_text(encoding="utf-8"))
SHA_C = "c" * 64


@pytest.fixture(scope="module")
def key() -> TestKey:
    return TestKey()


# --- the command ----------------------------------------------------------------------------------------------------------------

def hosted_scan(make_repo, run_cli, scratch: Path, files: dict[str, str]) -> dict:
    """The statement Spellwarden signs for a hosted scan of the skills in `files`: its subjects name each skill, not a path."""
    repo = make_repo(scratch / "scanned", files)
    return hosted(scan_statement(run_cli, repo / "skills", scratch))


@pytest.fixture
def attested(tmp_path, make_repo, run_cli, key) -> tuple[Path, Path, dict]:
    """`(statements folder, key list, statement)` of a hosted scan of the skill `deploy`."""
    scratch = tmp_path / "hosted"
    scratch.mkdir()
    statement = hosted_scan(make_repo, run_cli, scratch, skill_files("deploy"))
    assert [subject["name"] for subject in statement["subject"]] == ["skill:deploy"]
    directory = tmp_path / "attestations"
    write_signed(directory, statement, key)
    return directory, key_file(tmp_path, key), statement


def own(repo: Path) -> Path:
    return repo / "skills" / "deploy"


CHANGED = {"skills/deploy/SKILL.md": SKILL.format(name="deploy") + "Then stop.\n"}
SAME_NAME = {"skills/deploy/SKILL.md": SKILL.format(name="deploy").replace("Run it.", "Something else altogether."),
             "skills/deploy/refs/other.md": "Another skill.\n"}


@pytest.mark.parametrize(("files", "skill", "status", "exit_code"), [
    (skill_files("deploy"), "deploy", "verified", 0),
    (CHANGED, "deploy", "changed", 3),
    (skill_files("notes"), "notes", "missing", 3),
    (SAME_NAME, "deploy", "changed", 3),
], ids=["unchanged", "changed", "unattested", "same-named"])
def test_own_folder_and_parent_folder_answer_alike(attested, tmp_path, make_repo, run_cli, files, skill, status, exit_code):
    directory, keys, _statement = attested
    repo = make_repo(tmp_path / "repo", files)
    parent_code, parent = verify(run_cli, repo / "skills", directory, keys)
    own_code, itself = verify(run_cli, repo / "skills" / skill, directory, keys)
    assert (parent_code, statuses(parent)) == (exit_code, {skill: status})
    assert (own_code, statuses(itself)) == (exit_code, {".": status})


def test_a_changed_skill_given_as_its_own_folder_is_changed_with_exit_3(attested, tmp_path, make_repo, run_cli):
    directory, keys, _statement = attested
    repo = make_repo(tmp_path / "repo", CHANGED)
    code, report = verify(run_cli, own(repo), directory, keys)
    assert code == 3 and report["exit_code"] == 3 and report["errors"] == []
    (row,) = report["items"]
    assert (row["path"], row["name"], row["status"], row["statement"]) == (".", ".", "changed", None)
    jsonschema.Draft202012Validator(VERIFY_SCHEMA).validate(report)
    code, out, _err = run_cli(["verify", str(own(repo)), "--attestations", str(directory), "--keys", str(keys),
                               "--as-of", "2026-12-21"])
    assert code == 3 and "changed: skill .: Changed since the attestation" in out.splitlines()


def test_a_folder_of_another_name_is_connected_by_its_front_matter(attested, tmp_path, run_cli):
    directory, keys, _statement = attested
    folder = write_tree(tmp_path / "x1", {"SKILL.md": CHANGED["skills/deploy/SKILL.md"]})
    code, report = verify(run_cli, folder, directory, keys)
    assert code == 3 and statuses(report) == {".": "changed"}
    other = write_tree(tmp_path / "elsewhere" / "deploy", {"SKILL.md": SKILL.format(name="release")})  # a folder's name is no claim
    code, report = verify(run_cli, other, directory, keys)
    assert code == 3 and statuses(report) == {".": "missing"}


def test_two_statements_of_the_name_are_changed_and_one_with_the_digest_is_verified(attested, tmp_path, make_repo, run_cli, key):
    directory, keys, _statement = attested
    scratch = tmp_path / "second"
    scratch.mkdir()
    write_signed(directory, hosted_scan(make_repo, run_cli, scratch, SAME_NAME), key, "second.sigstore.json")
    changed = make_repo(tmp_path / "changed", CHANGED)
    assert statuses(verify(run_cli, own(changed), directory, keys)[1]) == {".": "changed"}
    unchanged = make_repo(tmp_path / "unchanged", skill_files("deploy"))
    code, report = verify(run_cli, own(unchanged), directory, keys)
    assert code == 0 and statuses(report) == {".": "verified"}


def test_a_bad_signature_or_a_revoked_key_never_makes_it_verified_or_changed(attested, tmp_path, make_repo, run_cli, key):
    directory, keys, statement = attested
    changed, unchanged = make_repo(tmp_path / "changed", CHANGED), make_repo(tmp_path / "unchanged", skill_files("deploy"))
    (tmp_path / "revoked").mkdir()
    revoked = key_file(tmp_path / "revoked", key, "revoked")
    forged = tmp_path / "forged"
    forged.mkdir()
    (forged / "scan.sigstore.json").write_bytes(signed_bundle(statement, TestKey(), hint=key.keyid))
    for folder, listed, reason in ((directory, revoked, "key_revoked"), (forged, keys, "bad_signature")):
        code, report = verify(run_cli, own(changed), folder, listed)
        assert code == 2 and statuses(report) == {".": "missing"}
        assert [error["code"] for error in report["errors"]] == ["attestation_invalid"]
        code, report = verify(run_cli, own(unchanged), folder, listed)
        assert code == 2 and [(row["status"], row["reason"]) for row in report["items"]] == [("invalid", reason)]


def test_a_ci_statement_of_the_repository_leaves_the_own_folder_missing(attested, tmp_path, make_repo, run_cli):
    directory, keys, _statement = attested
    for file in directory.iterdir():
        file.unlink()
    repo = make_repo(tmp_path / "repo", skill_files("deploy"))
    statement = scan_statement(run_cli, repo, tmp_path)
    assert [subject["name"] for subject in statement["subject"]] == ["skill:skills/deploy"]
    checked = tmp_path / "gh.json"
    checked.write_text(json.dumps([{"verificationResult": {"statement": statement}}]), encoding="utf-8")
    write_tree(repo, CHANGED)
    code, report = verify(run_cli, repo, directory, keys, "--trusted-statement", str(checked))
    assert code == 3 and statuses(report) == {"skills/deploy": "changed"}  # the statement itself is read and accepted
    for folder, path in ((repo / "skills", "deploy"), (own(repo), ".")):
        code, report = verify(run_cli, folder, directory, keys, "--trusted-statement", str(checked))
        assert code == 3 and statuses(report) == {path: "missing"}


def test_an_admission_of_the_name_reaches_the_own_folder_through_the_command(attested, tmp_path, make_repo, run_cli, key):
    _directory, keys, statement = attested
    admissions = tmp_path / "admissions"
    digest = statement["subject"][0]["digest"]["sha256"]
    write_signed(admissions, att.admission_statement(admission_facts(digest=digest)), key)
    changed, unchanged = make_repo(tmp_path / "changed", CHANGED), make_repo(tmp_path / "unchanged", skill_files("deploy"))
    required = ("--require", "admission", "--org")
    for repo, org, status, exit_code in ((unchanged, "acme", "verified", 0), (changed, "acme", "changed", 3),
                                         (changed, "other", "missing", 3), (unchanged, "other", "missing", 3)):
        code, report = verify(run_cli, own(repo), admissions, keys, *required, org)
        assert (code, statuses(report)) == (exit_code, {".": status})


PLUGIN = {"kit/.claude-plugin/plugin.json": json.dumps({"name": "other-name", "version": "1.0.0"}) + "\n",
          "kit/.claude-plugin/marketplace.json": json.dumps(
              {"name": "inner", "owner": {"name": "Acme"}, "plugins": [{"name": "listed", "source": "./"}]}) + "\n",
          "kit/commands/go.md": "---\ndescription: Goes.\n---\n\nGo.\n",
          ".claude-plugin/marketplace.json": json.dumps(
              {"name": "outer", "owner": {"name": "Acme"}, "plugins": [{"name": "listed", "source": "./kit"}]}) + "\n"}


def plugin_status(report: dict) -> list[tuple[str, str]]:
    return [(row["path"], row["status"]) for row in report["items"] if row["kind"] == "plugin-dir"]


def test_a_plugin_folder_given_itself_is_verified_by_its_digest_and_never_said_to_have_changed(tmp_path, make_repo, run_cli, key):
    """The second name is a skill's only, so changed content is `missing` there and `changed` when the folder above is given."""
    repo = make_repo(tmp_path / "repo", PLUGIN)
    statement = hosted(scan_statement(run_cli, repo, tmp_path))
    assert "plugin-dir:kit" in [subject["name"] for subject in statement["subject"]]
    write_signed(tmp_path / "att", statement, key)
    keys = key_file(tmp_path, key)
    changed = {"kit/commands/go.md": "---\ndescription: Goes.\n---\n\nGo on.\n"}
    for above, itself, content in (("verified", "verified", {}), ("changed", "missing", changed)):
        write_tree(repo, content)
        assert plugin_status(verify(run_cli, repo, tmp_path / "att", keys)[1]) == [("kit", above)]
        code, report = verify(run_cli, repo / "kit", tmp_path / "att", keys)
        assert plugin_status(report) == [(".", itself)]


def test_a_plugin_scanned_and_checked_as_its_own_folder_is_verified_until_it_changes(tmp_path, make_repo, run_cli, key):
    repo = make_repo(tmp_path / "repo", PLUGIN)
    keys = key_file(tmp_path, key)
    for name, folder, path in (("above", repo, "kit"), ("own", repo / "kit", ".")):
        scratch = tmp_path / name
        scratch.mkdir()
        write_signed(scratch / "att", hosted(scan_statement(run_cli, folder, scratch)), key)
        for (status, exit_code), content in ((("verified", 0), "Go.\n"), (("changed", 3), "Go on.\n")):
            write_tree(repo, {"kit/commands/go.md": f"---\ndescription: Goes.\n---\n\n{content}"})
            code, report = verify(run_cli, folder, scratch / "att", keys)
            assert (code, plugin_status(report)) == (exit_code, [(path, status)])
        write_tree(repo, PLUGIN)


def test_a_plugin_at_the_scan_root_has_the_digest_of_its_files(tmp_path, make_repo, run_cli):
    """Up to 1.44.0 it was the SHA-256 of nothing for every such plugin: no file is under a root named `.`."""
    kit = {path.removeprefix("kit/"): text for path, text in PLUGIN.items() if path.startswith("kit/")}
    other = {**kit, "commands/go.md": "---\ndescription: Goes.\n---\n\nGo on.\n", "skills/a/SKILL.md": SKILL.format(name="a")}
    digests = []
    for name, files in (("one", kit), ("two", other)):
        above = make_repo(tmp_path / name, {**{f"kit/{path}": text for path, text in files.items()},
                                            ".claude-plugin/marketplace.json": PLUGIN[".claude-plugin/marketplace.json"]})
        found = {(folder.name, subject["name"]): subject["digest"]["sha256"] for folder in (above, above / "kit")
                 for subject in scan_statement(run_cli, folder, tmp_path)["subject"] if subject["name"].startswith("plugin-dir:")}
        assert set(found) == {(name, "plugin-dir:kit"), ("kit", "plugin-dir:.")} and len(set(found.values())) == 1
        assert found["kit", "plugin-dir:."] in run_cli(["hash", str(above / "kit")])[1]
        digests.append(found["kit", "plugin-dir:."])
    assert len(set(digests)) == 2 and hashlib.sha256(b"").hexdigest() not in digests


def test_the_statement_and_the_reports_of_a_root_skill_are_what_they_were(attested, tmp_path, make_repo, run_cli):
    repo = make_repo(tmp_path / "zfolder", {"SKILL.md": SKILL.format(name="zsecond-name").replace("Does zsecond-name.", "Runs.")})
    statement = scan_statement(run_cli, repo, tmp_path)
    assert [subject["name"] for subject in statement["subject"]] == ["skill:."]
    assert [(entry["subject"], entry["name"]) for entry in statement["predicate"]["items"]] == [("skill:.", ".")]
    directory, keys, _statement = attested
    _code, verified = verify(run_cli, repo, directory, keys)
    assert run_cli(["lock", str(repo)])[0] == 0
    written = {"statement": json.dumps(statement), "verify": json.dumps(verified["items"]),
               "lock": (repo / ".spellwarden" / "lock.json").read_text(encoding="utf-8")}
    for form in ("json", "sarif", "markdown"):
        written[form] = run_cli(["scan", str(repo), "--format", form, "--no-telemetry", "--as-of", "2026-12-21"])[1]
    assert [form for form, text in written.items() if "zsecond-name" in text or '"alias"' in text] == []


# --- the name itself ------------------------------------------------------------------------------------------------------------

def identified_in(root: Path, files: dict[str, str]) -> list[Identified]:
    write_tree(root, files)
    found = discover(list_files(str(root), Settings(), git=""))
    options = run.ScanOptions(root=str(root), settings=Settings(), as_of=date(2026, 12, 21), env={})
    return list(identities.statement_identities(found, options, {}, ()).items)


REFUSED = "x: &a [1]\ny: [" + ", ".join(["*a"] * (FRONTMATTER_MAX_ALIASES + 1)) + "]\n"
TOKEN = "sk-test-" + "0123456789abcdefghijABCDEFGHIJ0123456789"


@pytest.mark.parametrize(("front_matter", "alias"), [
    ("name: deploy\n", "deploy"), ("name: '  deploy '\n", "deploy"), ('name: "de\\u202eploy"\n', "deploy"),
    ("name: " + "a" * 300 + "\n", "a" * 255), ("name: 7\n", "7"),
    ("description: No name.\n", "x1"), ("name: '  '\n", "x1"), ('name: "\\u200b"\n', "x1"), ("name: [deploy]\n", "x1"),
    ("name: deploy\n" + REFUSED, "x1"), ("name: deploy\n: [\n", "x1"),
], ids=["named", "spaces", "control", "long", "number", "none", "blank", "invisible", "list", "refused", "not-yaml"])
def test_the_front_matter_name_decides_and_the_folder_name_only_without_one(tmp_path, front_matter, alias):
    (row,) = identified_in(tmp_path / "x1", {"SKILL.md": f"---\n{front_matter}---\n\nRun it.\n"})
    assert (row.subject, row.name, row.folder, row.alias) == ("skill:.", ".", ".", alias)


def test_a_credential_in_the_name_is_masked(tmp_path):
    (row,) = identified_in(tmp_path / "x1", {"SKILL.md": f"---\nname: {TOKEN}\n---\n\nRun it.\n"})
    assert row.alias and TOKEN not in row.alias


def test_only_the_given_folder_itself_has_a_second_name(tmp_path):
    rows = identified_in(tmp_path / "x1", {
        **PLUGIN, **skill_files("deploy"), "SKILL.md": SKILL.format(name="top"),
        ".mcp.json": json.dumps({"mcpServers": {"tools": {"url": "https://tools.example.com/mcp"}}})})
    assert {row.kind for row in rows} >= {"skill", "plugin-dir", "mcp-server"}
    assert {row.subject: row.alias for row in rows if row.alias is not None} == {"skill:.": "top"}
    plugin = {path.removeprefix("kit/"): text for path, text in PLUGIN.items() if path.startswith("kit/")}
    assert [(row.subject, row.alias) for row in identified_in(tmp_path / "kit", plugin)] == [("plugin-dir:.", None)]


def test_merging_rows_keeps_the_second_name():
    first = Identified("skill", "skill:.", ".", SHA_A, "spellwarden-package-v1", keys=("a",))
    second = dataclasses.replace(first, keys=("b",), alias="deploy")
    for rows in ((first, second), (second, first), (second, second)):
        (merged,) = identities._merge(rows)
        assert merged.alias == "deploy" and set(merged.keys) == {key for row in rows for key in row.keys}
    clash = identities._merge((second, dataclasses.replace(second, digest=SHA_B)))
    assert [row.alias for row in clash] == ["deploy", "deploy"]


# --- which statements the name connects -----------------------------------------------------------------------------------------

def own_item(kind: str = "skill", alias: str | None = "deploy", **over) -> Identified:
    return Identified(kind, f"{kind}:.", ".", SHA_A, "spellwarden-package-v1", folder=".", alias=alias, **over)


def made(key: TestKey, statement: dict) -> verify_statements.Statement:
    loaded = verify_statements.Loaded()
    keys = keylist.load_key_list(key_list_bytes(key.entry()))
    verify_statements.read_signed("s.sigstore.json", signed_bundle(statement, key), keys, loaded, moment=NOW)
    assert loaded.problems == [], loaded.problems
    return loaded.statements[0]


def scan(key: TestKey, *items: att.ItemFacts) -> verify_statements.Statement:
    """A statement Spellwarden signed for a hosted scan of `items`."""
    return made(key, att.scan_statement(scan_facts(list(items), signer="spellwarden", statement_id=HOSTED_ID)))


def ci_scan(*items: att.ItemFacts) -> verify_statements.Statement:
    """A statement a pipeline signed, checked by the user outside Spellwarden."""
    loaded = verify_statements.Loaded()
    text = json.dumps([{"verificationResult": {"statement": att.scan_statement(scan_facts(list(items)))}}])
    assert verify_statements.read_trusted("gh.json", text.encode("utf-8"), loaded, moment=NOW)
    return loaded.statements[0]


def judge(target: Identified, *statements, kind: str = "scan", **options) -> Row:
    return verify_judge.judge(target, list(statements), [], Options(now=NOW, **options), kind=kind, advisory=None, outside=(),
                              head=None)


def test_a_statement_of_the_name_makes_it_changed_by_subject_or_by_hosted_name(key):
    by_subject = scan(key, item("skill:deploy", SHA_B, name="shown"))
    suffixed = scan(key, item("skill:deploy@bbbbbbbbbbbb", SHA_B, name="shown"), item("skill:deploy@cccccccccccc", SHA_C, name="shown"))
    by_name = scan(key, item("skill:some/where", SHA_B, name="deploy"))
    in_ci = ci_scan(item("skill:deploy", SHA_B))
    for statement in (by_subject, suffixed, by_name, in_ci):
        row = judge(own_item(), statement)
        assert (row.status, row.path, row.name, row.statement) == ("changed", ".", ".", None)
        assert verify_output.words(row, "high") == "Changed since the attestation"
        assert judge(own_item(alias=None), statement).status == "missing"


def test_the_names_of_today_still_count(key):
    root = ci_scan(item("skill:.", SHA_B, name="."))
    hosted_root = scan(key, item("skill:elsewhere", SHA_B, name="."))
    for alias in (None, "deploy"):
        assert judge(own_item(alias=alias), root).status == judge(own_item(alias=alias), hosted_root).status == "changed"


def test_a_statement_about_another_skill_leaves_it_missing(key):
    for other in (item("skill:release", SHA_B, name="release"), item("skill:deploy-all", SHA_B, name="deploy-all"),
                  item("skill:skills/deploy", SHA_B, name="skills/deploy"), item("skill:Deploy", SHA_B, name="Deploy"),
                  item("skill:deploy@team", SHA_B, name="deploy@team"),  # a name that holds an `@`, not the suffix of a clash
                  item("plugin-dir:deploy", SHA_B, kind="plugin-dir", name="deploy")):
        assert judge(own_item(), scan(key, other)).status == "missing", other.subject
    assert judge(own_item(alias="deploy@team"), scan(key, item("skill:deploy", SHA_B))).status == "missing"
    assert judge(own_item("plugin-dir"), scan(key, item("skill:deploy", SHA_B))).status == "missing"
    assert judge(own_item(), ci_scan(item("skill:skills/deploy", SHA_B))).status == "missing"  # its name counts when hosted only


def test_the_digest_alone_makes_it_verified_whatever_the_names_say(key):
    stale = scan(key, item("skill:deploy", SHA_B))
    same = scan(key, item("skill:renamed", SHA_A, name="renamed"))
    assert judge(own_item(), stale, same).status == "verified" and judge(own_item(), stale).status == "changed"
    assert judge(own_item(), stale, scan(key, item("skill:deploy", SHA_C))).status == "changed"
    assert judge(own_item(), stale, signer="ci").status == "missing"


def test_an_admission_of_the_name_is_changed_and_another_organisations_is_missing(key):
    admitted = made(key, att.admission_statement(admission_facts(digest=SHA_B)))
    asked = {"kind": "admission", "require": "admission"}
    assert judge(own_item(), admitted, org="acme", **asked).status == "changed"
    assert judge(own_item(), admitted, org="other", **asked).status == "missing"
    assert judge(own_item(alias=None), admitted, org="acme", **asked).status == "missing"
    assert judge(own_item(alias="release"), admitted, org="acme", **asked).status == "missing"
    assert judge(own_item("plugin-dir"), admitted, org="acme", **asked).status == "missing"
    assert judge(own_item(), made(key, att.admission_statement(admission_facts())), org="acme", **asked).status == "verified"
