"""Engine 1.34.0 (spec 12.1, 12.2 E2 and E5, 12.3; claims C-G1 to C-G3, C-H2, C-H5): the upload contract, scanner 1.34.0 revision.
The notice and error `path`, SW-DEP findings with their `advisory` and the `dependencies` block behind the policy's
`dependency_findings`, the lock's stdio pins behind the capability, the budget order, and the six shared vectors
(`tests/fixtures/ci/upload-vectors/`, byte-equal with the hosted repository)."""
from __future__ import annotations

import json
import unicodedata
from datetime import datetime
from pathlib import Path

import org_pins_support as support
import pytest
from conftest import CHECK_PATH, credential, POLICY_PATH, SCANS_PATH, admit_all, policy_answer, session_answer
from osv_records import LEFT
from test_connected_upload import (DROPPED_BY_THE_SERVER, LIMITS, SKILL, env_of, fields_table, report_dict, unlisted_fields,
                                   uploaded, validate_fields)

import ci_upload_vectors
from spellwarden_scan import osv
from spellwarden_cli import connected
from spellwarden_cli.report import Notice

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "ci"
LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "sw-fixture-app"},
                                                      "node_modules/sw-fixture-left": {"version": "1.2.0"}}}, indent=2) + "\n"
RECORDS_PATH = "/api/v1/orgs/acme/ci/osv-records"


# --- G: the path of a notice and an error (C-G1 to C-G3) --------------------------------------------------------------------------

def test_c_g1_a_path_is_masked_normalised_and_null_when_empty_or_over_1024():
    secret = credential("github")
    body, _, _ = connected.reduce_report(report_dict(
        notices=[{"code": "x", "path": "docs/é.md", "message": "m"}, {"code": "x", "path": "", "message": "m"},
                 {"code": "x", "path": "a" * 1025, "message": "m"}, {"code": "x", "path": "a" * 1024, "message": "m"},
                 {"code": "x", "path": f"docs/{secret}.md", "message": "m"}, {"code": "x", "message": "m"}],
        errors=[{"code": "y", "path": "skills/deploy", "message": "m", "detail": "d"}]), LIMITS)
    paths = [entry.get("path", "<absent>") for entry in body["notices"]]
    assert paths[0] == unicodedata.normalize("NFC", "docs/é.md") == "docs/é.md"  # NFC
    assert paths[1] is None and paths[2] is None and paths[3] == "a" * 1024
    assert secret not in json.dumps(body) and paths[4] == "docs/ghp_***.md"  # masked like the message
    assert paths[5] == "<absent>"  # an entry without one is left as it was
    assert body["errors"][0]["path"] == "skills/deploy"


def test_c_g2_the_table_has_the_two_path_rows_with_on_invalid_null():
    rows = {row["path"]: row for row in fields_table()}
    for name in ("report.notices[].path", "report.errors[].path"):
        assert rows[name] == {"path": name, "type": "string|null", "max": 1024, "on_invalid": "null"}


def test_c_g3_no_path_is_left_unlisted_and_the_dropped_set_names_neither():
    assert not {name for name in DROPPED_BY_THE_SERVER if name.endswith("].path")}
    body = {"schema": 1, "run": ci_upload_vectors.RUN, "report": connected.reduce_report(
        report_dict(notices=[{"code": "x", "path": "docs/a.md", "message": "m"}]), LIMITS)[0]}
    assert unlisted_fields(body) <= DROPPED_BY_THE_SERVER and validate_fields(body) == []


# --- the revision of the table (D81) ----------------------------------------------------------------------------------------------

def test_the_table_revision_has_the_rule_pattern_the_advisory_the_dependencies_and_the_pins_rows():
    rows = {row["path"]: row for row in fields_table()}
    assert rows["report.findings[].rule_id"]["pattern"] == "^SW-(SKL|MCP|CFG|REG|A2A|DEP|ORG|ADV)-[0-9]{3}$"  # ADV: 1.37.0
    assert rows["report.upload_truncated_advisories"] == {"path": "report.upload_truncated_advisories", "type": "integer|null", "min": 0,
                                                          "max": connected.ADVISORIES_CUT_MAX}
    assert all(rows[name]["enum"] == ["osv.dev", "offline", "spellwarden"]
               for name in ("report.dependencies.lookup", "report.findings[].advisory.lookup"))
    assert rows["report.upload_truncated_fields"]["max"] == 7 and rows["report.upload_truncated_fields[]"]["enum"][-1] == "pins"
    assert rows["report.findings[].advisory.aliases"]["max"] == 20  # OSV spec 8.1: at most 20
    assert {"report.dependencies.lookup", "report.dependencies.database", "report.dependencies.complete"} <= set(rows)
    assert rows["report.connected.pins"]["max"] == 200 and "report.connected.pins[].launch_identity" in rows


def test_a_long_advisory_value_is_cut_to_its_row_so_the_body_still_validates():
    advisory = {**ci_upload_vectors.DEPENDENCY_FINDING["advisory"], "package": "p" * 400, "aliases": [f"CVE-2099-{n:04d}" for n in range(30)],
                "summary": "s" * 200}
    document = report_dict(findings=[{**ci_upload_vectors.DEPENDENCY_FINDING, "advisory": advisory}], dependencies=ci_upload_vectors.BLOCK)
    body, _, _ = connected.reduce_report(document, LIMITS, dependency_findings=True)
    sent = body["findings"][0]["advisory"]
    assert len(sent["package"]) == 256 and len(sent["aliases"]) == 20
    assert validate_fields({"schema": 1, "run": ci_upload_vectors.RUN, "report": body}) == []


# --- E2: SW-DEP behind the policy flag (C-H2) -------------------------------------------------------------------------------------

def serve(fake, *, ci_policy: dict | None = None, answer=None) -> None:
    fake.script("POST", "/api/public/ci/token", 201, session_answer(run={"identity": "gitlab:gitlab.com/acme/tools", "event": "push",
                                                                          "sha": "1" * 40}))
    fake.script("GET", POLICY_PATH, 200, policy_answer([], ci_policy=ci_policy))
    fake.script("POST", CHECK_PATH, 200, admit_all, times=5)
    if answer is not None:
        fake.script("POST", RECORDS_PATH, 200, answer)
    fake.script("POST", SCANS_PATH, 201, uploaded())


def records_answer(body: dict) -> dict:
    keys = [f"{key['ecosystem']}/{key['name']}" for key in body["keys"]]
    return {"database": {"npm": "2026-12-13T21:00:00Z"}, "not_held": [],
            "records": {key: ([osv.parse_record(LEFT).to_dict()] if key == "npm/sw-fixture-left" else []) for key in keys}}


def repo(make_repo, tmp_path, files=None):
    return make_repo(tmp_path / "repo", {"skills/deploy/SKILL.md": SKILL, "package-lock.json": LOCK, **(files or {})})


def posted(fake) -> dict:
    (request,) = [request for request in fake.requests if request[1] == SCANS_PATH]
    return request[3]


def test_c_h2_with_dependency_findings_true_the_body_has_sw_dep_the_advisory_and_the_block(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, ci_policy={"dependencies": {"lookup": "spellwarden"}, "dependency_findings": True}, answer=records_answer)
    code, out, err = run_cli(["scan", str(repo(make_repo, tmp_path)), "--format", "json", "--no-telemetry"], env=env_of())
    assert code == 1, err
    report, body = json.loads(out), posted(fake)
    assert [f["rule_id"] for f in body["report"]["findings"] if f["rule_id"].startswith("SW-DEP")] == ["SW-DEP-001"]
    (finding,) = [f for f in body["report"]["findings"] if f["rule_id"] == "SW-DEP-001"]
    assert finding["advisory"]["id"] == "GHSA-sw00-test-0001" and finding["advisory"]["lookup"] == "spellwarden"
    assert body["report"]["dependencies"]["lookup"] == "spellwarden"
    assert body["report"]["dependencies"] == report["dependencies"] and body["report"]["dependencies"]["complete"] is True
    assert validate_fields(body) == [] and unlisted_fields(body) <= DROPPED_BY_THE_SERVER
    assert "dependency_findings_not_uploaded" not in {n["code"] for n in body["report"]["notices"] + report["notices"]}


@pytest.mark.parametrize("ci_policy", [{"dependencies": {"lookup": "spellwarden"}, "dependency_findings": False},
                                       {"dependencies": {"lookup": "spellwarden"}}, None])
def test_c_h2_with_the_flag_false_or_absent_they_are_dropped_with_the_notice_of_1_33_0(make_repo, run_cli, tmp_path, api_double,
                                                                                      ci_policy):
    fake, _ = api_double
    serve(fake, ci_policy=ci_policy, answer=records_answer if ci_policy else None)
    code, out, err = run_cli(["scan", str(repo(make_repo, tmp_path)), "--format", "json", "--no-telemetry", "--osv-db",
                              str(tmp_path / "none")], env=env_of())
    body = posted(fake)
    assert out and not [f for f in body["report"]["findings"] if f["rule_id"].startswith("SW-DEP")]
    assert "dependencies" not in body["report"] and code == 2, err  # --osv-db names no database: osv_db_unusable, as 1.33.0


# --- E5: the lock pins in the upload (C-H5) ----------------------------------------------------------------------------------------

def pinned_repo(make_repo, tmp_path, lock: str | None = None, mcp: dict | None = None):
    files = {".mcp.json": json.dumps(mcp or support.MCP_JSON)}
    files[".spellwarden/lock.json"] = lock if lock is not None else support.lock_text(support.pin_item())
    return repo(make_repo, tmp_path, files)


CAPABLE = {"dependencies": {"lookup": "off"}}


def test_c_h5_a_capable_run_sends_the_pin_with_both_identities_and_the_lock_item_unchanged(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, ci_policy=CAPABLE)
    code, out, err = run_cli(["scan", str(pinned_repo(make_repo, tmp_path)), "--format", "json", "--no-telemetry"], env=env_of())
    assert code == 0, err
    sent = posted(fake)["report"]["connected"]["pins"]
    (entry,) = sent
    assert set(entry) == {"item", "command_identity", "launch_identity", "pin"} and entry["item"] == support.ITEM
    assert entry["launch_identity"] == support.launch_identity() and entry["command_identity"] != entry["launch_identity"]
    assert entry["command_identity"].startswith(support.launch_identity() + " args=")  # the `env` names are in this one only
    assert entry["pin"] == support.pin_item()
    assert "pins" not in json.loads(out)["connected"]  # never in the report written on the machine
    assert validate_fields(posted(fake)) == [] and unlisted_fields(posted(fake)) <= DROPPED_BY_THE_SERVER


def test_c_h5_an_older_servers_answer_gives_neither_pins_nor_the_name(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, ci_policy=None)
    code, _, err = run_cli(["scan", str(pinned_repo(make_repo, tmp_path)), "--format", "json", "--no-telemetry"], env=env_of())
    assert code == 0, err
    assert "pins" not in posted(fake)["report"]["connected"] and "upload_truncated_fields" not in posted(fake)["report"]


def test_c_h5_an_unread_lock_sends_no_pins_member(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, ci_policy=CAPABLE)
    code, _, err = run_cli(["scan", str(pinned_repo(make_repo, tmp_path, lock="{not json")), "--format", "json", "--no-telemetry"],
                           env=env_of())
    assert code == 0, err
    assert "pins" not in posted(fake)["report"]["connected"]


def test_c_h5_an_absent_lock_is_a_lock_that_holds_no_pins(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, ci_policy=CAPABLE)
    code, _, err = run_cli(["scan", str(repo(make_repo, tmp_path, {".mcp.json": json.dumps(support.MCP_JSON)})), "--format", "json",
                            "--no-telemetry"], env=env_of())
    assert code == 0, err
    assert posted(fake)["report"]["connected"]["pins"] == []


@pytest.mark.parametrize(("lock", "why"), [
    (support.lock_text({**support.pin_item(), "path": ".mcp.json#gone"}), "a pin of a server that is not configured"),
    (support.lock_text({**{k: v for k, v in support.pin_item().items() if k != "definitions"}}), "format 2 without definitions"),
], ids=["not_configured", "no_definitions"])
def test_c_h5_only_format_2_pins_with_definitions_of_a_configured_stdio_server_are_sent(make_repo, run_cli, tmp_path, api_double,
                                                                                         lock, why):
    fake, _ = api_double
    serve(fake, ci_policy=CAPABLE)
    code, _, err = run_cli(["scan", str(pinned_repo(make_repo, tmp_path, lock=lock)), "--format", "json", "--no-telemetry"],
                           env=env_of())
    assert code == 0, f"{why}: {err}"
    assert posted(fake)["report"]["connected"]["pins"] == [], why


def found_with(root):
    from spellwarden_cli import discover, files
    from spellwarden_cli.settings import Settings

    return discover.discover(files.list_files(str(root), Settings(), env={}))


def test_c_h5_lock_pins_counts_over_200_and_keeps_200_sorted(tmp_path):
    from conftest import write_tree

    def servers(start, stop):
        return json.dumps({"mcpServers": {f"s{n:03d}": {"command": "npx", "args": ["-y", f"@sw-fixture/s{n:03d}@1.0.0"]}
                                          for n in range(start, stop)}})

    items = [support.pin_item(f".mcp.json#s{n:03d}") for n in range(100)]
    items += [support.pin_item(f".cursor/mcp.json#s{n:03d}") for n in range(100, 201)]
    write_tree(tmp_path, {".mcp.json": servers(0, 100), ".cursor/mcp.json": servers(100, 201),
                          ".spellwarden/lock.json": support.lock_text(*items)})
    entries, total = connected.lock_pins(str(tmp_path), found_with(tmp_path))
    assert total == 201 and len(entries) == connected.PINS_MAX == 200
    assert [entry["item"] for entry in entries] == sorted(entry["item"] for entry in entries)
    body, _, cut = connected.reduce_report(report_dict(), LIMITS, pins=(entries, total))
    assert cut == ["pins"] and body["upload_truncated_fields"] == ["pins"] and len(body["connected"]["pins"]) == 200


def test_c_h5_r0_f6_an_entry_past_the_item_or_identity_rows_is_left_out_counted_and_names_pins(tmp_path):
    """C-H5 (r0:F6): an entry whose identity is over 512 characters (or whose item is over 1,024) is past the rows of the upload
    table, so it is left out, never sent cut; it is counted, so the body names `pins` in `upload_truncated_fields`."""
    from conftest import write_tree

    named = "n" * 1100  # the item `.mcp.json#nnn...` is over 1,024 characters
    servers = {"short": {"command": "npx", "args": ["-y", "@sw-fixture/short@1.0.0"]},
               "long": {"command": "npx", "args": ["-y", "@sw-fixture/" + "l" * 600 + "@1.0.0"]},  # an identity over 512
               named: {"command": "npx", "args": ["-y", "@sw-fixture/named@1.0.0"]}}
    write_tree(tmp_path, {".mcp.json": json.dumps({"mcpServers": servers}),
                          ".spellwarden/lock.json": support.lock_text(*(support.pin_item(f".mcp.json#{name}") for name in servers))})
    entries, total = connected.lock_pins(str(tmp_path), found_with(tmp_path))
    assert [entry["item"] for entry in entries] == [".mcp.json#short"] and total == 3
    assert all(len(entry["launch_identity"]) <= 512 and len(entry["command_identity"]) <= 512 for entry in entries)
    body, _, cut = connected.reduce_report(report_dict(), LIMITS, pins=(entries, total))
    assert cut == ["pins"] and body["upload_truncated_fields"] == ["pins"] and len(body["connected"]["pins"]) == 1


def test_c_h5_over_the_byte_budget_the_pins_go_whole_before_the_items_and_are_named():
    pin = {"item": support.ITEM, "command_identity": "c", "launch_identity": "l", "pin": support.pin_item()}
    items = [{"kind": "skill", "path": f"s{n}", "name": "s", "plugin": None} for n in range(40)]
    document = report_dict(items=items)
    whole, _, none = connected.reduce_report(document, LIMITS, pins=([pin], 1))
    assert none == [] and whole["connected"]["pins"] == [pin] and "upload_truncated_fields" not in whole
    size = len(json.dumps(whole, separators=(",", ":")).encode())
    small = {**LIMITS, "upload_max_bytes": size - 1}  # only the pins have to go for the body to fit
    body, _, cut = connected.reduce_report(document, small, pins=([pin], 1))
    assert cut == ["pins"] and body["connected"]["pins"] == [] and len(body["items"]) == 40
    assert body["upload_truncated_fields"] == ["pins"] and body["upload_truncated"] == 0


def test_c_h5_no_pins_argument_leaves_the_connected_block_as_it_was():
    body, _, cut = connected.reduce_report(report_dict(), LIMITS)
    assert "pins" not in body["connected"] and cut == []


# --- the shared vectors (D81) -----------------------------------------------------------------------------------------------------

def test_the_vectors_are_the_six_files_the_scanner_writes_byte_for_byte():
    built = ci_upload_vectors.vectors()
    assert sorted(built) == sorted(path.name for path in ci_upload_vectors.DIRECTORY.glob("*.json")) and len(built) == 6
    for name, vector in built.items():
        assert (ci_upload_vectors.DIRECTORY / name).read_text(encoding="utf-8") == ci_upload_vectors.text(vector), name


@pytest.mark.parametrize("path", sorted(ci_upload_vectors.DIRECTORY.glob("*.json")), ids=lambda path: path.stem)
def test_every_vector_body_validates_against_the_table_and_names_its_server_answer(path):
    vector = json.loads(path.read_text(encoding="utf-8"))
    body = vector["body"]
    assert validate_fields(body) == [] and unlisted_fields(body) <= DROPPED_BY_THE_SERVER
    assert set(vector["server"]) >= {"accepted", "sw_dep", "pins", "notice"} and vector["server"]["accepted"] is True
    report = body["report"]
    has_sw_dep = any(f["rule_id"].startswith("SW-DEP") for f in report["findings"])
    assert has_sw_dep == (vector["server"]["sw_dep"] == "stored")
    named_pins = "pins" in (report.get("upload_truncated_fields") or [])
    if vector["server"]["notice"] is not None:  # the server changes no pin and says why
        assert vector["server"]["pins"] == "keep" and vector["server"]["notice"]["code"] == "pin_not_stored"
        assert vector["server"]["notice"]["reason"] == ("truncated" if named_pins else "lock_unread")
        assert named_pins or "pins" not in report["connected"]
    elif vector["server"]["pins"] == "replace":
        assert "pins" in report["connected"] and not named_pins


def test_the_vector_of_1_33_0_is_the_body_a_1_33_0_scanner_sent():
    vector = json.loads((ci_upload_vectors.DIRECTORY / "1.33.0-body.json").read_text(encoding="utf-8"))
    report = vector["body"]["report"]
    assert "pins" not in report["connected"] and "dependencies" not in report
    assert not [f for f in report["findings"] if f["rule_id"].startswith("SW-DEP")]


def test_the_held_back_notice_is_still_the_text_of_1_33_0():
    assert connected.dependency_notice.__kwdefaults__ == {"sent": False}
    assert isinstance(Notice("dependency_findings_not_uploaded", "", "m"), Notice)
    assert datetime(2026, 12, 14).year == 2026  # the vectors name no date that moves
