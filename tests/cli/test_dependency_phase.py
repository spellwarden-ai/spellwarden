"""Engine 1.31.0 (spec 5.1, 5.2, 5.10 to 5.12, 7, 8.2, 8.3; claims A1, A2, A3, A9 in part, A10, A11, A15, A18, A19): the dependency
phase of a scan. Without `--osv` and `--osv-db` nothing runs and the report is 1.30.0's; with `--osv-db` the offline database is
read with no network; with `--osv` OSV.dev is asked through the fetcher (`fake_osv.OsvServer` here), off on a request from a fork
or Dependabot. Every record and package is fictitious (`tests/osv_records.py`)."""
from __future__ import annotations

import importlib.util
import json
import os
import socket
from pathlib import Path

import pytest
from conftest import write_tree
from fake_osv import Downloads, OsvServer, goog_hash, osv_zip
from jsonschema import Draft202012Validator
from osv_records import EVIL, LEFT

from spellwarden_scan import RULES_VERSION, __version__

from spellwarden_cli import dependencies, manifest_files, net, osv_api, osv_db

pytestmark = pytest.mark.usefixtures("fails_at_high")

ROOT = Path(__file__).resolve().parents[2]
LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "sw-fixture-app"},
                                                      "node_modules/sw-fixture-left": {"version": "1.2.0"}}}, indent=2) + "\n"
SKILL = "---\nname: deploy\ndescription: Deploys the app.\n---\nRun the deploy.\n"
_spec = importlib.util.spec_from_file_location("record_1_31_0_no_lookup", ROOT / "tests" / "golden" / "record_1_31_0_no_lookup.py")
recorder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(recorder)


def scan(run_cli, root, *args, env=None):
    code, out, err = run_cli(["scan", str(root), "--format", "json", "--no-telemetry", "--as-of", "2026-12-03", *args], env=env)
    return code, (json.loads(out) if out.startswith("{") else None), err


@pytest.fixture
def database(tmp_path, monkeypatch):
    """An offline database of LEFT and EVIL (npm) built by `osv_db.build` from an archive made here, downloaded 2026-12-01."""
    body = osv_zip(LEFT, EVIL)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads({"npm": (200, [("X-Goog-Hash", goog_hash(body))], body)}))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "db", ["npm"])
    return tmp_path / "db"


@pytest.fixture
def server(monkeypatch):
    found = OsvServer(LEFT, EVIL)
    monkeypatch.setattr(osv_api, "FETCHER", lambda _on_event: found)
    return found


def codes(report, key="notices"):
    return sorted(entry["code"] for entry in report[key])


# --- claim A1: no option, no network, the 1.30.0 report -------------------------------------------------------------------------

def test_without_an_option_nothing_runs_no_network_call_and_the_report_is_1_30_0s(tmp_path, run_cli, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("a scan without --osv or --osv-db opened a connection")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(net.Fetcher, "__init__", refuse)
    monkeypatch.setattr(dependencies, "read_manifest", refuse)  # no manifest is parsed for the lookup either
    root = recorder.write_files(tmp_path / "repo")
    code, report, _err = scan(run_cli, root)
    golden = (ROOT / "tests" / "golden" / "1.31.0" / "no-lookup.json").read_text(encoding="utf-8").replace("\r\n", "\n")
    # 1.31.1: the golden holds 1.31.0's version strings; a patch release sets them to its own, as the recorder does, and the rest
    # must stay the same bytes
    golden = recorder.as_current(golden, __version__, RULES_VERSION)
    assert code == 1 and "dependencies" not in report
    assert not any(entry["code"].startswith(("osv_", "dependency")) for entry in report["notices"])
    # The golden was recorded on Linux. On Windows 1.30.0 and 1.31.0 both add `exec_bits_unknown` (the files are untracked: no
    # git), the platform's notice that P6-8 does not change; the rest must be the same bytes.
    windows = [entry for entry in report["notices"] if entry["code"] == "exec_bits_unknown"]
    assert len(windows) == (1 if os.name == "nt" else 0)
    report["notices"] = [entry for entry in report["notices"] if entry["code"] != "exec_bits_unknown"]
    assert json.dumps(report, indent=2, sort_keys=True) + "\n" == golden


# --- claims A2 and A18: the offline database ----------------------------------------------------------------------------------

def test_offline_a_vulnerable_pin_is_found_at_its_line_and_the_fixed_version_is_not(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"skills/deploy/SKILL.md": SKILL, "skills/deploy/package-lock.json": LOCK})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    (finding,) = [f for f in report["findings"] if f["rule_id"].startswith("SW-DEP")]
    assert code == 1 and finding["rule_id"] == "SW-DEP-001" and finding["severity"] == "high" and finding["item"] == "skills/deploy"
    assert finding["location"] == {"path": "skills/deploy/package-lock.json", "line": 7}
    assert finding["advisory"]["id"] == "GHSA-sw00-test-0001" and finding["advisory"]["fixed"] == "1.2.1"
    assert finding["advisory"]["aliases"] == ["CVE-2099-0001"] and finding["advisory"]["lookup"] == "offline"
    assert report["dependencies"] == {"lookup": "offline", "database": {"npm": "2026-12-01T10:00:00Z"}, "files": 1, "packages": 1,
                                      "checked": 1, "not_checked": 0, "complete": True}
    (age,) = [n for n in report["notices"] if n["code"] == "osv_db_age"]
    assert age["message"] == "OSV database: npm downloaded 2026-12-01 (2 days ago)"
    fixed = write_tree(tmp_path / "fixed", {"skills/deploy/SKILL.md": SKILL, "skills/deploy/package-lock.json": LOCK.replace("1.2.0", "1.2.1")})
    _code, report, _err = scan(run_cli, fixed, "--osv-db", str(database))
    assert not [f for f in report["findings"] if f["rule_id"].startswith("SW-DEP")] and report["dependencies"]["complete"]


def test_a_database_that_is_missing_or_holds_no_pypi_data(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"requirements.txt": "sw-fixture-py==1.0\n", "package-lock.json": LOCK})
    code, report, _err = scan(run_cli, root, "--osv-db", str(tmp_path / "nowhere"))
    assert code == 2 and codes(report, "errors") == ["osv_db_unusable"] and "dependencies" not in report
    assert "run `spellwarden osv download" in report["errors"][0]["message"]
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up"] == [
        "1 package of PyPI: the database holds no PyPI data; not looked up"]
    assert report["dependencies"]["complete"] is False and report["dependencies"]["not_checked"] == 1


# --- claim A3: online ---------------------------------------------------------------------------------------------------------------

def test_online_the_same_finding_and_an_ambiguous_word_is_never_sent(tmp_path, run_cli, server):
    mcp = {"mcpServers": {"s": {"command": "npx", "args": ["--unknown-flag", "s3cr3tTokenValue", "sw-fixture-left@1.2.0"]}}}
    root = write_tree(tmp_path / "repo", {"skills/deploy/SKILL.md": SKILL, "skills/deploy/package-lock.json": LOCK,
                                          ".mcp.json": json.dumps(mcp, indent=2)})
    code, report, _err = scan(run_cli, root, "--osv")
    found = sorted((f["item"], f["advisory"]["lookup"]) for f in report["findings"] if f["rule_id"] == "SW-DEP-001")
    assert code == 1 and found == [("skills/deploy", "osv.dev")]  # review osv M2: either word after the option may be its value
    assert len(server.calls("POST")) == 1 and len(server.calls("GET")) == 1 and "s3cr3t" not in json.dumps(server.requests)
    assert [n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up"] == [
        "2 words that may be an option's value were not sent to OSV.dev"]
    assert report["dependencies"] == {"lookup": "osv.dev", "files": 1, "packages": 3, "checked": 1, "not_checked": 2,
                                      "complete": False}


def test_offline_the_ambiguous_word_is_looked_up_too(tmp_path, run_cli, database):
    mcp = {"mcpServers": {"s": {"command": "npx", "args": ["--unknown-flag", "sw-fixture-evil", "sw-fixture-left@1.2.0"]}}}
    root = write_tree(tmp_path / "repo", {".mcp.json": json.dumps(mcp, indent=2)})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert sorted(f["rule_id"] for f in report["findings"] if f["rule_id"].startswith("SW-DEP")) == ["SW-DEP-001", "SW-DEP-002"]


def test_a_failed_lookup_is_a_notice_never_no_vulnerabilities(tmp_path, run_cli, monkeypatch):
    monkeypatch.setattr(osv_api, "FETCHER", lambda _on_event: OsvServer(LEFT, fail={"querybatch": "fetch_failed"}))
    root = write_tree(tmp_path / "repo", {"package-lock.json": LOCK})
    code, report, _err = scan(run_cli, root, "--osv")
    assert code == 0 and report["dependencies"]["complete"] is False and report["dependencies"]["checked"] == 0
    (notice,) = [n for n in report["notices"] if n["code"] == "osv_lookup_incomplete"]
    assert notice["message"] == ("1 of 1 packages were not looked up at OSV.dev (OSV.dev could not be reached (fetch_failed)); "
                                 "they may have known vulnerabilities")


def test_an_unread_record_keeps_its_finding_at_medium(tmp_path, run_cli, monkeypatch):
    monkeypatch.setattr(osv_api, "FETCHER", lambda _on_event: OsvServer(LEFT, fail={"GHSA-sw00-test-0001": 500}))
    root = write_tree(tmp_path / "repo", {"package-lock.json": LOCK})
    code, report, _err = scan(run_cli, root, "--osv")
    (finding,) = report["findings"]
    assert code == 0 and finding["severity"] == "medium" and finding["advisory"]["severity_source"] == "unread"
    assert codes(report).count("osv_record_unread") == 1


# --- claim A15: forks and Dependabot -----------------------------------------------------------------------------------------------

FORK = {"CI": "true", "GITLAB_CI": "true", "CI_PIPELINE_SOURCE": "merge_request_event", "CI_PROJECT_ID": "42",
        "CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "99"}


def test_a_fork_turns_the_online_lookup_off_and_the_database_still_applies(tmp_path, server, database):
    from datetime import date

    from spellwarden_cli import ci, run
    from spellwarden_cli.settings import Settings

    root = write_tree(tmp_path / "repo", {"package-lock.json": LOCK})
    context = ci.detect(FORK)
    online = run.scan(run.ScanOptions(root=str(root), settings=Settings(osv=True), as_of=date(2026, 12, 3), env=FORK,
                                      context=context))
    assert [n.code for n in online.notices if n.code.startswith("osv")] == ["osv_fork_disabled"]
    assert online.dependencies is None and server.requests == [] and not online.findings
    offline = run.scan(run.ScanOptions(root=str(root), settings=Settings(osv=True, osv_db=str(database)),
                                       as_of=date(2026, 12, 3), env=FORK, context=context))
    assert [f.finding.rule_id for f in offline.findings] == ["SW-DEP-001"] and offline.dependencies["lookup"] == "offline"
    assert server.requests == []


# --- claims A9, A10, A11: what the repository holds -------------------------------------------------------------------------------

def test_includes_are_read_once_and_one_outside_the_scan_is_named(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"requirements.txt": "-r requirements/base.txt\n-r ../outside.txt\n",
                                          "requirements-dev.txt": "-r requirements/base.txt\n",
                                          "requirements/base.txt": "sw-fixture-py==1.0\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    messages = sorted(n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up")
    assert "the requirements file ../outside.txt that -r names is not in the scan; not looked up" in messages
    assert report["dependencies"]["files"] == 3 and report["dependencies"]["packages"] == 1


def test_a_requirements_file_a_launch_names_is_read_when_it_is_in_the_scan(tmp_path, run_cli, database):
    mcp = {"mcpServers": {"s": {"command": "uvx", "args": ["--with-requirements", "reqs/extra.txt", "sw-fixture-tool==1.0"]},
                          "t": {"command": "uvx", "args": ["--with-requirements", "reqs/absent.txt", "sw-fixture-tool==1.0"]}}}
    root = write_tree(tmp_path / "repo", {".mcp.json": json.dumps(mcp, indent=2), "reqs/extra.txt": "sw-fixture-py==1.0\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    messages = [n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up"]
    assert "the requirements file reqs/absent.txt that --with-requirements names is not in the scan; not looked up" in messages
    assert not any("reqs/extra.txt" in message for message in messages)  # it is in the scan: read, under a name of its own
    assert "2 packages of PyPI: the database holds no PyPI data; not looked up" in messages  # the launch's and the file's
    assert report["dependencies"]["files"] == 2 and report["dependencies"]["packages"] == 2


def test_a_manifest_that_does_not_parse_is_an_error_only_with_an_option(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"package-lock.json": "{not json", "SKILL.md": SKILL})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    (error,) = report["errors"]
    assert code == 2 and error["code"] == "unreadable" and error["path"] == "package-lock.json"
    assert error["message"] == ("not read as package-lock.json: it is not valid JSON; not looked up, so the scan is incomplete: fix "
                                "the file, or leave it out with `exclude` in .spellwarden/config.yml")
    code, report, _err = scan(run_cli, root)
    assert report["errors"] == []


def test_the_caps_of_manifests_entries_and_packages(tmp_path, run_cli, database, monkeypatch):
    from spellwarden_scan import manifests

    monkeypatch.setattr(manifests, "MAX_ENTRIES", 1)
    root = write_tree(tmp_path / "repo", {"requirements.txt": "sw-fixture-a==1.0\nsw-fixture-b==1.0\n"})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 2 and codes(report, "errors") == ["dependencies_limit"] and report["errors"][0]["path"] == "requirements.txt"
    monkeypatch.setattr(manifests, "MAX_ENTRIES", 50_000)
    monkeypatch.setattr(dependencies, "MAX_PACKAGES", 1)
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 2 and codes(report, "errors") == ["dependencies_limit"] and "dependencies" not in report
    monkeypatch.setattr(manifest_files, "MAX_MANIFESTS", 1)
    root = write_tree(tmp_path / "two", {"requirements.txt": "x==1.0\n", "web/package-lock.json": LOCK})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 2 and codes(report, "errors") == ["dependencies_limit"]
    assert report["dependencies"]["complete"] is False  # no manifest was read: never "no known vulnerabilities"


def test_the_time_limit_covers_the_manifests(tmp_path, monkeypatch, database):
    from datetime import date

    from spellwarden_cli import run
    from spellwarden_cli.settings import Settings

    clock = iter([0.0] + [100.0] * 100)
    monkeypatch.setattr(run, "CLOCK", lambda: next(clock))
    root = write_tree(tmp_path / "repo", {"package-lock.json": LOCK})
    report = run.scan(run.ScanOptions(root=str(root), settings=Settings(osv_db=str(database)), as_of=date(2026, 12, 3),
                                      time_limit=50.0))
    assert [e.code for e in report.errors] == ["time_limit"] and report.errors[0].path == "package-lock.json"
    assert report.dependencies["complete"] is False


# --- claim A19: the report and its schema ---------------------------------------------------------------------------------------

def test_the_report_validates_and_advisory_is_only_on_sw_dep_findings(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"package-lock.json": LOCK,
                                          ".mcp.json": json.dumps({"mcpServers": {"r": {"url": "http://api.example.com/mcp"}}})})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    schema = json.loads((ROOT / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(report)
    assert {f["rule_id"]: "advisory" in f for f in report["findings"]} == {"SW-CFG-001": False, "SW-DEP-001": True}
    properties = schema["properties"]["dependencies"]["properties"]
    advisory = schema["$defs"]["finding"]["properties"]["advisory"]["properties"]
    assert properties["lookup"]["enum"] == advisory["lookup"]["enum"] == [dependencies.ONLINE, dependencies.OFFLINE,
                                                                               dependencies.SPELLWARDEN]  # 1.36.0
    assert advisory["severity_source"]["enum"] == ["database", "cvss_v3", "unrated", "unread"]


def test_a_guard_the_scanner_does_not_read_through_is_counted_and_not_looked_up(tmp_path, run_cli, database):
    """1.31.0 review m5: an entry `guardline.hidden_guard` recognises (spellwarden guard started through another program) is
    not read through, so its launches are counted as packages not checked, never looked up as if read whole."""
    mcp = {"mcpServers": {"s": {"command": "npx", "args": ["-y", "sw-fixture-left@1.2.0", "spellwarden", "guard"]}}}
    root = write_tree(tmp_path / "repo", {".mcp.json": json.dumps(mcp, indent=2)})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [f for f in report["findings"] if f["rule_id"].startswith("SW-DEP")] == []
    assert report["dependencies"]["not_checked"] == 1 and report["dependencies"]["complete"] is False
    assert [n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up" and n["path"] == ".mcp.json#s"] == [
        "starts spellwarden guard in a form the scanner does not read through; the packages it launches are not looked up"]
