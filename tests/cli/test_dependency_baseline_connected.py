"""Engine 1.31.0 (spec 5.12; claims A22, A23): SW-DEP findings in the baseline commands and in connected mode. The baseline
commands look dependencies up only in an offline database they are given (`--osv-db`), never online and never through
SPELLWARDEN_OSV_DB; an SW-DEP entry they could not judge is kept and listed as `lookup`; `--rule SW-DEP-NNN` accepts a
fingerprint from another report, SW-DEP-002 for at most 30 days. Connected mode leaves SW-DEP findings and the `dependencies` block
out of the upload body and says so with a notice; the exit code is the report's."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from fake_osv import Downloads, goog_hash, osv_zip
from jsonschema import Draft202012Validator
from osv_records import EVIL, LEFT
from test_connected_upload import LIMITS, env_of, posts, repo_of, report_dict, serve, unlisted_fields, validate_fields

from spellwarden_cli import connected, osv_api, osv_db

LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/sw-fixture-left": {"version": "1.2.0"},
                                                      "node_modules/sw-fixture-evil": {"version": "1.0.0"}}}, indent=2) + "\n"


@pytest.fixture
def database(tmp_path, monkeypatch):
    body = osv_zip(LEFT, EVIL)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads({"npm": (200, [("X-Goog-Hash", goog_hash(body))], body)}))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "db", ["npm"])
    return str(tmp_path / "db")


def entries(repo) -> list[dict]:
    return yaml.safe_load((repo / ".spellwarden" / "baseline.yml").read_text(encoding="utf-8"))["accepted"]


def test_add_all_with_the_database_accepts_sw_dep_findings_and_prune_without_it_keeps_them(make_repo, run_cli, tmp_path, database):
    repo = make_repo(tmp_path / "repo", {"package-lock.json": LOCK})
    code, out, err = run_cli(["baseline", "add", str(repo), "--all", "--reason", "Pinned by the vendor.", "--as-of", "2026-12-03",
                              "--osv-db", database])
    assert (code, err) == (0, "") and out.splitlines() == ["Accepted 2 findings in .spellwarden/baseline.yml."]  # `\r\n`: Windows
    accepted = {entry["rule"]: entry for entry in entries(repo)}
    assert set(accepted) == {"SW-DEP-001", "SW-DEP-002"} and str(accepted["SW-DEP-002"]["expires"]) == "2027-01-02"
    code, out, _err = run_cli(["baseline", "prune", str(repo), "--as-of", "2026-12-03"])
    assert code == 0 and out.splitlines() == ["Removed 0 entries from .spellwarden/baseline.yml."] and len(entries(repo)) == 2
    code, out, _err = run_cli(["baseline", "list", str(repo), "--as-of", "2026-12-03"])
    assert code == 0 and [line.split()[0] for line in out.splitlines()] == ["lookup", "lookup"]
    code, out, _err = run_cli(["baseline", "list", str(repo), "--as-of", "2026-12-03", "--osv-db", database])
    assert [line.split()[0] for line in out.splitlines()] == ["active", "active"]


def test_an_incomplete_lookup_keeps_and_lists_an_sw_dep_entry_as_lookup(make_repo, run_cli, tmp_path, database):
    # The database holds npm only; the PyPI package was not looked up, so the entry for it cannot be judged (F1).
    repo = make_repo(tmp_path / "repo", {"requirements.txt": "sw-fixture-py==1.0\n"})
    code, _out, err = run_cli(["baseline", "add", str(repo), "--fingerprint", "ab" * 32, "--rule", "SW-DEP-001",
                               "--finding-path", "requirements.txt", "--reason", "Accepted from the CI report.",
                               "--as-of", "2026-12-03"])
    assert (code, err) == (0, "")
    code, out, _err = run_cli(["baseline", "list", str(repo), "--as-of", "2026-12-03", "--osv-db", database])
    assert code == 0 and [line.split()[0] for line in out.splitlines()] == ["lookup"]
    code, out, _err = run_cli(["baseline", "prune", str(repo), "--as-of", "2026-12-03", "--osv-db", database])
    assert code == 0 and out.splitlines() == ["Removed 0 entries from .spellwarden/baseline.yml."] and len(entries(repo)) == 1


def test_the_baseline_commands_never_look_up_online(make_repo, run_cli, tmp_path, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("a baseline command looked dependencies up online")

    monkeypatch.setattr(osv_api, "lookup", refuse)
    repo = make_repo(tmp_path / "repo", {"package-lock.json": LOCK, ".spellwarden/config.yml": "version: 1\nosv: true\n"})
    code, out, _err = run_cli(["baseline", "add", str(repo), "--all", "--reason", "x", "--as-of", "2026-12-03"],
                              env={"SPELLWARDEN_OSV": "true", "SPELLWARDEN_OSV_DB": str(tmp_path / "unused")})
    assert code == 0 and out.startswith("Nothing to accept")


def test_rule_accepts_a_fingerprint_of_an_sw_dep_finding_and_keeps_the_malicious_bound(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {"README.md": "x\n"})
    fingerprint = "ab" * 32
    code, _out, err = run_cli(["baseline", "add", str(repo), "--fingerprint", fingerprint, "--rule", "SW-DEP-001",
                               "--finding-path", "package-lock.json", "--reason", "Accepted from the CI report.", "--as-of", "2026-12-03"])
    assert (code, err) == (0, "") and entries(repo)[0]["rule"] == "SW-DEP-001"
    code, _out, err = run_cli(["baseline", "add", str(repo), "--fingerprint", "cd" * 32, "--rule", "SW-DEP-002", "--days", "31",
                               "--reason", "x", "--as-of", "2026-12-03"])
    assert code == 2 and "a malicious indicator can be accepted for at most 30 days" in err
    (repo / ".spellwarden" / "baseline.yml").write_text(
        "version: 1\naccepted:\n  - fingerprint: " + "ef" * 32 + "\n    rule: SW-DEP-002\n    path: x\n    reason: r\n"
        "    added: 2026-12-01\n    expires: 2027-01-01\n", encoding="utf-8")
    code, report_text, _err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry", "--as-of", "2026-12-03"])
    report = json.loads(report_text)
    assert code == 2 and [e["code"] for e in report["errors"]] == ["baseline_invalid"]
    assert "SW-DEP-002 is a malicious-indicator rule: at most 30 days" in report["errors"][0]["message"]


def test_a_baseline_with_sw_dep_entries_validates_against_the_schema():
    schema = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "baseline.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate({"version": 1, "accepted": [
        {"fingerprint": "ab" * 32, "rule": "SW-DEP-002", "path": "package-lock.json", "reason": "r", "added": "2026-12-01",
         "expires": "2026-12-20"}]})


def test_the_upload_leaves_sw_dep_findings_and_the_block_out():
    dependency = {"rule_id": "SW-DEP-001", "severity": "high", "title": "Dependency with a known vulnerability",
                  "location": {"path": "package-lock.json", "line": 7}, "evidence": "e", "fingerprint": "f" * 64,
                  "malicious_indicator": False, "item": "package-lock.json", "suppressed": False, "baseline": None,
                  "advisory": {"id": "GHSA-sw00-test-0001"}}
    other = {**dependency, "rule_id": "SW-SKL-007", "fingerprint": "e" * 64, "item": "skills/s"}
    other.pop("advisory")
    reduced, _dropped, _cut = connected.reduce_report(report_dict(findings=[dependency, other], dependencies={"lookup": "offline"}),
                                                      LIMITS)
    assert [f["rule_id"] for f in reduced["findings"]] == ["SW-SKL-007"] and "dependencies" not in reduced
    body = {"schema": 1, "run": {}, "report": reduced}
    assert [problem for problem in validate_fields(body) if "rule_id" in problem] == []
    assert not {field for field in unlisted_fields(body) if "advisory" in field or "dependencies" in field}


def test_a_connected_upload_says_how_many_sw_dep_findings_stayed_behind(make_repo, run_cli, tmp_path, api_double, database):
    fake, _ = api_double
    serve(fake)
    repo = repo_of(make_repo, tmp_path, {"package-lock.json": LOCK})
    code, out, _err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry", "--osv-db", database], env=env_of())
    report = json.loads(out)
    (request,) = posts(fake)
    body = request[3]
    assert not [f for f in body["report"]["findings"] if f["rule_id"].startswith("SW-DEP")] and "dependencies" not in body["report"]
    (notice,) = [n for n in report["notices"] if n["code"] == "dependency_findings_not_uploaded"]
    assert notice["message"] == ("2 known-vulnerability findings (SW-DEP) are in this report and were not uploaded: the service "
                                 "does not accept them yet")
    assert code == 1 and report["exit_code"] == 1 and body["report"]["exit_code"] == 1
    # review osv m5: the dashboard receives the notice that says why the run failed
    assert [n["message"] for n in body["report"]["notices"] if n["code"] == "dependency_findings_not_uploaded"] == [
        notice["message"]]
