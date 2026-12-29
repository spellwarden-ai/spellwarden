"""The format `attestation` through the command: the statement a scan writes for every fixture repository, the two types and when
each is written, what is counted open, accepted and reviewed, what stays outside every item, what a statement never holds, the
refusals, and that no other output changes."""
from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import re
import sys
from datetime import date
from pathlib import Path

import pytest
from attestation_support import schema_problems
from reviewed_lines_helpers import ATTACK, FRONT, LINE, NOTES, SKILL_PATH, use

from spellwarden_scan import Finding, Location, jcs_canonicalize
from spellwarden_scan import attestation as att
from spellwarden_scan.evidence import fingerprint

from spellwarden_cli import identities, run
from spellwarden_cli.output import attestation as output
from spellwarden_cli.report import AgentReport, Notice, ReportFinding
from spellwarden_cli.settings import Settings

pytestmark = pytest.mark.usefixtures("fails_at_high")

ROOT = Path(__file__).resolve().parents[2]
SKILL = "---\nname: {name}\ndescription: Does {name}.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\nRun it.\n"
AS_OF = "2026-12-21"
FORBIDDEN_KEYS = {"evidence", "fingerprint", "location", "line", "message", "title"}


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RECORDER = _load("record_1_42_0_for_attestation", ROOT / "tests" / "golden" / "record_1_42_0.py")
sys.path.insert(0, str(ROOT / "tests" / "golden"))
import fixture_reports  # noqa: E402  (found through the path the recorder added)

GOLDEN = json.loads((ROOT / "tests" / "golden" / "1.42.0" / "digests.json").read_text(encoding="utf-8"))["reports"]


def attest(run_cli, repo, directory: Path, *args: str, env=None):
    """`(exit code, statement or None, raw bytes or None, stderr)` of a scan that writes the attestation to a file."""
    target = directory / "attestation.json"
    target.unlink(missing_ok=True)
    code, _out, err = run_cli(["scan", str(repo), "--format", "attestation", "--output", str(target), "--no-telemetry",
                               "--as-of", AS_OF, *args], env=env)
    raw = target.read_bytes() if target.exists() else None
    return code, (json.loads(raw) if raw is not None else None), raw, err


def report_json(run_cli, repo, *args: str):
    code, out, _err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry", "--as-of", AS_OF, *args])
    return code, json.loads(out)


def strings_of(value):
    if isinstance(value, dict):
        for key, member in value.items():
            yield key
            yield from strings_of(member)
    elif isinstance(value, list):
        for member in value:
            yield from strings_of(member)
    elif isinstance(value, str):
        yield value


def keys_of(value):
    if isinstance(value, dict):
        for key, member in value.items():
            yield key
            yield from keys_of(member)
    elif isinstance(value, list):
        for member in value:
            yield from keys_of(member)


def by_subject(statement: dict, subject: str) -> dict:
    return next(item for item in statement["predicate"]["items"] if item["subject"] == subject)


# --- every fixture repository -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("source", RECORDER.roots())
def test_every_fixture_gets_a_valid_statement_or_is_told_it_has_no_item(source, tmp_path, run_cli):
    repo = fixture_reports.build_repo(source, tmp_path / "repo")
    plain_code, report = report_json(run_cli, repo)
    code, statement, raw, err = attest(run_cli, repo, tmp_path)
    assert code == plain_code, err  # the exit code is the scan's, whatever is written
    if statement is None:
        assert "attestation_no_subjects" in err
        return
    assert att.check_statement(statement) == [] and schema_problems(statement) == []
    assert raw == jcs_canonicalize(statement)  # the payload is its own RFC 8785 form, with no line end
    names = [subject["name"] for subject in statement["subject"]]
    assert names == sorted(names) and len(set(names)) == len(names)
    assert [item["subject"] for item in statement["predicate"]["items"]] == names
    assert statement["predicate"]["exit_code"] == plain_code
    assert not FORBIDDEN_KEYS & set(keys_of(statement))  # no evidence, no path of a finding, no line, no fingerprint
    text = raw.decode("utf-8")
    for row in report["findings"]:
        assert row["fingerprint"] not in text
        assert len(row["evidence"]) < 8 or row["evidence"] not in text
    if plain_code == 2:
        assert statement["predicateType"] == att.SCAN_INCOMPLETE_PREDICATE_TYPE
    expected = att.SCAN_PREDICATE_TYPE if plain_code != 2 else att.SCAN_INCOMPLETE_PREDICATE_TYPE
    assert statement["predicateType"] == expected


@pytest.mark.usefixtures("weighed_as_1_49_0")  # 2.0.0 lowered some severities (tests/weights_1_49_0.py)
def test_the_fixture_run_without_the_format_is_what_1_42_0_printed_even_when_the_format_is_written_beside_the_others(tmp_path):
    extra = ("--format", "attestation", "--output", str(tmp_path / "statement.json"))
    assert RECORDER.report_digests(extra=extra) == GOLDEN


# --- the two types ----------------------------------------------------------------------------------------------------------

def test_a_skill_read_in_full_is_clean_under_the_scan_type(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {"skills/deploy/SKILL.md": SKILL.format(name="deploy")})
    code, statement, _raw, err = attest(run_cli, repo, tmp_path)
    assert (code, statement["predicateType"]) == (0, att.SCAN_PREDICATE_TYPE), err
    item = by_subject(statement, "skill:skills/deploy")
    assert (item["result"], item["kind"], item["digest_form"], item["name"]) == ("clean", "skill", "spellwarden-package-v1", "deploy")
    assert item["open_counts"] == {"critical": 0, "high": 0, "low": 0, "medium": 0}
    assert statement["predicate"]["signer"] == "ci" and statement["predicate"]["statement_id"] is None
    assert statement["predicate"]["run"]["where"] == "local"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", statement["predicate"]["scanned_at"])
    assert "attestation_written" in err and "1 items, 0 not identified" in err and "attestation_incomplete_type" not in err


def test_a_skill_with_a_file_too_large_to_read_is_incomplete_and_the_type_says_so(make_repo, run_cli, tmp_path):
    files = {"skills/big/SKILL.md": SKILL.format(name="big"), "skills/big/data.txt": b"a" * (10 * 1024 * 1024 + 1)}
    repo = make_repo(tmp_path / "repo", files)
    code, statement, _raw, err = attest(run_cli, repo, tmp_path)
    assert code == 2
    assert statement["predicateType"] == att.SCAN_INCOMPLETE_PREDICATE_TYPE
    assert statement["predicate"]["exit_code"] == 2
    item = by_subject(statement, "skill:skills/big")
    assert item["result"] == "incomplete" and item["open_counts"] is None
    assert item["incomplete"] == {"code": "unreadable", "path": "skills/big/data.txt", "class": "customer",
                                  "limit": output.LIMIT_WORDS["unreadable"]}
    assert "attestation_incomplete_type" in err


def test_an_error_that_belongs_to_no_item_is_listed_and_makes_the_statement_incomplete(make_repo, run_cli, tmp_path):
    files = {"skills/a/SKILL.md": SKILL.format(name="a"), "AGENTS.md": b"a" * (10 * 1024 * 1024 + 1)}
    code, statement, _raw, _err = attest(run_cli, make_repo(tmp_path / "repo", files), tmp_path)
    assert code == 2 and statement["predicateType"] == att.SCAN_INCOMPLETE_PREDICATE_TYPE
    assert [(error["code"], error["path"]) for error in statement["predicate"]["errors"]] == [("unreadable", "AGENTS.md")]
    assert by_subject(statement, "skill:skills/a")["result"] == "clean"


# --- open, accepted and reviewed ----------------------------------------------------------------------------------------------

def test_a_finding_a_baseline_holds_back_is_accepted_and_the_item_is_not_clean(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {SKILL_PATH: FRONT + ATTACK + "\n"})
    code, statement, _raw, _err = attest(run_cli, repo, tmp_path)
    assert code == 1
    item = by_subject(statement, "skill:skills/notes")
    assert (item["result"], item["open_counts"]["high"]) == ("findings", 1)
    code, _out, err = run_cli(["baseline", "add", str(repo), "--all", "--reason", "Reviewed in a test.", "--as-of", AS_OF])
    assert code == 0, err
    code, statement, _raw, _err = attest(run_cli, repo, tmp_path)
    assert code == 0
    item = by_subject(statement, "skill:skills/notes")
    assert item["result"] == "findings"
    assert (item["open_counts"]["high"], item["accepted_counts"]["high"]) == (0, 1)
    assert item["rules"] == [] and item["accepted_rules"] == [{"rule_id": "SW-SKL-001", "severity": "high", "count": 1},
                                                                {"rule_id": "SW-SKL-008", "severity": "medium", "count": 1}]
    assert statement["predicate"]["settings"]["baseline"] is True


def test_a_line_spellwardens_review_judged_harmless_is_reviewed_and_with_no_reviewed_it_is_open(make_repo, run_cli, tmp_path,
                                                                                               monkeypatch):
    use(monkeypatch, LINE)
    repo = make_repo(tmp_path / "repo", {SKILL_PATH: NOTES})
    code, statement, _raw, _err = attest(run_cli, repo, tmp_path)
    assert code == 0
    item = by_subject(statement, "skill:skills/notes")
    assert item["result"] == "findings" and item["open_counts"]["high"] == 0 and item["accepted_counts"]["high"] == 0
    assert item["reviewed_counts"]["high"] == 1
    assert item["reviewed"] == [{"id": "RL-0001", "rule_id": "SW-SKL-001", "severity": "high", "count": 1}]
    assert statement["predicate"]["settings"]["reviewed"] is True
    code, statement, _raw, _err = attest(run_cli, repo, tmp_path, "--no-reviewed")
    item = by_subject(statement, "skill:skills/notes")
    assert (code, item["open_counts"]["high"], item["reviewed_counts"]["high"]) == (1, 1, 0)
    assert statement["predicate"]["settings"]["reviewed"] is False


def test_a_preset_that_turns_a_finding_off_changes_no_count(run_cli, tmp_path):
    plain_repo = fixture_reports.build_repo("fixtures/presets", tmp_path / "plain")
    preset_repo = fixture_reports.build_repo("fixtures/presets", tmp_path / "preset")
    _code, plain, _raw, _err = attest(run_cli, plain_repo, tmp_path)
    _code, with_preset, _raw, _err = attest(run_cli, preset_repo, tmp_path, "--preset", "low-noise")
    _, plain_report = report_json(run_cli, plain_repo)
    _, preset_report = report_json(run_cli, preset_repo, "--preset", "low-noise")
    assert len(preset_report["findings"]) < len(plain_report["findings"])  # the preset did turn something off
    counts = [(item["subject"], item["open_counts"], item["rules"]) for item in plain["predicate"]["items"]]
    assert counts == [(item["subject"], item["open_counts"], item["rules"]) for item in with_preset["predicate"]["items"]]
    assert plain["predicate"]["outside_items"] == with_preset["predicate"]["outside_items"]
    assert with_preset["predicate"]["settings"]["preset"] == "low-noise"


def test_a_finding_in_an_instruction_file_is_counted_outside_every_item(make_repo, run_cli, tmp_path):
    files = {"skills/a/SKILL.md": SKILL.format(name="a"), "AGENTS.md": f"# Notes\n\n{ATTACK}\n"}
    _code, report = report_json(run_cli, make_repo(tmp_path / "plain", files))
    assert any(row["location"]["path"] == "AGENTS.md" for row in report["findings"])
    code, statement, _raw, _err = attest(run_cli, make_repo(tmp_path / "repo", files), tmp_path)
    assert code == 1
    assert by_subject(statement, "skill:skills/a")["result"] == "clean"
    assert sum(statement["predicate"]["outside_items"]["open_counts"].values()) >= 1


# --- hand-made reports: the rules of attribution -----------------------------------------------------------------------------

@pytest.fixture
def prepared(make_repo, tmp_path):
    """A report of a run with a skill and an unprobed server, as `run.scan` leaves it for this format."""
    files = {"skills/a/SKILL.md": SKILL.format(name="a"), ".mcp.json": json.dumps(
        {"mcpServers": {"docs": {"url": "https://docs.example.com/mcp"}, "wiki": {"url": "https://docs.example.com/mcp"}}}, indent=2)}
    repo = make_repo(tmp_path / "repo", files)
    options = run.ScanOptions(root=str(repo), settings=Settings(), as_of=date(2026, 12, 21), env={}, attestation=True)
    return run.scan(options)


def finding(rule_id: str, path: str, line: int | None = 3, severity: str = "high", **more) -> Finding:
    return Finding(rule_id=rule_id, severity=severity, title="t", location=Location(path, line), evidence="e",
                   fingerprint=fingerprint(rule_id, path, "e"), **more)


def facts(report, rows, **replace):
    data = dataclasses.replace(report.attestation, findings=tuple(rows))
    return output.facts_of(dataclasses.replace(report, **replace), data, scanned_at="2026-12-21T10:00:00Z")


def server_of(report):
    return next(row for row in report.attestation.identities.items if row.kind == "mcp-server")


def item_of(result, subject):
    return next(item for item in result.items if item.subject == subject)


def test_the_run_prepared_for_the_format_names_the_skill_and_the_one_server_two_entries_make(prepared):
    subjects = [row.subject for row in prepared.attestation.identities.items]
    assert len(subjects) == 2 and "skill:skills/a" in subjects and sum(name.startswith("mcp-server:") for name in subjects) == 1
    assert len(server_of(prepared).keys) == 2 and len(server_of(prepared).entries) == 2


def test_a_finding_is_the_item_it_names_and_a_config_finding_goes_to_every_entry_on_its_line(prepared):
    server = server_of(prepared)
    path, line = server.entries[0]
    result = facts(prepared, [ReportFinding(finding("SW-SKL-004", "skills/a/SKILL.md"), "skills/a"),
                              ReportFinding(finding("SW-CFG-001", path, line), path)])
    assert item_of(result, "skill:skills/a").open_counts["high"] == 1
    assert item_of(result, server.subject).open_counts["high"] == 1
    assert sum(result.outside_open.values()) == 0
    unknown = facts(prepared, [ReportFinding(finding("SW-CFG-001", path, 999), path)])
    assert sum(unknown.outside_open.values()) == 1 and item_of(unknown, server.subject).open_counts["high"] == 0


def test_a_finding_on_an_item_that_two_agents_share_counts_when_one_of_them_does(prepared):
    item = "a2a-agent:https://agents.example.com/card.json"
    base, added = (AgentReport(item, "remote", "direct", "skipped", skip_reason="probe_off", counts_toward_exit=counts)
                   for counts in (False, True))
    row = ReportFinding(finding("SW-A2A-020", ".spellwarden/config.yml"), item)
    data = dataclasses.replace(prepared.attestation, findings=(row,))
    for agents, counted in (((base, added), True), ((added, base), True), ((base, base), False), ((added,), True)):
        report = dataclasses.replace(prepared, findings=(row,), agents=agents)
        assert output.outside_items(report, data) == [(row, counted)]
        assert report.exit_code() == (1 if counted else 0)


def test_an_organisations_rule_and_a_registry_verdict_are_one_rule_in_a_statement(prepared):
    rows = [ReportFinding(finding(rule, "skills/a/SKILL.md"), "skills/a") for rule in ("SW-ORG-010", "SW-REG-001", "SW-ORG-011")]
    result = facts(prepared, rows)
    assert item_of(result, "skill:skills/a").rules == [("organisation-policy", "high", 3)]


def test_the_severity_counted_is_the_one_the_gate_compares(prepared):
    lowered = finding("SW-SKL-020", "skills/a/SKILL.md", severity="low", lowered_from="high")
    result = facts(prepared, [ReportFinding(lowered, "skills/a")])
    assert dict(item_of(result, "skill:skills/a").open_counts)["high"] == 1


def test_an_error_inside_an_item_makes_it_incomplete_and_one_outside_is_a_run_error(prepared):
    result = facts(prepared, [], errors=(Notice("time_limit", "skills/a/refs/x.md", "m"), Notice("unreadable", "AGENTS.md", "m")))
    item = item_of(result, "skill:skills/a")
    assert item.result == "incomplete" and item.open_counts is None
    assert item.incomplete == {"code": "time_limit", "path": "skills/a/refs/x.md", "limit": output.LIMIT_WORDS["time_limit"],
                               "class": "customer"}
    assert result.errors == [("unreadable", "AGENTS.md", "customer")]


def test_notices_are_attached_by_class_and_never_change_the_result(prepared):
    notices = (Notice("bytecode_not_judged", "skills/a/x.pyc", "m"), Notice("probe_list_incomplete", server_of(prepared).keys[0], "m"),
               Notice("findings_truncated", "", "m"), Notice("osv_lookup_incomplete", "", "m"), Notice("description_lint", "", "m"))
    result = facts(prepared, [], notices=notices)
    assert sorted(item_of(result, "skill:skills/a").notices) == [("bytecode_not_judged", "content"), ("findings_truncated", "output"),
                                                                  ("osv_lookup_incomplete", "remote")]
    server = server_of(prepared).subject
    assert ("probe_list_incomplete", "remote") in item_of(result, server).notices
    assert item_of(result, "skill:skills/a").result == "clean" and result.notices_total == 5


def test_an_incomplete_dependency_lookup_is_said_in_the_settings_and_counts_nothing_else(prepared):
    block = {"lookup": "osv.dev", "database": {}, "complete": False, "files": 1, "packages": 2, "checked": 1, "not_checked": 1}
    report = dataclasses.replace(prepared, dependencies=block)
    settings = identities.settings_block(run.ScanOptions(root=".", settings=Settings(), as_of=date(2026, 12, 21)), report)
    assert settings["lookups"]["dependencies"] == {"source": "osv.dev", "database": None, "complete": False}
    assert settings["lookups"]["advisories"] == {"source": "shipped", "complete": True}


def test_a_connected_runs_policy_is_named_by_its_hash_and_its_rule_count_only(prepared):
    connected = {"policy": {"source": "pack", "pack_id": "a" * 32, "version": "1.3", "sha256": "b" * 64,
                            "org_rule_ids": ["SW-ORG-010", "SW-ORG-011"]}}
    settings = identities.settings_block(run.ScanOptions(root=".", settings=Settings(), as_of=date(2026, 12, 21)),
                                         dataclasses.replace(prepared, connected=connected))
    assert settings["policy"] == {"source": "pack", "pack_id": None, "pack_version": None, "pack_sha256": "b" * 64,
                                  "org_rule_ids": [], "org_rule_count": 2}


# --- what a statement never holds -------------------------------------------------------------------------------------------

def test_a_credential_in_a_folder_name_and_a_control_character_in_another_are_not_written(make_repo, run_cli, tmp_path):
    token = "sk-test-" + "0123456789abcdefghijABCDEFGHIJ0123456789"
    files = {f"skills/{token}/SKILL.md": SKILL.format(name="plain"), "skills/ev\u202eil/SKILL.md": SKILL.format(name="evil")}
    code, statement, raw, err = attest(run_cli, make_repo(tmp_path / "repo", files), tmp_path)
    assert statement is not None, err
    text = raw.decode("utf-8")
    assert token not in text and "\u202e" not in text
    assert {item["name"] for item in statement["predicate"]["items"]} >= {"evil"}


# --- the refusals --------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("flag", ["--user", "--staged"])
def test_the_format_is_refused_for_a_workstation_and_for_the_index(make_repo, run_cli, tmp_path, flag):
    repo = make_repo(tmp_path / "repo", {"skills/a/SKILL.md": SKILL.format(name="a")})
    code, out, err = run_cli(["scan", str(repo), "--format", "attestation", flag])
    assert code == 2 and out == "" and "--format attestation" in err and flag in err


def test_more_items_than_one_statement_carries_write_no_file_and_leave_the_exit_code(make_repo, run_cli, tmp_path, monkeypatch):
    files = {f"skills/s{n}/SKILL.md": SKILL.format(name=f"s{n}") for n in range(3)}
    repo = make_repo(tmp_path / "repo", files)
    plain_code, _ = report_json(run_cli, repo)
    monkeypatch.setattr(att, "SUBJECTS_MAX", 2)
    code, statement, _raw, err = attest(run_cli, repo, tmp_path)
    assert (code, statement) == (plain_code, None)
    assert "attestation_too_many_subjects: This scan found 3 items with a digest; one attestation covers at most 1,000." in err
    assert "wrote the attestation report" not in err


def test_the_notices_of_the_format_go_to_stderr_and_a_quiet_run_leaves_them_out(make_repo, run_cli, tmp_path):
    files = {"skills/a/SKILL.md": SKILL.format(name="a"), "skills/b/SKILL.md": SKILL.format(name="b"), ".mcp.json": json.dumps(
        {"mcpServers": {"plain": {"url": "http://plain.example.com/mcp"}}})}
    repo = make_repo(tmp_path / "repo", files)
    _code, _statement, _raw, err = attest(run_cli, repo, tmp_path)
    assert "attestation_unidentified: .mcp.json#plain has no stable digest (insecure), so the attestation does not cover it." in err
    assert "2 items, 1 not identified" in err
    _code, statement, _raw, err = attest(run_cli, repo, tmp_path, "--quiet")
    assert statement is not None and "attestation_" not in err
    assert statement["predicate"]["unidentified"] == [{"kind": "mcp-server", "path": ".mcp.json#plain", "reason": "insecure"}]


def test_the_statement_goes_to_stdout_without_a_line_end_when_no_file_is_named(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {"skills/a/SKILL.md": SKILL.format(name="a")})
    code, out, err = run_cli(["scan", str(repo), "--format", "attestation", "--no-telemetry"])
    assert code == 0, err
    assert out == json.dumps(json.loads(out), separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    assert hashlib.sha256(out.encode("utf-8")).hexdigest() == hashlib.sha256(jcs_canonicalize(json.loads(out))).hexdigest()
    assert "attestation_written" not in err and "Wrote the scan attestation" not in err


@pytest.mark.parametrize("root", RECORDER.roots())
def test_no_preset_changes_a_count_of_any_fixture_repository(run_cli, tmp_path, root):
    repo = fixture_reports.build_repo(root, tmp_path / "repo")
    _code, plain, _raw, _err = attest(run_cli, repo, tmp_path / "plain")
    if plain is None:  # nothing with a digest (a server named by an insecure address, settings alone): no statement either way
        for preset in ("strict", "balanced", "low-noise"):
            assert attest(run_cli, repo, tmp_path / preset, "--preset", preset)[1] is None, preset
        return
    expected = [(item["subject"], item["result"], item["open_counts"], item["accepted_counts"], item["rules"])
                for item in plain["predicate"]["items"]]
    for preset in ("strict", "balanced", "low-noise"):
        _code, statement, _raw, _err = attest(run_cli, repo, tmp_path / preset, "--preset", preset)
        assert [(item["subject"], item["result"], item["open_counts"], item["accepted_counts"], item["rules"])
                for item in statement["predicate"]["items"]] == expected, preset
        assert statement["predicate"]["outside_items"] == plain["predicate"]["outside_items"], preset
