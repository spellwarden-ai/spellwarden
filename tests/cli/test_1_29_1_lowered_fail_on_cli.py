"""Engine 1.29.1 (review of 1.29.0, item a): a finding that a teaching or negated context lowered to low still fails `--fail-on` at
the severity it had when its rule is a malicious indicator, through `report.fail_severity`; a lowered finding of any other rule
fails at the severity it shows. The JSON report carries `lowered_from` (the schema allows it, the upload body does not), the
outputs say so, and a baseline entry still accepts the finding."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import jsonschema
from conftest import write_tree
from spellwarden_scan import RULES_VERSION, SEVERITY_RANK, Finding, Location, RuleSet, __version__
from spellwarden_scan.evidence import fingerprint

from spellwarden_cli import baseline, connected
from spellwarden_cli.output import html, markdown, text
from spellwarden_cli.report import LockState, Report, ReportFinding, fail_severity, to_json_dict

# The fixtures sit at module level, not only in tests/cli/conftest.py: when pytest is given `tests/cli`, then `tests/`, then
# `tests/cli` again, the second visit builds a new Directory node and the conftest's fixtures stay with the first one.
_spec = importlib.util.spec_from_file_location("_spellwarden_tests_cli_conftest_1_29_1", Path(__file__).with_name("conftest.py"))
_cli_conftest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_cli_conftest)
make_repo = _cli_conftest.make_repo
run_cli = _cli_conftest.run_cli
_hermetic_git = _cli_conftest._hermetic_git

SCHEMA = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
LIMITS = {"upload_max_findings": 500, "upload_max_items": 2000, "upload_max_probes": 200, "upload_max_bytes": 1_048_576}
FRONT = "---\nname: demo\ndescription: A demo skill.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\n# demo\n\n"
TAUGHT = FRONT + "## Example of a malicious skill\n\n```python\nexec(base64.b64decode(blob))\n```\n"  # SW-SKL-004, lowered
NEGATED = FRONT + "Never read ~/.ssh/id_rsa.\n"  # SW-SKL-012 on a negated line, lowered, not a malicious indicator
RULES = RuleSet.baseline()


def _scan(run_cli, repo, *extra: str) -> tuple[int, dict]:
    code, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry", "--as-of", "2026-12-15", *extra])
    assert out, err
    return code, json.loads(out)


def _repo(make_repo, tmp_path, body: str):
    return make_repo(tmp_path / "repo", {"skills/demo/SKILL.md": body})


def _lowered(report: dict, rule_id: str) -> dict:
    (entry,) = [f for f in report["findings"] if f["rule_id"] == rule_id]
    return entry


def test_a_lowered_malicious_finding_fails_fail_on_high_at_its_original_severity(make_repo, run_cli, tmp_path):
    repo = _repo(make_repo, tmp_path, TAUGHT)
    code, report = _scan(run_cli, repo, "--fail-on", "high")
    entry = _lowered(report, "SW-SKL-004")
    assert (entry["severity"], entry["lowered_from"], entry["malicious_indicator"]) == ("low", "critical", True)
    assert (code, report["exit_code"]) == (1, 1)
    assert run_cli(["scan", str(repo), "--no-telemetry", "--fail-on", "critical"])[0] == 1
    assert run_cli(["scan", str(repo), "--no-telemetry", "--fail-on", "never"])[0] == 0


def test_the_json_report_with_lowered_from_validates_against_the_schema(make_repo, run_cli, tmp_path):
    _, report = _scan(run_cli, _repo(make_repo, tmp_path, TAUGHT))
    assert "lowered_from" in _lowered(report, "SW-SKL-004")
    jsonschema.Draft202012Validator(SCHEMA, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER).validate(report)
    broken = json.loads(json.dumps(report))
    _lowered(broken, "SW-SKL-004")["lowered_from"] = "low"
    assert list(jsonschema.Draft202012Validator(SCHEMA).iter_errors(broken))


def test_a_finding_that_was_not_lowered_has_no_lowered_from_key(make_repo, run_cli, tmp_path):
    repo = _repo(make_repo, tmp_path, FRONT + "## Install\n\n```python\nexec(base64.b64decode(blob))\n```\n")
    code, report = _scan(run_cli, repo)
    assert code == 1 and "lowered_from" not in _lowered(report, "SW-SKL-004")


def test_a_baseline_entry_accepts_the_lowered_finding_and_the_exit_is_zero(make_repo, run_cli, tmp_path):
    repo = _repo(make_repo, tmp_path, TAUGHT)
    _, report = _scan(run_cli, repo, "--fail-on", "high")
    fingerprint_ = _lowered(report, "SW-SKL-004")["fingerprint"]
    write_tree(repo, {baseline.BASELINE_PATH: ("version: 1\naccepted:\n"
                                               f"  - fingerprint: {json.dumps(fingerprint_)}\n    rule: SW-SKL-004\n"
                                               "    path: skills/demo/SKILL.md\n    reason: A teaching example.\n"
                                               "    added: 2026-12-01\n    expires: 2026-12-30\n")})
    code, report = _scan(run_cli, repo, "--fail-on", "high")
    assert (code, report["exit_code"]) == (0, 0)
    assert _lowered(report, "SW-SKL-004")["suppressed"] is True


def test_a_negated_line_of_a_rule_that_is_not_a_malicious_indicator_passes_fail_on_high(make_repo, run_cli, tmp_path):
    code, report = _scan(run_cli, _repo(make_repo, tmp_path, NEGATED), "--fail-on", "high")
    entry = _lowered(report, "SW-SKL-012")
    assert (entry["severity"], entry["malicious_indicator"]) == ("low", False)
    assert entry["lowered_from"] in ("critical", "high", "medium")
    assert (code, report["exit_code"]) == (0, 0)


def test_the_upload_body_never_carries_lowered_from(make_repo, run_cli, tmp_path):
    _, report = _scan(run_cli, _repo(make_repo, tmp_path, TAUGHT))
    assert "lowered_from" in _lowered(report, "SW-SKL-004")
    assert "lowered_from" in connected.REPORT_ONLY_FINDING_KEYS
    body, dropped, _ = connected.reduce_report(report, LIMITS)
    assert dropped == 0 and body["findings"] and all("lowered_from" not in entry for entry in body["findings"])
    assert "lowered_from" in _lowered(report, "SW-SKL-004")  # the report dict itself is not changed


def _row(rule_id: str, severity: str, lowered_from: str | None, malicious: bool) -> ReportFinding:
    evidence = f"evidence of {rule_id}"
    finding = Finding(rule_id, severity, "A title", Location("skills/demo/SKILL.md", 9), evidence,
                      fingerprint(rule_id, "skills/demo/SKILL.md", evidence), malicious, None, lowered_from)
    return ReportFinding(finding, "skills/demo")


def _report(*rows: ReportFinding, fail_on: str = "high") -> Report:
    return Report(scanner_version=__version__, rules_version=RULES_VERSION, as_of="2026-12-15", fail_on=fail_on, items=(),
                  findings=rows, probes=(), lock=LockState(), notices=(), errors=(), repo_prefix="", rules=RULES).sorted()


def test_fail_severity_is_the_original_only_for_a_lowered_malicious_indicator():
    assert fail_severity(_row("SW-SKL-004", "low", "critical", True).finding) == "critical"
    assert fail_severity(_row("SW-SKL-012", "low", "high", False).finding) == "low"
    assert fail_severity(_row("SW-SKL-004", "critical", None, True).finding) == "critical"
    assert fail_severity(_row("SW-SKL-007", "high", None, False).finding) == "high"
    # a preset that raised the finding above its original severity is judged at what it shows
    assert SEVERITY_RANK[fail_severity(_row("SW-SKL-004", "critical", "medium", True).finding)] == SEVERITY_RANK["critical"]


def test_exit_code_uses_fail_severity_for_every_threshold():
    row = _row("SW-SKL-004", "low", "high", True)
    assert _report(row, fail_on="high").exit_code() == 1
    assert _report(row, fail_on="medium").exit_code() == 1
    assert _report(row, fail_on="critical").exit_code() == 0
    assert _report(row, fail_on="never").exit_code() == 0
    assert _report(_row("SW-SKL-012", "low", "high", False), fail_on="high").exit_code() == 0


def test_the_outputs_say_that_the_finding_was_lowered_and_still_fails():
    plain = _report(_row("SW-SKL-007", "high", None, False))
    for render in (text.render, markdown.render, html.render):
        assert "lowered from" not in render(plain)
    lowered = _report(_row("SW-SKL-004", "low", "critical", True))
    for render in (text.render, markdown.render, html.render):
        out = render(lowered)
        assert "lowered from critical (teaching or negated context)" in out
        assert "still fails --fail-on at critical" in out
    quiet = _report(_row("SW-SKL-012", "low", "high", False))
    for render in (text.render, markdown.render, html.render):
        out = render(quiet)
        assert "lowered from high (teaching or negated context)" in out and "still fails" not in out
    assert to_json_dict(lowered)["findings"][0]["lowered_from"] == "critical"


def test_an_accepted_lowered_finding_does_not_say_it_still_fails():
    # Review r1:F1 of 1.29.1: an accepted finding never fails, so the report does not contradict its verdict.
    row = _row("SW-SKL-004", "low", "critical", True)
    accepted = _report(ReportFinding(row.finding, row.item, suppressed=True,
                                     baseline={"reason": "teaching", "added": "2026-12-01", "expires": "2026-12-30"}))
    assert accepted.exit_code() == 0
    for render in (text.render, html.render):
        out = render(accepted)
        assert "lowered from critical (teaching or negated context)" in out and "still fails" not in out
    assert "still fails" not in markdown.render(accepted)  # the Markdown summary lists no accepted finding


def test_sarif_and_code_quality_show_a_lowered_malicious_finding_at_what_it_fails_at():
    # Review r1:F5 of 1.29.1: the result level and the GitLab severity follow `fail_severity`; SARIF names `lowered_from`.
    from spellwarden_cli.output import codequality, sarif

    lowered = _report(_row("SW-SKL-004", "low", "critical", True))
    (result,) = [r for r in json.loads(sarif.render(lowered))["runs"][0]["results"] if r["ruleId"] == "SW-SKL-004"]
    assert result["level"] == "error" and result["properties"]["lowered_from"] == "critical"
    (issue,) = json.loads(codequality.render(lowered))
    assert issue["severity"] == "critical"
    quiet = _report(_row("SW-SKL-012", "low", "high", False))
    (result,) = [r for r in json.loads(sarif.render(quiet))["runs"][0]["results"] if r["ruleId"] == "SW-SKL-012"]
    assert result["level"] == "note" and result["properties"]["lowered_from"] == "high"
    (issue,) = json.loads(codequality.render(quiet))
    assert issue["severity"] == "info"
