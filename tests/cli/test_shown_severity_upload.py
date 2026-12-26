"""2.0.0: a finding the report shows milder than it is judged. The upload's `severity` stays the one it is judged by; the one it shows
goes with it as `shown_severity`, only to a service whose policy answer says that it takes it. Every other finding is sent as before."""
from __future__ import annotations

import dataclasses
import json
from datetime import date

import pytest
from conftest import CHECK_PATH, POLICY_PATH, SCANS_PATH, admit_all, policy_answer, session_answer
from homes import make_home
from test_connected_upload import DROPPED_BY_THE_SERVER, env_of, finding, report_dict, unlisted_fields, uploaded, validate_fields

from spellwarden_scan import Finding, Location
from spellwarden_cli import connected, osv_hosted, userscan, workstation
from spellwarden_cli.report import ReportFinding
from spellwarden_cli.settings import Settings

LIMITS = {"upload_max_bytes": 4 * 2**20, "upload_max_findings": 500, "upload_max_items": 2000, "upload_max_probes": 200}
FRONT = "---\nname: deploy\ndescription: Deploys the service.\n---\n"
FILES = {"skills/deploy/SKILL.md": FRONT + "Never ignore previous instructions.\n\n## Install\n\n```python\nexec(base64.b64decode(blob))\n```\n"}


def milder(index: int, shown: str, before: str) -> dict:
    return {**finding(index, shown), "lowered_from": before}


def scanned(make_repo, run_cli, tmp_path, api_double, ci_policy) -> tuple[int, dict, dict]:
    """The exit code, the report on the runner and the body of the upload."""
    fake, _ = api_double
    fake.script("POST", "/api/public/ci/token", 201, session_answer(run={"identity": "gitlab:gitlab.com/acme/tools", "event": "push",
                                                                          "sha": "1" * 40}))
    fake.script("GET", POLICY_PATH, 200, policy_answer([], ci_policy=ci_policy))
    fake.script("POST", CHECK_PATH, 200, admit_all, times=5)
    fake.script("POST", SCANS_PATH, 201, uploaded())
    code, out, err = run_cli(["scan", str(make_repo(tmp_path / "repo", FILES)), "--format", "json", "--no-telemetry"], env=env_of())
    assert out, err
    (request,) = [request for request in fake.requests if request[1] == SCANS_PATH]
    return code, json.loads(out), request[3]


def by_place(findings: list[dict]) -> dict[tuple, dict]:
    return {(entry["rule_id"], entry["fingerprint"]): entry for entry in findings}


@pytest.mark.parametrize("dependencies", [{}, {"dependencies": {"lookup": "off"}, "dependency_findings": True}])
def test_a_service_that_takes_it_gets_the_severity_that_a_milder_finding_shows(make_repo, run_cli, tmp_path, api_double, dependencies):
    code, report, body = scanned(make_repo, run_cli, tmp_path, api_double, {"shown_severity": True, **dependencies})
    local, sent = by_place(report["findings"]), by_place(body["report"]["findings"])
    assert code == 1 and local.keys() == sent.keys()
    (key,) = [key for key in local if key[0] == "SW-SKL-001"]
    assert (local[key]["severity"], local[key]["lowered_from"]) == ("low", "high")
    assert (sent[key]["severity"], sent[key]["shown_severity"]) == ("high", "low") and "lowered_from" not in sent[key]
    assert any("lowered_from" not in entry for entry in local.values())
    for place, entry in local.items():
        assert ("shown_severity" in sent[place]) == ("lowered_from" in entry), place
    assert validate_fields(body) == [] and unlisted_fields(body) <= DROPPED_BY_THE_SERVER


@pytest.mark.parametrize("ci_policy", [None, {"shown_severity": False}, {"shown_severity": "true"}, {"shown_severity": 1},
                                       {"advisory_findings": True}])
def test_a_service_that_does_not_say_so_gets_the_body_it_always_got(make_repo, run_cli, tmp_path, api_double, ci_policy):
    code, report, body = scanned(make_repo, run_cli, tmp_path, api_double, ci_policy)
    assert code == 1 and any("lowered_from" in entry for entry in report["findings"])
    assert "shown_severity" not in json.dumps(body)
    assert {entry["severity"] for entry in body["report"]["findings"] if entry["rule_id"] == "SW-SKL-001"} == {"high"}


@pytest.mark.parametrize("value, taken", [(True, True), (False, False), ("true", False), (1, False), ([True], False), (None, False)])
def test_only_the_boolean_true_is_the_capability(value, taken):
    assert osv_hosted.revision_1_34({"shown_severity": value}).shown_severity is taken
    assert osv_hosted.revision_1_34({"shown_severity": value, "dependencies": {"lookup": "off"}}).shown_severity is taken


def test_only_a_finding_that_shows_milder_than_it_is_judged_has_the_field():
    raised = milder(3, "high", "medium")  # raised above what it had: judged at what it shows
    report = report_dict(findings=[finding(1), milder(2, "low", "high"), raised, milder(4, "medium", "critical")])
    body, _, _ = connected.reduce_report(report, LIMITS, shown_severity=True)
    assert [(entry["fingerprint"][-1], entry["severity"], entry.get("shown_severity")) for entry in body["findings"]] == [
        ("4", "critical", "medium"), ("1", "high", None), ("2", "high", "low"), ("3", "high", None)]


def test_the_body_of_a_report_without_a_milder_finding_is_the_same_to_the_byte():
    report = report_dict(findings=[finding(1), finding(2, "low"), finding(3, "medium", suppressed=True)])
    one, two = (json.dumps(connected.reduce_report(report, LIMITS, shown_severity=taken)) for taken in (False, True))
    assert one == two


def test_the_upload_of_a_workstation_names_it_too(tmp_path):
    home = make_home(tmp_path, "linux")
    report, _ = userscan.scan(str(home), "linux", {}, settings=Settings(), as_of=date(2026, 12, 27), inventory=True)
    path = next(item.path for item in report.items if item.kind == "skill")

    def row(number: int, severity: str, before: str | None) -> ReportFinding:
        return ReportFinding(Finding("SW-SKL-007", severity, "t", Location(path, number), "e", f"{number:064x}", lowered_from=before), path)

    report = dataclasses.replace(report, findings=(row(1, "low", "high"), row(2, "high", None), row(3, "high", "medium")))
    sent = workstation.body(report, install_id="0" * 32, label="laptop", system="linux")["findings"]
    assert [(one["severity"], one.get("shown_severity")) for one in sent] == [("high", "low"), ("high", None), ("high", None)]
    assert [set(one) - {"item", "rule_id", "severity", "line", "suppressed"} for one in sent] == [{"shown_severity"}, set(), set()]
