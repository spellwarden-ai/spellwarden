"""The advisory findings of a connected run (1.37.0): left out of the upload, with a notice, until the policy answer says the service
takes them; the report on the runner, the exit code and the verdict are the same either way."""
from __future__ import annotations

import json

import pytest
from advisory_repo import FILES
from conftest import CHECK_PATH, POLICY_PATH, SCANS_PATH, admit_all, policy_answer, session_answer
from test_advisories_scan import FIRST, by_hash, folder_hash, use
from test_connected_upload import env_of, uploaded

from spellwarden_cli import connected, osv_hosted
from spellwarden_cli.report import ADVISORY_NOTICES

LIMITS = {"upload_max_bytes": 4 * 2**20, "upload_max_findings": 2000, "upload_max_items": 2000, "upload_max_probes": 200}
NOTICE = "advisory_findings_not_uploaded"


def connected_scan(make_repo, run_cli, tmp_path, api_double, ci_policy):
    fake, _ = api_double
    fake.script("POST", "/api/public/ci/token", 201, session_answer(run={"identity": "gitlab:gitlab.com/acme/tools", "event": "push",
                                                                          "sha": "1" * 40}))
    fake.script("GET", POLICY_PATH, 200, policy_answer([], ci_policy=ci_policy))
    fake.script("POST", CHECK_PATH, 200, admit_all, times=5)
    fake.script("POST", SCANS_PATH, 201, uploaded())
    code, out, err = run_cli(["scan", str(make_repo(tmp_path / "repo", FILES)), "--format", "json", "--no-telemetry"], env=env_of())
    (request,) = [request for request in fake.requests if request[1] == SCANS_PATH]
    return code, json.loads(out), request[3]["report"], err


def ids(report: dict) -> list[str]:
    return [finding["rule_id"] for finding in report["findings"]]


def codes(report: dict) -> list[str]:
    return [notice["code"] for notice in report["notices"]]


@pytest.mark.parametrize("ci_policy", [None, {}, {"advisory_findings": False}, {"advisory_findings": "true"}, {"advisory_findings": 1},
                                       {"advisory_findings": None}, {"dependency_findings": True}])
def test_a_service_that_does_not_say_it_takes_them_never_gets_one(make_repo, run_cli, tmp_path, api_double, monkeypatch, ci_policy):
    use(monkeypatch, (FIRST, by_hash(folder_hash(FILES, "skills/notes"))))
    code, report, sent, err = connected_scan(make_repo, run_cli, tmp_path, api_double, ci_policy)
    assert code == 1, err
    assert ids(report).count("SW-ADV-001") == 1 and "SW-ADV-001" not in ids(sent)
    assert FIRST not in json.dumps(sent)
    assert codes(report).count(NOTICE) == 1
    assert [rule for rule in ids(report) if rule != "SW-ADV-001"] == ids(sent)


def test_a_service_that_takes_them_gets_the_finding_and_there_is_no_notice(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    use(monkeypatch, (FIRST, by_hash(folder_hash(FILES, "skills/notes"))))
    code, report, sent, err = connected_scan(make_repo, run_cli, tmp_path, api_double, {"advisory_findings": True})
    assert code == 1, err
    (finding,) = [finding for finding in sent["findings"] if finding["rule_id"] == "SW-ADV-001"]
    (local,) = [finding for finding in report["findings"] if finding["rule_id"] == "SW-ADV-001"]
    assert finding["severity"] == "critical" and FIRST in finding["title"]
    assert finding["fingerprint"] == local["fingerprint"] and set(finding) <= set(local)
    assert NOTICE not in codes(report) + codes(sent)


def test_without_a_match_nothing_is_said(make_repo, run_cli, tmp_path, api_double):
    _, report, sent, _ = connected_scan(make_repo, run_cli, tmp_path, api_double, None)
    assert NOTICE not in codes(report) + codes(sent) and "SW-ADV" not in json.dumps([report, sent])


@pytest.mark.parametrize("value, taken", [(True, True), (False, False), ("true", False), (1, False), ([True], False), (None, False)])
def test_only_the_boolean_true_is_the_capability(value, taken):
    assert osv_hosted.revision_1_34({"advisory_findings": value}).advisory_findings is taken


# --- the notices and the cut ---------------------------------------------------------------------------------------------

def said(code: str) -> dict:
    return {"code": code, "path": "", "message": f"{FIRST} is named here"}


@pytest.mark.parametrize("taken", [False, True])
def test_the_notices_of_the_check_name_no_advisory_to_a_service_that_takes_none(taken):
    own = [said(code) for code in (*ADVISORY_NOTICES, NOTICE, "uploaded")]
    report = {"findings": [], "items": [], "probes": [], "notices": own, "errors": []}
    body, dropped, cut = connected.reduce_report(report, LIMITS, advisory_findings=taken)
    assert codes(body) == ([*ADVISORY_NOTICES] if taken else []) + [NOTICE, "uploaded"] and (dropped, cut) == (0, [])


def rows(rule: str, severity: str, count: int) -> list[dict]:
    return [{"rule_id": rule, "severity": severity, "title": f"{rule} {n}", "evidence": "x" * 200, "fingerprint": f"{n:064d}"}
            for n in range(count)]


def test_advisory_findings_give_way_first_and_never_cause_a_cut_of_the_others():
    """The service reads a cut of the findings as unread content, and the feed must not cause one."""
    report = {"findings": [*rows("SW-ADV-001", "critical", 30), *rows("SW-SKL-001", "low", 8)], "items": [{"path": "a"}], "probes": [],
              "notices": [], "errors": []}
    body, dropped, cut = connected.reduce_report(report, {**LIMITS, "upload_max_findings": 10}, advisory_findings=True)
    assert [ids(body).count(rule) for rule in ("SW-ADV-001", "SW-SKL-001")] == [2, 8] and (dropped, cut) == (0, [])
    assert [n["message"] for n in body["notices"]] == ["28 advisory findings were not uploaded: the report was too large"]
    assert codes(body) == ["advisory_findings_truncated"] and "upload_truncated" not in body
    body, dropped, cut = connected.reduce_report(report, {**LIMITS, "upload_max_bytes": 6000}, advisory_findings=True)
    assert ids(body).count("SW-SKL-001") == 8 and body["items"] and 0 < ids(body).count("SW-ADV-001") < 30 and (dropped, cut) == (0, [])
    body, dropped, cut = connected.reduce_report(report, {**LIMITS, "upload_max_findings": 5}, advisory_findings=True)
    assert ids(body) == ["SW-SKL-001"] * 5 and (dropped, cut) == (3, ["findings"])
