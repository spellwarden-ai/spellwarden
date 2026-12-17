"""The advisory findings of a connected run (1.37.0): left out of the upload, with a notice, until the policy answer says the service
takes them; the report on the runner, the exit code and the verdict are the same either way."""
from __future__ import annotations

import json

import pytest
from advisory_repo import FILES
from conftest import CHECK_PATH, POLICY_PATH, SCANS_PATH, admit_all, policy_answer, session_answer
from test_advisories_scan import FIRST, by_hash, folder_hash, use
from test_connected_upload import env_of, uploaded

from spellwarden_cli import osv_hosted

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
