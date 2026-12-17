"""The advisory findings of a connected run (1.37.0): left out of the upload, with a notice, until the policy answer says the service
takes them; the report on the runner, the exit code and the verdict are the same either way."""
from __future__ import annotations

import json

import pytest
from advisory_repo import FILES
from conftest import CHECK_PATH, POLICY_PATH, SCANS_PATH, admit_all, policy_answer, session_answer
from test_advisories_scan import FIRST, SECOND, by_hash, folder_hash, use
from test_connected_upload import env_of, uploaded

from spellwarden_cli import advisories, connected, osv_hosted
from spellwarden_cli.report import ADVISORY_NOTICES, SHIPPED_NOT_KEPT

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
    assert "from_feed" not in local  # the advisories the scanner ships, so it keeps its place in a cut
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
    assert codes(body) == [NOTICE, "uploaded"] + ([*ADVISORY_NOTICES] if taken else []) and (dropped, cut) == (0, [])


KEPT_OUT = {"code": "findings_truncated", "path": "", "message": f"3{SHIPPED_NOT_KEPT}"}
IGNORED = {"code": "advisories_ignored_files", "path": "", "message": "1 skill holds files that git ignores"}


def test_shipped_matches_past_the_limit_are_no_news_to_a_service_that_takes_none(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    """`findings_truncated` is a code the service reads as a report that is not complete."""
    monkeypatch.setattr(advisories, "MAX_FINDINGS", 1)
    use(monkeypatch, *((identifier, by_hash(folder_hash(FILES, "skills/notes"))) for identifier in (FIRST, SECOND)))
    _, report, sent, err = connected_scan(make_repo, run_cli, tmp_path, api_double, None)
    assert codes(report).count("findings_truncated") == 1, err
    assert "findings_truncated" not in codes(sent) and "advisor" not in json.dumps(sent).replace(NOTICE, "").replace("1 advisory finding", "")


def test_the_same_codes_of_another_rule_stay_and_a_service_that_takes_the_findings_gets_all():
    other = {"code": "findings_truncated", "path": "a", "message": "3 more findings were not kept"}
    report = {"findings": [], "items": [], "probes": [], "notices": [KEPT_OUT, other, IGNORED], "errors": []}
    assert connected.reduce_report(report, LIMITS)[0]["notices"] == [other]
    assert codes(connected.reduce_report(report, LIMITS, advisory_findings=True)[0]) == [*["findings_truncated"] * 2, IGNORED["code"]]
    # and there it is cut like the notice of any other rule, while the check's own facts give way
    many = [{"code": "file_too_large", "path": f"{n}", "message": "m"} for n in range(50)]
    body, _, cut = connected.reduce_report({**report, "notices": [*many, KEPT_OUT, IGNORED]}, LIMITS, advisory_findings=True)
    assert cut == ["notices"] and len(body["notices"]) == 50


def test_the_count_of_the_feeds_matches_stays_within_its_row():
    kept = {"code": "advisory_findings_truncated", "path": "", "message": f"{10**9}{advisories.NOT_KEPT}"}
    assert reduced(of_feed(1), (kept,))[0]["upload_truncated_advisories"] == connected.ADVISORIES_CUT_MAX


def rows(rule: str, severity: str, count: int, **more) -> list[dict]:
    return [{"rule_id": rule, "severity": severity, "title": f"{rule} {n}", "evidence": "x" * 200, "fingerprint": f"{n:064d}", **more}
            for n in range(count)]


def of_feed(count: int) -> list[dict]:
    return rows("SW-ADV-001", "critical", count, from_feed=True)


def reduced(findings: list[dict], notices: tuple = (), **limits) -> tuple[dict, int, list[str]]:
    report = {"findings": findings, "items": [{"path": "a"}], "probes": [], "notices": list(notices), "errors": []}
    return connected.reduce_report(report, {**LIMITS, **limits}, advisory_findings=True)


def test_a_match_of_the_shipped_advisories_keeps_its_place_by_severity():
    """The lower severities go first, and a cut that reaches it is the cut of `findings` the service reads as incomplete."""
    findings = [*rows("SW-SKL-001", "low", 30), *rows("SW-ADV-001", "critical", 4)]
    for limits in ({"upload_max_findings": 10}, {"upload_max_bytes": 4000}):
        body, dropped, cut = reduced(findings, **limits)
        assert ids(body)[:4] == ["SW-ADV-001"] * 4 and "SW-SKL-001" in ids(body)
        assert dropped == 34 - len(ids(body)) == body["upload_truncated"] and "findings" in cut == body["upload_truncated_fields"]
        assert "upload_truncated_advisories" not in body and codes(body) == []
    body, dropped, cut = reduced(findings, upload_max_findings=3)
    assert ids(body) == ["SW-ADV-001"] * 3 and (dropped, cut) == (31, ["findings"])


def test_a_match_only_the_feed_gives_goes_first_and_has_a_count_of_its_own():
    """The service turns reviewed lines off on `upload_truncated` and on a cut of `findings` or `notices`: the feed causes none."""
    findings = [*of_feed(30), *rows("SW-ADV-001", "critical", 1), *rows("SW-SKL-001", "low", 8)]
    for limits, most in (({"upload_max_findings": 10}, 1), ({"upload_max_bytes": 6000}, 20)):
        body, dropped, cut = reduced(findings, **limits)
        left = ids(body).count("SW-ADV-001") - 1
        assert ids(body).count("SW-SKL-001") == 8 and body["items"] and 0 < left <= most and (dropped, cut) == (0, [])
        assert body["upload_truncated_advisories"] == 30 - left and "upload_truncated" not in body
        assert codes(body) == ["advisory_findings_truncated"] and "from_feed" not in json.dumps(body)
        assert body["notices"][0]["message"].startswith(f"{30 - left} findings of the live advisory feed were not uploaded")
    body, dropped, cut = reduced(findings, upload_max_findings=5)  # and then the others are cut as ever
    assert ids(body) == ["SW-ADV-001"] + ["SW-SKL-001"] * 4 and (dropped, cut) == (4, ["findings"])
    assert (body["upload_truncated"], body["upload_truncated_advisories"]) == (4, 30)


def test_what_the_scan_itself_left_out_of_the_feed_is_counted_too():
    kept = {"code": "advisory_findings_truncated", "path": "", "message": f"7{advisories.NOT_KEPT}"}
    assert reduced(of_feed(2), (kept,))[0]["upload_truncated_advisories"] == 7
    body, _, cut = reduced(of_feed(6), (kept,), upload_max_findings=4)
    assert body["upload_truncated_advisories"] == 9 and cut == []


def test_the_notices_of_the_check_never_push_out_another_one():
    own = [said(code) for code in ADVISORY_NOTICES if code != "advisory_findings_truncated"]
    others = [{"code": "file_too_large", "path": f"{n}", "message": "m"} for n in range(50)]
    body, dropped, cut = reduced(of_feed(6), (*own, *others), upload_max_findings=4)
    assert codes(body) == ["file_too_large"] * 50 and (dropped, cut) == (0, []) and body["upload_truncated_advisories"] == 2
    body, _, cut = reduced(of_feed(6), (*own, *others[:48]), upload_max_findings=4)
    assert codes(body)[48:] == ["advisory_findings_truncated", "advisories_live"] and cut == []
