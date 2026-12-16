"""Reviewed lines in connected mode and in uploads (spec 2026-12-07 sections 5.5 and 5.6; claims C47, C25 and C26): the policy
answer's `reviewed_declined` keeps a declined line open (exit 1), a missing key is an empty set and a malformed value stops the
run; with a key the policy request names the repository and the scan root; the CI upload sends a reviewed row open with no
`reviewed` key and the process's exit code, `report.reviewed: false` when the list is off; the workstation upload adds the
fingerprint and the path to marked rows only."""
from __future__ import annotations

from datetime import UTC, datetime, time, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import CHECK_PATH, KEY_PATH, POLICY_PATH, admit_all, connected_github, credential, orgs_answer, policy_answer, scan_json
from homes import isolate, make_home
from reviewed_lines_helpers import LINE, NOTES, SKILL_PATH, use
from test_connected_upload import DROPPED_BY_THE_SERVER, env_of, posts, serve, unlisted_fields, validate_fields

from spellwarden_cli import main
from spellwarden_scan.evidence import fingerprint

UPLOAD = "/api/v1/orgs/acme/workstations/inventory"
# r0:F3: one evaluation date for the baseline written here and the scans that read it. The scanner evaluates on today's date in
# UTC; `date.today()` is the local date, a day ahead of UTC after local midnight east of Greenwich (and a scan may cross a
# midnight), so the module freezes the scanner's clock on this date (`--as-of` is refused in connected mode).
TODAY = datetime.now(UTC).date()


@pytest.fixture(autouse=True)
def _frozen_today(monkeypatch):
    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            noon = datetime.combine(TODAY, time(12), UTC)
            return noon.astimezone(tz) if tz is not None else noon.replace(tzinfo=None)

    monkeypatch.setattr(main, "datetime", Frozen)


BASELINE = ("version: 1\naccepted:\n"
            f"  - fingerprint: {fingerprint('SW-SKL-001', SKILL_PATH, LINE)}\n    rule: SW-SKL-001\n    path: {SKILL_PATH}\n"
            f"    reason: Accepted in a test.\n    added: {TODAY}\n    expires: {TODAY + timedelta(days=300)}\n")


def repo(make_repo, tmp_path, extra: dict | None = None):
    return make_repo(tmp_path / "repo", {SKILL_PATH: NOTES, **(extra or {})})


def listed_row(report_or_body: dict) -> dict:
    (row,) = [f for f in report_or_body["findings"] if f["rule_id"] == "SW-SKL-001"]
    return row


def test_c47_a_declined_entry_stays_open_and_the_scan_fails(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    fake, _ = api_double
    use(monkeypatch, LINE)
    serve(fake, policy={**policy_answer([]), "reviewed_declined": ["RL-0001"]})
    code, report, _out, err = scan_json(run_cli, repo(make_repo, tmp_path), env_of())
    assert code == 1, err
    assert listed_row(report)["suppressed"] is False and listed_row(report)["reviewed"]["id"] == "RL-0001"


def test_c47_an_answer_without_the_key_declines_nothing(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    fake, _ = api_double
    use(monkeypatch, LINE)
    serve(fake)
    code, report, _out, err = scan_json(run_cli, repo(make_repo, tmp_path), env_of())
    assert code == 0 and listed_row(report)["suppressed"] is True, err


def test_c47_a_malformed_value_is_a_bad_answer(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    fake, _ = api_double
    use(monkeypatch, LINE)
    for value in ("RL-0001", ["RL-1"], [7], [f"RL-{n:04d}" for n in range(1001)]):
        fake.requests.clear()
        serve(fake, policy={**policy_answer([]), "reviewed_declined": value}, scans=False)
        code, report, _out, _err = scan_json(run_cli, repo(make_repo, tmp_path / str(len(str(value)))), env_of())
        assert code == 2 and [e["code"] for e in report["errors"]] == ["connected_unavailable"], value
        assert "reviewed_declined" in report["errors"][0]["message"]


def test_c47_with_a_key_the_policy_request_names_the_repository_and_the_scan_root(make_repo, run_cli, tmp_path, api_double,
                                                                                 monkeypatch):
    fake, _ = api_double
    use(monkeypatch, LINE)  # the skill's line is on the list, so the scan passes; without it the high finding is open (exit 1)
    fake.script("GET", KEY_PATH, 200, orgs_answer())
    fake.script("GET", POLICY_PATH, 200, policy_answer([]))
    fake.script("POST", CHECK_PATH, 200, admit_all, times=5)
    code, _report, _out, err = scan_json(run_cli, repo(make_repo, tmp_path),
                                         connected_github(tmp_path, SPELLWARDEN_API_KEY=credential("swk")), "--no-upload")
    assert code == 0, err
    (policy,) = [request for request in fake.requests if request[1].startswith(POLICY_PATH)]
    query = parse_qs(urlsplit(policy[1]).query, keep_blank_values=True)
    assert query["repository"] == ["github:github.com/acme/tools"] and "scope" in query


def test_c25_the_upload_sends_the_reviewed_row_open_with_the_process_exit_code(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    fake, _ = api_double
    use(monkeypatch, LINE)
    serve(fake)
    code, report, _out, err = scan_json(run_cli, repo(make_repo, tmp_path), env_of())
    assert code == 0 and listed_row(report)["suppressed"] is True, err
    (post,) = posts(fake)
    body = post[3]
    row = listed_row(body["report"])
    assert row["suppressed"] is False and "reviewed" not in row and body["report"]["exit_code"] == 0
    assert "reviewed" not in body["report"]
    # the bound of the existing upload tests: every body holds the fields the server drops on purpose (`report.as_of`, ...)
    assert unlisted_fields(body) <= DROPPED_BY_THE_SERVER and validate_fields(body) == []


def test_c25_with_the_list_off_the_body_says_so_and_carries_exit_1(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    fake, _ = api_double
    use(monkeypatch, LINE)
    serve(fake)
    code, _report, _out, err = scan_json(run_cli, repo(make_repo, tmp_path), env_of(), "--no-reviewed")
    assert code == 1, err
    body = posts(fake)[0][3]
    assert body["report"]["reviewed"] is False and body["report"]["exit_code"] == 1
    assert unlisted_fields(body) <= DROPPED_BY_THE_SERVER and validate_fields(body) == []  # `report.reviewed` has its row


def test_c25_a_baseline_entry_sends_the_row_with_its_baseline(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    fake, _ = api_double
    use(monkeypatch, LINE)
    serve(fake)
    code, _report, _out, err = scan_json(run_cli, repo(make_repo, tmp_path, {".spellwarden/baseline.yml": BASELINE}), env_of())
    assert code == 0, err
    row = listed_row(posts(fake)[0][3]["report"])
    assert row["suppressed"] is True and row["baseline"]["reason"] == "Accepted in a test."


def test_c25_an_expired_entry_is_uploaded_with_the_baselines_own_notice(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    # Engine review finding 1: the notice that says the review keeps the row accepted is the reports' only; the body carries the
    # baseline's own words, so nothing in it is the client's claim of a review acceptance and no entry id leaves the machine
    fake, _ = api_double
    use(monkeypatch, LINE)
    serve(fake)
    expired = BASELINE.replace(f"added: {TODAY}", f"added: {TODAY - timedelta(days=30)}").replace(
        f"expires: {TODAY + timedelta(days=300)}", f"expires: {TODAY - timedelta(days=1)}")
    code, report, _out, err = scan_json(run_cli, repo(make_repo, tmp_path, {".spellwarden/baseline.yml": expired}), env_of())
    assert code == 0, err
    assert any("stays accepted by Spellwarden's review" in n["message"] for n in report["notices"] if n["code"] == "baseline_expired")
    body = posts(fake)[0][3]["report"]
    sent = [n for n in body["notices"] if n["code"] == "baseline_expired"]
    assert len(sent) == 1 and "RL-" not in sent[0]["message"] and "review" not in sent[0]["message"]


def test_c26_only_the_marked_workstation_row_carries_the_fingerprint_and_the_path(run_cli, tmp_path, monkeypatch, api_double):
    fake, _ = api_double
    fake.script("POST", UPLOAD, 200, {"device": {"id": "d" * 32, "label": "Anna's laptop", "uploaded_at": "2026-12-15T10:00:00Z",
                                                 "expires_at": "2027-03-15T10:00:00Z"}})
    use(monkeypatch, LINE)
    home = make_home(tmp_path, "linux")
    skill = home / ".claude" / "skills" / "notes"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(NOTES, encoding="utf-8")
    env = {**isolate(monkeypatch, home, "linux"), "SPELLWARDEN_WORKSTATION_ORG": "acme",
           "SPELLWARDEN_WORKSTATION_KEY": credential("swk")}
    code, _out, err = run_cli(["scan", "--user", "--upload", "--device-label", "Anna's laptop"], env=env)
    assert code in (0, 1), err
    body = [request for request in fake.requests if request[0] == "POST"][-1][3]  # the pins pull follows the upload
    marked = [row for row in body["findings"] if "fingerprint" in row]
    assert len(marked) == 1 and marked[0]["rule_id"] == "SW-SKL-001" and marked[0]["suppressed"] is False
    assert marked[0]["fingerprint"] == fingerprint("SW-SKL-001", marked[0]["path"], LINE)
    assert all(set(row) == {"item", "rule_id", "severity", "line", "suppressed"} for row in body["findings"] if row not in marked)
    assert any(row["rule_id"].startswith("SW-CFG-") for row in body["findings"])  # a configuration finding carries neither
    assert "reviewed" not in body


def test_c26_a_reviewed_row_with_a_path_over_the_limit_is_sent_open_without_the_two_fields(run_cli, tmp_path, monkeypatch,
                                                                                            api_double):
    # Review r0:F1 of the build: a review acceptance is never uploaded as suppressed, also when its path is too long to send
    from spellwarden_cli import workstation

    fake, _ = api_double
    fake.script("POST", UPLOAD, 200, {"device": {"id": "d" * 32, "label": "L", "uploaded_at": "2026-12-15T10:00:00Z",
                                                 "expires_at": "2027-03-15T10:00:00Z"}})
    use(monkeypatch, LINE)
    monkeypatch.setattr(workstation, "REVIEWED_PATH_MAX", 5)
    home = make_home(tmp_path, "linux")
    skill = home / ".claude" / "skills" / "notes"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(NOTES, encoding="utf-8")
    env = {**isolate(monkeypatch, home, "linux"), "SPELLWARDEN_WORKSTATION_ORG": "acme",
           "SPELLWARDEN_WORKSTATION_KEY": credential("swk")}
    code, _out, err = run_cli(["scan", "--user", "--upload", "--device-label", "L"], env=env)
    assert code in (0, 1), err
    body = [request for request in fake.requests if request[0] == "POST"][-1][3]  # the pins pull follows the upload
    rows = [row for row in body["findings"] if row["rule_id"] == "SW-SKL-001"]
    assert len(rows) == 1 and rows[0]["suppressed"] is False
    assert "fingerprint" not in rows[0] and "path" not in rows[0]


def test_c26_the_workstation_body_says_when_the_list_is_off(run_cli, tmp_path, monkeypatch, api_double):
    fake, _ = api_double
    fake.script("POST", UPLOAD, 200, {"device": {"id": "d" * 32, "label": "L", "uploaded_at": "2026-12-15T10:00:00Z",
                                                 "expires_at": "2027-03-15T10:00:00Z"}})
    use(monkeypatch, LINE)
    home = make_home(tmp_path, "linux")
    env = {**isolate(monkeypatch, home, "linux"), "SPELLWARDEN_WORKSTATION_ORG": "acme",
           "SPELLWARDEN_WORKSTATION_KEY": credential("swk"), "SPELLWARDEN_REVIEWED": "false"}
    run_cli(["scan", "--user", "--upload", "--device-label", "L"], env=env)
    body = [request for request in fake.requests if request[0] == "POST"][-1][3]  # the pins pull follows the upload
    assert body["reviewed"] is False and not any("fingerprint" in row for row in body["findings"])
    code, _out, _err = run_cli(["scan", "--user"], env={**env, "SPELLWARDEN_REVIEWED": "perhaps"})
    assert code == 2
