"""`spellwarden verify --online`: the published key list, the status of each statement and the advisory feed. Whatever Spellwarden
says only takes trust away; an answer that does not come, or is not one this scanner reads, changes nothing but a notice."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from attestation_support import TestKey, key_list_bytes
from fake_net import FakeFetcher
from verify_support import HOSTED_ID, notice_codes, statuses, verify, world_of, write_signed

from spellwarden_scan import advisories
from spellwarden_scan import attestation as att

from spellwarden_cli import advisories_live, attestations_live, net
from spellwarden_cli import verify as verify_module

ROOT = Path(__file__).resolve().parents[2]
STATUS_SCHEMA = json.loads((ROOT / "schemas" / "attestation-status.schema.json").read_text(encoding="utf-8"))
STATUS = attestations_live.STATUS_URL + HOSTED_ID
FEED = advisories_live.FEED_URL
REPO = "https://github.com/example-org/fixture-skills"
COMMIT = "a" * 40
ADMISSION_ID = "att_a2b3c4d5e6f7g2h3j4k5m6n7pq"


@pytest.fixture(scope="module")
def key() -> TestKey:
    return TestKey()


@pytest.fixture
def world(tmp_path, make_repo, run_cli, key):
    return world_of(tmp_path, make_repo, run_cli, key)


@pytest.fixture
def server(monkeypatch):
    """One fake Spellwarden behind both fetchers the run uses, with nothing scripted: every address is unreachable."""
    fetcher = FakeFetcher()
    monkeypatch.setattr(attestations_live, "FETCHER", lambda _on_event, _seconds: fetcher)
    monkeypatch.setattr(advisories_live, "FETCHER", lambda _on_event, _seconds: fetcher)
    return fetcher


def status_body(status: str = "current", reason=None, **over) -> dict:
    return {"schema": 1, "statement_id": HOSTED_ID, "kind": "scan", "status": status, "superseded_by": None, "reason": reason,
            "valid_until": None, "checked_at": "2026-12-21T09:00:00Z", **over}


def online(run_cli, world, tmp_path, *args: str, keys: Path | None = None):
    repo, directory, key_path, _statement = world
    cache = {"XDG_CACHE_HOME": str(tmp_path / "cache"), "LOCALAPPDATA": str(tmp_path / "cache"), "HOME": str(tmp_path / "home")}
    return verify(run_cli, repo, directory, keys or key_path, "--online", *args, env=cache)


def test_the_status_answers_of_the_schema_validate():
    validator = jsonschema.Draft202012Validator(STATUS_SCHEMA)
    for body in (status_body(), status_body("revoked", "key_revoked"), status_body("revoked", "a reason of a later release"),
                 status_body("superseded", superseded_by="att_" + "b" * 26)):
        assert list(validator.iter_errors(body)) == []
    assert list(validator.iter_errors(status_body("gone"))) != []


def test_a_current_statement_stays_verified_and_nothing_else_is_asked(world, run_cli, server, tmp_path, key):
    server.add("GET", STATUS, body=status_body())
    server.add("GET", attestations_live.KEYS_URL, body=json.loads(key_list_bytes(key.entry())))
    server.add("GET", f"{FEED}/index.json", body={"schema": 1, "count": 0, "left_out": 0, "message": "", "advisories": []})
    code, report = online(run_cli, world, tmp_path)
    assert code == 0 and set(statuses(report).values()) == {"verified"} and report["notices"] == []
    assert sorted({request["url"] for request in server.requests}) == sorted([attestations_live.KEYS_URL, STATUS, f"{FEED}/index.json"])
    assert all(request["body"] is None and "Authorization" not in request["headers"] for request in server.requests)


def test_a_revoked_statement_fails_the_item_and_says_why(world, run_cli, server, tmp_path):
    server.add("GET", STATUS, body=status_body("revoked", "key_revoked"))
    code, report = online(run_cli, world, tmp_path)
    assert code == 1 and set(statuses(report).values()) == {"revoked"} and {item["reason"] for item in report["items"]} == {"key_revoked"}
    code, out, _err = run_cli(["verify", str(world[0]), "--attestations", str(world[1]), "--keys", str(world[2]), "--as-of",
                               "2026-12-21", "--online"], env={"XDG_CACHE_HOME": str(tmp_path / "cache"), "HOME": str(tmp_path)})
    assert "Attestation revoked: the signing key was revoked" in out


def admitted_world(world, key) -> tuple[Path, Path, Path]:
    """The world of the scan statement, with an admission of `skills/deploy` for `acme` beside it."""
    repo, directory, keys, statement = world
    digest = next(subject["digest"]["sha256"] for subject in statement["subject"] if subject["name"] == "skill:skills/deploy")
    facts = att.AdmissionFacts(
        subject="skill:deploy", digest=digest, statement_id=ADMISSION_ID, organisation={"id": "6dc89b734bdb798bbd33", "slug": "acme", "name": "Acme"},
        registry_name="acme", subject_kind="skill", basis="policy", policy={"version": 7, "sha256": "b" * 64, "values": {}},
        facts={"scan_statement_id": None, "open_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0}}, allow=None,
        admitted_at="2026-12-19T09:00:00Z", issued_at="2026-12-20T10:00:00Z", valid_until="2026-12-27T03:00:12Z")
    write_signed(directory, att.admission_statement(facts), key, "admission.sigstore.json")
    return repo, directory, keys


@pytest.mark.parametrize("revoked", [HOSTED_ID, ADMISSION_ID])
def test_a_revoked_statement_of_either_kind_fails_the_item_when_both_are_required(world, run_cli, server, tmp_path, key, revoked):
    repo, directory, keys = admitted_world(world, key)
    for statement_id in (HOSTED_ID, ADMISSION_ID):
        body = status_body("revoked", "left_registry", statement_id=statement_id) if statement_id == revoked else status_body(
            statement_id=statement_id)
        server.add("GET", attestations_live.STATUS_URL + statement_id, body=body)
    cache = {"XDG_CACHE_HOME": str(tmp_path / "cache"), "LOCALAPPDATA": str(tmp_path / "cache"), "HOME": str(tmp_path / "home")}
    code, report = verify(run_cli, repo, directory, keys, "--require", "both", "--org", "acme", "--online", env=cache)
    assert statuses(report)["skills/deploy"] == "revoked" and code == 1
    assert {item["reason"] for item in report["items"] if item["path"] == "skills/deploy"} == {"left_registry"}
    assert {request["url"] for request in server.requests if request["url"].startswith(attestations_live.STATUS_URL)} == {
        attestations_live.STATUS_URL + HOSTED_ID, attestations_live.STATUS_URL + ADMISSION_ID}


def test_a_reason_this_scanner_does_not_know_is_shown_as_it_is(world, run_cli, server, tmp_path):
    server.add("GET", STATUS, body=status_body("revoked", "policy_changed"))
    code, out, _err = run_cli(["verify", str(world[0]), "--attestations", str(world[1]), "--keys", str(world[2]), "--as-of",
                               "2026-12-21", "--online"], env={"XDG_CACHE_HOME": str(tmp_path / "cache"), "HOME": str(tmp_path)})
    assert code == 1 and "Attestation revoked: policy_changed" in out


def test_a_superseded_statement_is_still_a_true_record(world, run_cli, server, tmp_path):
    server.add("GET", STATUS, body=status_body("superseded", superseded_by="att_" + "b" * 26))
    code, report = online(run_cli, world, tmp_path)
    assert code == 0 and set(statuses(report).values()) == {"verified"}
    assert notice_codes(report, "skills/deploy") == ["attestation_superseded"]


def test_a_slow_scan_does_not_use_up_the_time_the_status_calls_have(world, run_cli, server, tmp_path, monkeypatch):
    now = [0.0]
    monkeypatch.setattr(attestations_live, "CLOCK", lambda: now[0])
    scan = verify_module.run.scan

    def slow_scan(options):
        now[0] += 35.0  # a large directory: longer than the limit of the online reads
        return scan(options)

    monkeypatch.setattr(verify_module.run, "scan", slow_scan)
    server.add("GET", STATUS, body=status_body("revoked", "key_revoked"))
    code, report = online(run_cli, world, tmp_path)
    assert code == 1 and set(statuses(report).values()) == {"revoked"}
    assert "status_unavailable" not in notice_codes(report)


@pytest.mark.parametrize("answer", [{"status": 500, "body": "x"}, {"status": 503, "body": "x"},
                                    {"status": 200, "body": "not json"}, {"status": 200, "body": status_body("paused")},
                                    {"status": 200, "body": status_body(statement_id="att_" + "c" * 26)}])
def test_a_status_that_cannot_be_used_changes_nothing_but_a_notice(world, run_cli, server, tmp_path, answer):
    server.add("GET", STATUS, **answer)
    code, report = online(run_cli, world, tmp_path)
    assert code == 0 and set(statuses(report).values()) == {"verified"}
    (said,) = [notice for notice in report["notices"] if notice["code"] == "status_unavailable"]
    assert said["message"].startswith("The status of 1 attestation could not be checked online: ")
    assert said["message"].endswith("Its offline result stands.")


def test_a_statement_spellwarden_has_no_record_of_is_not_verified(world, run_cli, server, tmp_path):
    """1.46.0: Spellwarden records every statement it signs, so a 404 is an answer and not one that did not come."""
    server.add("GET", STATUS, status=404, body={"error": "not_found"})
    code, report = online(run_cli, world, tmp_path)
    assert code == 2 and set(statuses(report).values()) == {"invalid"} and {item["reason"] for item in report["items"]} == {"not_known"}
    assert "status_unavailable" not in notice_codes(report)
    code, out, _err = run_cli(["verify", str(world[0]), "--attestations", str(world[1]), "--keys", str(world[2]), "--as-of",
                               "2026-12-21", "--online"], env={"XDG_CACHE_HOME": str(tmp_path / "cache"), "HOME": str(tmp_path)})
    assert code == 2 and "Attestation not valid: Spellwarden has no record of it" in out


def test_several_statements_that_could_not_be_checked_are_counted_in_words(world, run_cli, server, tmp_path, key):
    repo, directory, keys = admitted_world(world, key)
    for statement_id in (HOSTED_ID, ADMISSION_ID):
        server.add("GET", attestations_live.STATUS_URL + statement_id, status=500, body="x")
    cache = {"XDG_CACHE_HOME": str(tmp_path / "cache"), "LOCALAPPDATA": str(tmp_path / "cache"), "HOME": str(tmp_path / "home")}
    _code, report = verify(run_cli, repo, directory, keys, "--require", "both", "--org", "acme", "--online", env=cache)
    (said,) = [notice["message"] for notice in report["notices"] if notice["code"] == "status_unavailable"]
    assert said == ("The status of 2 attestations could not be checked online: Spellwarden answered 500. Their offline result stands.")


@pytest.mark.usefixtures("server")
def test_an_unreachable_route_gives_the_same_notice_and_exit_zero(world, run_cli, tmp_path):
    code, report = online(run_cli, world, tmp_path)  # nothing is scripted: every request is unreachable
    assert code == 0 and notice_codes(report) == ["keys_unavailable", "status_unavailable"]
    assert report["notices"][0]["message"] == ("The published key list could not be fetched: Spellwarden could not be reached "
                                               "(unreachable). The embedded list stands.")


def test_the_published_list_can_revoke_a_key_the_scanner_trusts(world, run_cli, server, tmp_path, key):
    server.add("GET", attestations_live.KEYS_URL, body=json.loads(key_list_bytes(key.entry("revoked"))))
    server.add("GET", STATUS, body=status_body())
    code, report = online(run_cli, world, tmp_path)
    assert code == 2 and {item["reason"] for item in report["items"]} == {"key_revoked"}


def test_the_published_list_cannot_make_a_revoked_key_active_or_add_a_key(world, run_cli, server, tmp_path, key):
    revoked_locally = tmp_path / "revoked.json"
    revoked_locally.write_bytes(key_list_bytes(key.entry("revoked")))
    new = TestKey()
    server.add("GET", attestations_live.KEYS_URL, body=json.loads(key_list_bytes(key.entry("active"), new.entry())))
    code, report = online(run_cli, world, tmp_path, keys=revoked_locally)
    assert code == 2 and {item["reason"] for item in report["items"]} == {"key_revoked"}
    assert notice_codes(report)[0] == "online_key_ignored" and new.keyid in report["notices"][0]["message"]


def test_a_statement_of_a_key_only_the_published_list_names_stays_unknown(world, run_cli, server, tmp_path):
    _repo, directory, keys, statement = world
    stranger = TestKey()
    (directory / "scan.sigstore.json").unlink()
    write_signed(directory, statement, stranger, "stranger.sigstore.json")
    server.add("GET", attestations_live.KEYS_URL, body=json.loads(key_list_bytes(stranger.entry())))
    code, report = online(run_cli, world, tmp_path, keys=keys)
    assert code == 2 and {item["reason"] for item in report["items"]} == {"unknown_key"}
    assert notice_codes(report)[0] == "online_key_ignored" and stranger.keyid in report["notices"][0]["message"]


def test_only_two_hundred_statuses_are_asked(server):
    ids = ["att_" + format(number, "026d").translate(str.maketrans("018956", "abcdef")) for number in range(205)]
    assert len(set(ids)) == 205
    for statement_id in ids:
        server.add("GET", attestations_live.STATUS_URL + statement_id, body=status_body(statement_id=statement_id))
    answers, notices = attestations_live.statuses(ids, attestations_live.Session())
    assert len(answers) == 200 and len(server.requests) == 200
    assert [code for code, _message in notices] == ["status_not_checked"]
    assert notices[0][1] == "Only the first 200 attestations were checked online."


def test_a_status_id_that_is_not_an_id_is_never_put_in_a_url(server):
    session = attestations_live.Session()
    for bad in ("../x", "att_short", "att_" + "A" * 26, "att_" + "1" * 26):
        with pytest.raises(attestations_live.Unavailable):
            session.status(bad)
    assert server.requests == []


def test_the_limit_of_all_answers_ends_the_reading(server, monkeypatch):
    now = [0.0]
    monkeypatch.setattr(attestations_live, "CLOCK", lambda: now[0])
    session = attestations_live.Session()
    server.add("GET", STATUS, body=status_body())
    now[0] = 31.0
    with pytest.raises(attestations_live.Unavailable, match="the limit of 30 seconds was reached"):
        session.status(HOSTED_ID)
    assert server.requests == []


def test_an_answer_over_the_size_limit_is_unavailable_and_a_redirect_is_not_followed(server):
    server.add("GET", STATUS, body=b"x" * (attestations_live.ANSWER_BYTES + 1))
    with pytest.raises(attestations_live.Unavailable, match="longer than the scanner reads"):
        attestations_live.Session().status(HOSTED_ID)
    assert net.MAX_REDIRECTS > 0
    server.add("GET", STATUS, status=302, headers={"Location": "https://elsewhere.example/x"}, body=b"")
    with pytest.raises(attestations_live.Unavailable, match="answered 302"):
        attestations_live.Session().status(HOSTED_ID)


def listed_record(digest: str) -> dict:
    return {"schema_version": "1.7.0", "id": "x_SWA-2026-0001", "modified": "2026-12-17T10:00:00Z", "summary": "Listed by the feed.",
            "affected": [{"ranges": [{"type": "GIT", "repo": REPO, "events": [{"introduced": COMMIT}]}], "database_specific": {
                "kind": "git", "folder": "elsewhere", "members": [{"commit": COMMIT, "package_sha256": digest, "state": "active"}]}}],
            "database_specific": {"dispute": None}}


def test_an_advisory_only_the_live_feed_has_fails_the_item_with_online_and_not_without(world, run_cli, server, tmp_path):
    repo, directory, keys, statement = world
    digest = next(subject["digest"]["sha256"] for subject in statement["subject"] if subject["name"] == "skill:skills/deploy")
    row = {"id": "x_SWA-2026-0001", "state": "published", "modified": "2026-12-17T10:00:00Z", "published": "2026-12-17T10:00:00Z",
           "withdrawn": None, "dispute": None, "record_url": "https://elsewhere.example.org/x.json", "page_url": "https://elsewhere.example.org/"}
    server.add("GET", f"{FEED}/index.json", body={"schema": 1, "count": 1, "left_out": 0, "message": "", "advisories": [row]})
    server.add("GET", f"{FEED}/x_SWA-2026-0001.json", body=listed_record(digest))
    server.add("GET", STATUS, body=status_body())
    code, report = online(run_cli, world, tmp_path)
    assert code == 1 and statuses(report)["skills/deploy"] == "failed"
    assert notice_codes(report, "skills/deploy") == ["advisory_lists_content"]
    offline = verify(run_cli, repo, directory, keys)
    assert offline[0] == 0 and advisories.shipped() is not None
