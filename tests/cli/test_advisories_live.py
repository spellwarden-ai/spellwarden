"""`scan --advisories-live` (1.37.0). The feed is a remote party: whatever it sends, and whatever a cache file holds, only ever adds a
finding or a notice. No failure changes a finding, the exit code or ends the scan."""
from __future__ import annotations

import json

import pytest
from advisory_repo import FILES
from analyzer_repo import FORMATS
from fake_net import FakeFetcher
from test_advisories_scan import COMMIT, FIRST, REPO, SECOND, by_hash, by_package, folder_hash, judged, matches, use  # noqa: F401

from spellwarden_cli import advisories
from spellwarden_cli import advisories_live as live

NOTES = folder_hash(FILES, "skills/notes")
INDEX = f"{live.FEED_URL}/index.json"
MODIFIED = "2026-12-17T10:00:00Z"


def record(identifier: str = FIRST, digest: str = NOTES, **changes) -> dict:
    return {"schema_version": "1.7.0", "id": identifier, "modified": MODIFIED, "summary": "Listed by the feed.", "affected": [
        {"ranges": [{"type": "GIT", "repo": REPO, "events": [{"introduced": COMMIT}]}], "database_specific": {
            "kind": "git", "folder": "elsewhere", "members": [{"commit": COMMIT, "package_sha256": digest, "state": "active"}]}}],
        "database_specific": {"dispute": None}, **changes}


def row(identifier: str = FIRST, state: str = "published", **changes) -> dict:
    return {"id": identifier, "state": state, "modified": MODIFIED, "published": MODIFIED, "withdrawn": None, "dispute": None,
            "record_url": "https://elsewhere.example.org/x.json", "page_url": "https://elsewhere.example.org/", **changes}


def index(*rows, **changes) -> dict:
    return {"schema": 1, "count": len(rows), "left_out": 0, "message": "", "advisories": list(rows), **changes}


@pytest.fixture
def feed(monkeypatch):
    fetcher = FakeFetcher()
    monkeypatch.setattr(live, "FETCHER", lambda _on_event: fetcher)
    return fetcher


@pytest.fixture
def look(make_repo, judged, tmp_path):  # noqa: F811 -- the fixture of the scan tests
    """`look(*arguments) -> (exit code, report)` of one live scan; its cache is `tmp_path / "cache"`."""
    repo = make_repo(tmp_path / "repo", FILES)

    def run(*extra, env=None, live_flag=("--advisories-live", "--advisories-cache", str(tmp_path / "cache"))):
        return judged(repo, *live_flag, "--fail-on", "critical", *extra, env=env)
    return run


def reasons(report: dict) -> list[str]:
    return [n["message"] for n in report["notices"] if n["code"] == "advisories_not_looked_up"]


def test_a_published_advisory_of_the_feed_is_a_finding(feed, look):
    feed.add("GET", INDEX, body=index(row()))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record())
    code, report = look()
    assert code == 1 and [title for title, *_ in matches(report)] == [f"Matches advisory {FIRST}"] and reasons(report) == []
    assert [request["url"] for request in feed.requests] == [INDEX, f"{live.FEED_URL}/{FIRST}.json"]  # never the index's addresses
    assert all(request["body"] is None and "Authorization" not in request["headers"] for request in feed.requests)


def test_off_by_default_and_on_by_the_setting_or_the_variable(feed, make_repo, judged, tmp_path):  # noqa: F811
    feed.add("GET", INDEX, body=index())
    repo = make_repo(tmp_path / "plain", FILES)
    home = {"HOME": str(tmp_path / "home"), "XDG_CACHE_HOME": str(tmp_path / "home"), "LOCALAPPDATA": str(tmp_path / "home")}
    judged(repo, env=home)
    assert feed.requests == []
    configured = make_repo(tmp_path / "set", {**FILES, ".spellwarden/config.yml": "version: 1\nadvisories: {live: true}\n"})
    for arguments, environment, asked in (((configured,), {}, 1), ((configured, "--no-advisories-live"), {}, 0),
                                          ((configured,), {"SPELLWARDEN_ADVISORIES_LIVE": "false"}, 0),
                                          ((repo,), {"SPELLWARDEN_ADVISORIES_LIVE": "1"}, 1)):
        feed.requests.clear()
        (tmp_path / "home" / "spellwarden" / "advisories" / "index.json").unlink(missing_ok=True)
        judged(*arguments, env={**home, **environment})
        assert len(feed.requests) == asked, (arguments, environment)
    feed.requests.clear()
    _, report = judged(configured, "--staged", env=home)
    assert feed.requests == [] and reasons(report) == ["advisories not looked up: --staged makes no network call"]


@pytest.mark.parametrize("value", ["true", "{live: 1}", "{live: true, url: 'https://example.org'}", "[live]"])
def test_a_setting_of_another_shape_is_refused(make_repo, judged, tmp_path, value):  # noqa: F811
    repo = make_repo(tmp_path / "repo", {**FILES, ".spellwarden/config.yml": f"version: 1\nadvisories: {value}\n"})
    code, report = judged(repo)
    assert code == 2 and report["errors"][0]["code"] == "settings_invalid"


def test_the_baseline_commands_never_ask_the_feed(feed, make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", FILES)
    code, _, err = run_cli(["baseline", "add", str(repo), "--all", "--reason", "known"], env={"SPELLWARDEN_ADVISORIES_LIVE": "1"})
    assert code == 0 and feed.requests == [], err


# --- failures ----------------------------------------------------------------------------------------------------------

HOSTILE = "\x1b]0;title\x07\r\n::error::stop\u202e"


@pytest.mark.parametrize("answer", [
    None, {"status": 500, "body": HOSTILE}, {"status": 302, "headers": {"Location": "https://elsewhere.example.org/"}, "body": ""},
    {"status": 200, "body": ""}, {"status": 200, "body": HOSTILE}, {"status": 200, "body": "[" * 100_000}, {"body": b"\xff\xfe"},
    {"body": []}, {"body": index(schema=2)}, {"body": index(advisories={"a": 1})}, {"body": index(1, None, "x", [], {})},
    {"body": index(row("../../etc/passwd"), row(FIRST + HOSTILE), row(state="other"), row(modified=HOSTILE), row(id=["x"]))},
    {"body": index(row("x_SWA-0000-0001"))}, {"body": b"x" * (live.INDEX_BYTES + 1)}])
def test_an_index_that_cannot_be_used_is_a_notice_and_changes_nothing(feed, look, make_repo, judged, tmp_path, answer):  # noqa: F811
    plain_code, plain = judged(make_repo(tmp_path / "plain", FILES), "--fail-on", "critical")
    if answer is not None:
        feed.add("GET", INDEX, **answer)
    code, report = look()
    assert (code, report["findings"], report["errors"]) == (plain_code, plain["findings"], plain["errors"])
    (reason,) = reasons(report)
    assert reason.startswith("advisories not looked up: ") and reason.isprintable() and reason.isascii()
    assert "title" not in reason and "passwd" not in reason and len(feed.requests) == 1


@pytest.mark.parametrize("answer", [
    None, {"status": 404, "body": ""}, {"body": HOSTILE}, {"body": record(SECOND)}, {"body": record(summary=HOSTILE)},
    {"body": record(affected=HOSTILE)}, {"body": record(database_specific={"test": True})}, {"body": b" " * (64 * 1024 + 1)}])
def test_a_record_that_cannot_be_used_loses_no_other(feed, look, answer):
    feed.add("GET", INDEX, body=index(row(), row(SECOND)))
    feed.add("GET", f"{live.FEED_URL}/{SECOND}.json", body=record(SECOND))
    if answer is not None:
        feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", **answer)
    _, report = look()
    assert [title for title, *_ in matches(report)] == [f"Matches advisory {SECOND}"]
    (reason,) = reasons(report)
    assert "1 of 2 could not be read: " in reason and reason.isprintable() and "title" not in reason


def test_a_failure_is_a_notice_in_every_output_that_holds_notices(feed, make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", FILES)
    argv = ["scan", str(repo), "--no-telemetry", "--quiet", "--advisories-live", "--advisories-cache", str(tmp_path / "cache")]
    for fmt in FORMATS:
        argv += ["--format", fmt, "--output", str(tmp_path / fmt)]
    run_cli(argv)
    said = {fmt for fmt in FORMATS if "advisories not looked up" in (tmp_path / fmt).read_text(encoding="utf-8").lower()}
    assert {"text", "json", "markdown", "html"} <= said, said
    assert feed.requests


def test_an_index_past_the_limit_is_read_up_to_it(feed, look, monkeypatch):
    monkeypatch.setattr(live, "INDEX_ENTRIES", 1)
    feed.add("GET", INDEX, body=index(row(), row(SECOND), row("x_SWA-2026-0003"), left_out=4))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record())
    _, report = look()
    assert len(matches(report)) == 1 and reasons(report) == ["advisories not looked up: 6 more are not in the part of the index that is read"]


def test_after_the_time_limit_the_rest_is_not_read(feed, look, monkeypatch):
    ticks = iter([0.0, 0.0, live.PHASE_SECONDS, live.PHASE_SECONDS])
    monkeypatch.setattr(live, "CLOCK", lambda: next(ticks))
    monkeypatch.setattr(live, "PARALLEL", 1)
    feed.add("GET", INDEX, body=index(row(), row(SECOND, modified="2026-12-18T10:00:00Z")))
    for identifier in (FIRST, SECOND):
        feed.add("GET", f"{live.FEED_URL}/{identifier}.json", body=record(identifier))
    _, report = look()
    assert [title for title, *_ in matches(report)] == [f"Matches advisory {SECOND}"]  # the newest first
    assert reasons(report) == ["advisories not looked up: 1 of 2 could not be read: the limit of 120 seconds was reached"]


# --- the feed only adds ------------------------------------------------------------------------------------------------

def test_a_withdrawal_in_the_feed_does_not_remove_a_match_of_the_pack(feed, look, monkeypatch):
    use(monkeypatch, (FIRST, by_hash(NOTES)))
    feed.add("GET", INDEX, body=index(row(state="withdrawn")))
    code, report = look()
    assert code == 1 and len(matches(report)) == 1 and len(feed.requests) == 1
    (notice,) = [n for n in report["notices"] if n["code"] == "advisory_withdrawn"]
    assert FIRST in notice["message"]


def test_the_packs_words_stay_when_the_feed_has_others(feed, look, monkeypatch):
    use(monkeypatch, (FIRST, by_hash(NOTES)))
    feed.add("GET", INDEX, body=index(row()))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record(digest="0" * 64))
    _, report = look()
    (found,) = [f for f in report["findings"] if f["rule_id"] == "SW-ADV-001"]
    assert "The content is listed." in found["evidence"]


def test_a_match_of_the_pack_keeps_its_fingerprint_when_the_feed_lists_more_of_the_advisory(feed, look, monkeypatch):
    use(monkeypatch, (FIRST, by_package("npm", "fixture-server", "1.2.3")))
    (tag,) = [f["fingerprint"] for f in look(live_flag=())[1]["findings"] if f["rule_id"] == "SW-ADV-001"]
    package = {"package": {"ecosystem": "npm", "name": "fixture-server"}, "database_specific": {
        "kind": "package", "members": [{"version": version, "state": "active"} for version in ("1.2.3", "1.2.4")]}}
    feed.add("GET", INDEX, body=index(row()))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record(affected=[*record()["affected"], package]))
    _, report = look()
    assert tag in [f["fingerprint"] for f in report["findings"]] and len(matches(report)) == 2  # the server, and the feed's skill


def test_a_flood_of_the_feed_never_pushes_out_a_match_of_the_pack(feed, look, monkeypatch):
    use(monkeypatch, (SECOND, by_package("npm", "fixture-server", "1.2.3")))
    monkeypatch.setattr(advisories, "MAX_FINDINGS", 2)
    others = [f"x_SWA-2026-{number:04d}" for number in range(10, 15)]
    feed.add("GET", INDEX, body=index(*map(row, others)))
    for identifier in others:
        feed.add("GET", f"{live.FEED_URL}/{identifier}.json", body=record(identifier))
    _, report = look()
    assert len(matches(report)) == 2 and f"Matches advisory {SECOND}" in [title for title, *_ in matches(report)]
    assert [n["message"] for n in report["notices"] if n["code"] == "findings_truncated"] == [
        "4 more advisory findings were not kept"]


# --- the cache ---------------------------------------------------------------------------------------------------------

def test_the_cache_is_used_for_six_hours_and_a_record_for_its_own_version(feed, look, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(live, "NOW", lambda: now[0])
    feed.add("GET", INDEX, body=index(row()))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record())
    assert len(matches(look()[1])) == 1 and len(feed.requests) == 2
    now[0] += live.CACHE_SECONDS - 1
    assert len(matches(look()[1])) == 1 and len(feed.requests) == 2
    now[0] += 1
    assert len(matches(look()[1])) == 1 and len(feed.requests) == 4
    now[0] -= 60  # a file dated in the future is not used
    look()
    assert len(feed.requests) == 6


@pytest.mark.parametrize("content", [b"", b"\x00" * 10, b'{"schema":1}', b'{"schema":1,"fetched_at":true,"modified":null}\n{}',
                                     b'{"schema":1,"fetched_at":1800000000,"modified":null}\nnot json', b"[" * 5000 + b"\n"])
def test_a_planted_cache_file_is_checked_like_an_answer(feed, look, monkeypatch, tmp_path, content):
    monkeypatch.setattr(live, "NOW", lambda: 1_800_000_000.0)
    (tmp_path / "cache").mkdir()
    (tmp_path / "cache" / "index.json").write_bytes(content)
    feed.add("GET", INDEX, body=index(row()))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record())
    _, report = look()
    assert len(matches(report)) == 1 and reasons(report) == []


def test_a_planted_record_cannot_remove_a_match_of_the_pack(feed, look, monkeypatch, tmp_path):
    use(monkeypatch, (FIRST, by_hash(NOTES)))
    monkeypatch.setattr(live, "NOW", lambda: 1_800_000_000.0)
    (tmp_path / "cache").mkdir()
    body = json.dumps(index(row(state="withdrawn"))).encode()
    (tmp_path / "cache" / "index.json").write_bytes(b'{"schema":1,"fetched_at":1800000000,"modified":null}\n' + body)
    code, report = look()
    assert code == 1 and len(matches(report)) == 1 and feed.requests == []


def test_a_cache_inside_the_scan_root_is_not_used(feed, look, tmp_path):
    feed.add("GET", INDEX, body=index())
    inside = tmp_path / "repo" / "cache"
    _, report = look(live_flag=("--advisories-live", "--advisories-cache", str(inside)))
    assert not inside.exists() and [n["code"] for n in report["notices"] if n["code"].startswith("advisories")] == ["advisories_cache_unused"]


def test_a_cache_that_cannot_be_written_costs_nothing(feed, look, tmp_path):
    (tmp_path / "cache").write_text("a file\n", encoding="utf-8")
    feed.add("GET", INDEX, body=index(row()))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record())
    _, report = look()
    assert len(matches(report)) == 1 and reasons(report) == []


@pytest.mark.parametrize(("platform", "env", "expected"), [
    ("linux", {}, ("/h", ".cache")), ("linux", {"XDG_CACHE_HOME": "/c"}, ("/c",)), ("linux", {"XDG_CACHE_HOME": "relative"}, ("/h", ".cache")),
    ("darwin", {"XDG_CACHE_HOME": "/c"}, ("/h", "Library", "Caches")), ("win32", {}, ("/h", "AppData", "Local"))])
def test_the_default_cache_directory(platform, env, expected):
    import os

    if os.name == "nt" and env.get("XDG_CACHE_HOME") == "/c":
        pytest.skip("a path without a drive is relative on Windows")
    assert live.cache_directory(platform, env, "/h") == os.path.join(*expected, "spellwarden", "advisories")
