"""`scan --advisories-live` (1.37.0). The feed is a remote party: whatever it sends, and whatever a cache file holds, only ever adds a
finding or a notice. No failure changes a finding, the exit code or ends the scan."""
from __future__ import annotations

import json
import os
import threading

import pytest
from advisory_repo import FILES
from analyzer_repo import FORMATS
from fake_net import FakeFetcher
from test_advisories_scan import COMMIT, FIRST, REPO, SECOND, by_hash, by_package, folder_hash, judged, matches, use  # noqa: F401

from spellwarden_cli import advisories, run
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
    monkeypatch.setattr(live, "FETCHER", lambda _on_event, _seconds: fetcher)
    return fetcher


@pytest.fixture
def look(make_repo, judged, tmp_path):  # noqa: F811 -- the fixture of the scan tests
    """`look(*arguments) -> (exit code, report)` of one live scan; its cache is `tmp_path / "cache"`."""
    repo = make_repo(tmp_path / "repo", FILES)

    def run(*extra, env=None, live_flag=("--advisories-live", "--advisories-cache", str(tmp_path / "cache"))):
        return judged(repo, *live_flag, "--fail-on", "critical", *extra, env=env)
    return run


def said(report: dict, code: str) -> list[str]:
    return [n["message"] for n in report["notices"] if n["code"] == code]


def reasons(report: dict) -> list[str]:
    return said(report, "advisories_not_looked_up")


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
                                          ((repo,), {"SPELLWARDEN_ADVISORIES_LIVE": "1"}, 1),
                                          # an explicit off wins, whichever source says on
                                          ((repo, "--advisories-live"), {"SPELLWARDEN_ADVISORIES_LIVE": "0"}, 0),
                                          ((repo, "--no-advisories-live"), {"SPELLWARDEN_ADVISORIES_LIVE": "1"}, 0)):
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


def test_a_live_read_and_its_failure_are_in_every_output(feed, make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", FILES)
    argv = ["scan", str(repo), "--no-telemetry", "--quiet", "--advisories-live", "--advisories-cache", str(tmp_path / "cache")]
    for fmt in FORMATS:
        argv += ["--format", fmt, "--output", str(tmp_path / fmt)]
    run_cli(argv)
    for fmt in FORMATS:
        text = (tmp_path / fmt).read_text(encoding="utf-8").replace("\\", "").lower()
        assert "advisories not looked up" in text and "the live advisory feed was read, as --advisories-live asks" in text, fmt
    assert feed.requests


def test_an_index_past_the_limit_is_read_up_to_it(feed, look, monkeypatch):
    monkeypatch.setattr(live, "INDEX_ENTRIES", 1)
    feed.add("GET", INDEX, body=index(row(), row(SECOND), row("x_SWA-2026-0003"), left_out=4))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record())
    _, report = look()
    assert len(matches(report)) == 1 and reasons(report) == ["advisories not looked up: 6 more are not in the part of the index that is read"]


class Clock:
    """A clock that stands still until a request moves it."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def slow(feed, monkeypatch):
    """`slow(seconds) -> the seconds each request was given`: every request takes that long by the clock of the limit."""
    clock, given = Clock(), []
    monkeypatch.setattr(live, "CLOCK", clock)
    monkeypatch.setattr(run, "CLOCK", clock)
    monkeypatch.setattr(live, "PARALLEL", 1)

    def use_it(seconds: float) -> list[float]:
        class Slow:
            def get(self, *arguments, **options):
                clock.now += seconds
                return feed.get(*arguments, **options)

        monkeypatch.setattr(live, "FETCHER", lambda _on_event, left: given.append(left) or Slow())
        return given
    return use_it


@pytest.mark.parametrize(("extra", "seconds", "given", "reason"), [
    ((), 12.0, [10.0, 10.0, 6.0], "the limit of 30 seconds was reached"),
    (("--time-limit", "15"), 8.0, [10.0, 7.0], "the scan's time limit was reached"),
    (("--time-limit", "600"), 12.0, [10.0, 10.0, 6.0], "the limit of 30 seconds was reached")])
def test_the_reading_ends_with_its_own_limit_or_the_scans(feed, look, slow, extra, seconds, given, reason):
    ids = [f"x_SWA-2026-{number:04d}" for number in range(1, 6)]
    feed.add("GET", INDEX, body=index(*(row(one, modified=f"2026-12-{10 + n}T10:00:00Z") for n, one in enumerate(ids))))
    for identifier in ids:
        feed.add("GET", f"{live.FEED_URL}/{identifier}.json", body=record(identifier))
    times = slow(seconds)
    code, report = look(*extra)
    assert times == given and code == 1 and report["errors"] == []
    read = ids[::-1][:len(given) - 1]  # the newest first
    assert sorted(title.rpartition(" ")[2] for title, *_ in matches(report)) == sorted(read)
    assert reasons(report) == [f"advisories not looked up: {5 - len(read)} of 5 could not be read: {reason}"]


@pytest.mark.parametrize("where", ["index.json", f"{FIRST}.json"])
def test_a_request_that_never_ends_does_not_hold_the_scan(feed, look, monkeypatch, where):
    """A lookup of a name has no limit of its own: the scan leaves the thread behind, and uses nothing it still gives."""
    release = threading.Event()

    class Stuck:
        def get(self, url, **options):
            if url.endswith(where):
                release.wait(60)
            return feed.get(url, **options)

    monkeypatch.setattr(live, "FETCHER", lambda _on_event, _seconds: Stuck())
    monkeypatch.setattr(live, "PHASE_SECONDS", 0.3)
    feed.add("GET", INDEX, body=index(row(), row(SECOND)))
    for identifier in (FIRST, SECOND):
        feed.add("GET", f"{live.FEED_URL}/{identifier}.json", body=record(identifier))
    try:
        _, report = look()
    finally:
        release.set()
    assert [title.rpartition(" ")[2] for title, *_ in matches(report)] == ([] if where == "index.json" else [SECOND])
    (reason,) = reasons(report)
    assert reason.endswith("the limit of 0 seconds was reached")


# --- what a live read says of itself -----------------------------------------------------------------------------------

def test_the_notice_names_who_switched_it_on_how_much_was_read_and_how_old_the_list_is(feed, look, make_repo, judged,  # noqa: F811
                                                                                       tmp_path, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(live, "NOW", lambda: now[0])
    feed.add("GET", INDEX, body=index(row(), row(SECOND, "withdrawn")))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record())
    feed.add("GET", f"{live.FEED_URL}/{SECOND}.json", body=record(SECOND, withdrawn=MODIFIED))
    assert said(look()[1], "advisories_live") == [
        "the live advisory feed was read, as --advisories-live asks: 2 records; the list came from the feed during this scan"]
    now[0] += 3 * 3600 + 12 * 60 + 5
    assert said(look()[1], "advisories_live") == [
        "the live advisory feed was read, as --advisories-live asks: 2 records, 2 of them from the cache, the oldest fetched at "
        "2027-01-15T08:00:00Z, 3 h 12 min ago; the list came from the cache, which fetched it at 2027-01-15T08:00:00Z, 3 h 12 min ago"]
    home = {"HOME": str(tmp_path / "home"), "XDG_CACHE_HOME": str(tmp_path / "home"), "LOCALAPPDATA": str(tmp_path / "home")}
    _, report = look(live_flag=(), env={**home, "SPELLWARDEN_ADVISORIES_LIVE": "yes"})
    assert "as SPELLWARDEN_ADVISORIES_LIVE asks: 2 records;" in said(report, "advisories_live")[0]
    configured = make_repo(tmp_path / "set", {**FILES, ".spellwarden/config.yml": "version: 1\nadvisories: {live: true}\n"})
    assert "as .spellwarden/config.yml asks: " in said(judged(configured, env=home)[1], "advisories_live")[0]
    (tmp_path / "other.yml").write_text("version: 1\nadvisories: {live: true}\n", encoding="utf-8")
    _, report = look("--config", str(tmp_path / "other.yml"), live_flag=(), env=home)
    assert "as the --config file asks: " in said(report, "advisories_live")[0]


@pytest.mark.usefixtures("feed")
def test_a_feed_that_gives_no_list_is_still_said_to_be_read(look):
    assert said(look()[1], "advisories_live") == ["the live advisory feed was read, as --advisories-live asks: 0 records, and no list "
                                                  "of advisories"]


@pytest.mark.parametrize("value", [False, True, "", "no", "false", 0, {}, [], "2026-12-17", "2026-13-41T10:00:00Z"])
def test_only_a_timestamp_withdraws_an_advisory(feed, look, value):
    feed.add("GET", INDEX, body=index(row()))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record(withdrawn=value))
    _, report = look()
    assert len(matches(report)) == 1 and said(report, "advisories_feed_disagrees") == []


@pytest.mark.parametrize(("state", "withdrawn", "found"), [("published", MODIFIED, 0), ("withdrawn", None, 1), ("withdrawn", False, 1)])
def test_a_list_and_a_record_that_disagree_are_a_notice_and_the_record_counts(feed, look, state, withdrawn, found):
    feed.add("GET", INDEX, body=index(row(state=state)))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record(withdrawn=withdrawn))
    _, report = look()
    assert len(matches(report)) == found
    assert said(report, "advisories_feed_disagrees") == ["the list of the advisory feed and the records disagree on whether these are "
                                                         f"withdrawn, and the records were used: {FIRST}"]


# --- the feed only adds ------------------------------------------------------------------------------------------------

def test_a_withdrawal_in_the_feed_does_not_remove_a_match_of_the_pack(feed, look, monkeypatch):
    use(monkeypatch, (FIRST, by_hash(NOTES)))
    feed.add("GET", INDEX, body=index(row(state="withdrawn")))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record(withdrawn=MODIFIED))
    code, report = look()
    assert code == 1 and len(matches(report)) == 1 and reasons(report) == []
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
    use(monkeypatch, (FIRST, by_package("PyPI", "foo-bar", "2.0")))
    (tag,) = [f["fingerprint"] for f in look(live_flag=())[1]["findings"] if f["rule_id"] == "SW-ADV-001"]
    package = {"package": {"ecosystem": "PyPI", "name": "foo-bar"}, "database_specific": {
        "kind": "package", "members": [{"version": version, "state": "active"} for version in ("2.0", "2.1")]}}
    feed.add("GET", INDEX, body=index(row()))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record(affected=[*record()["affected"], package]))
    _, report = look()
    assert tag in [f["fingerprint"] for f in report["findings"]] and len(matches(report)) == 2  # the server, and the feed's skill


def test_a_flood_of_the_feed_never_pushes_out_a_match_of_the_pack(feed, look, monkeypatch):
    use(monkeypatch, (SECOND, by_package("PyPI", "foo-bar", "2.0")))
    monkeypatch.setattr(advisories, "MAX_FINDINGS", 2)
    others = [f"x_SWA-2026-{number:04d}" for number in range(10, 15)]
    feed.add("GET", INDEX, body=index(*map(row, others)))
    for identifier in others:
        feed.add("GET", f"{live.FEED_URL}/{identifier}.json", body=record(identifier))
    _, report = look()
    assert len(matches(report)) == 2 and f"Matches advisory {SECOND}" in [title for title, *_ in matches(report)]
    assert said(report, "advisory_findings_truncated") == ["4 more findings of the live advisory feed were not kept"]
    assert said(report, "findings_truncated") == []  # a service reads that one as unread content
    assert [row.get("from_feed", False) for row in report["findings"] if row["rule_id"] == "SW-ADV-001"].count(False) == 1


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


def test_a_fresh_list_says_how_many_records_are_kept_ones_and_how_old(feed, look, monkeypatch, tmp_path):
    now = [1_800_000_000.0]
    monkeypatch.setattr(live, "NOW", lambda: now[0])
    feed.add("GET", INDEX, body=index(row(), row(SECOND)))
    for identifier in (FIRST, SECOND):
        feed.add("GET", f"{live.FEED_URL}/{identifier}.json", body=record(identifier))
    look()
    now[0] += 65 * 60
    (tmp_path / "cache" / f"{SECOND}.json").unlink()
    look()  # the second record is an hour younger than the first
    now[0] += 60 * 60
    (tmp_path / "cache" / "index.json").unlink()
    assert said(look()[1], "advisories_live") == [
        "the live advisory feed was read, as --advisories-live asks: 2 records, 2 of them from the cache, the oldest fetched at "
        "2027-01-15T08:00:00Z, 2 h 5 min ago; the list came from the feed during this scan"]


def test_a_kept_record_of_another_time_than_the_lists_is_read_again(feed, look, tmp_path):
    feed.add("GET", INDEX, body=index(row()))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record())
    look()
    kept = tmp_path / "cache" / f"{FIRST}.json"
    kept.write_bytes(kept.read_bytes().replace(b'"modified": "2026-12-17', b'"modified": "2026-12-16', 1))
    feed.requests.clear()
    _, report = look()
    assert [request["url"] for request in feed.requests] == [f"{live.FEED_URL}/{FIRST}.json"]
    assert "from the cache, the oldest" not in said(report, "advisories_live")[0]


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
    assert code == 1 and len(matches(report)) == 1 and INDEX not in [request["url"] for request in feed.requests]
    (words,) = said(report, "advisories_live")
    assert "the list came from the cache, which fetched it at 2027-01-15T08:00:00Z, 0 h 0 min ago" in words


def planted(directory) -> None:
    """A list that calls the advisory withdrawn and is fresh: what a commit would put into a cache directory."""
    directory.mkdir(parents=True)
    body = json.dumps(index()).encode()
    (directory / "index.json").write_bytes(b'{"schema":1,"fetched_at":1800000000,"modified":null}\n' + body)


@pytest.fixture
def published(feed, monkeypatch):
    monkeypatch.setattr(live, "NOW", lambda: 1_800_000_000.0)
    feed.add("GET", INDEX, body=index(row()))
    feed.add("GET", f"{live.FEED_URL}/{FIRST}.json", body=record())
    return feed


def unused(report: dict) -> bool:
    return len(said(report, "advisories_cache_unused")) == 1 and len(matches(report)) == 1


@pytest.mark.usefixtures("published")
def test_a_cache_that_a_commit_can_fill_is_not_used(judged, make_repo, tmp_path):  # noqa: F811
    """The review's case: `XDG_CACHE_HOME=$CI_PROJECT_DIR/.cache`, a scan of a subfolder, a committed `index.json`."""
    repo = make_repo(tmp_path / "repo", {f"agents/{path}": text for path, text in FILES.items()})
    planted(repo / ".cache" / "spellwarden" / "advisories")
    home = {"XDG_CACHE_HOME": str(repo / ".cache"), "LOCALAPPDATA": str(repo / ".cache")}
    assert unused(judged(repo / "agents", "--advisories-live", env=home)[1])
    assert unused(judged(repo, "--advisories-live", env=home)[1])
    assert unused(judged(repo / "agents", "--advisories-live", "--advisories-cache", str(repo / ".cache" / "spellwarden" / "advisories"))[1])


@pytest.mark.parametrize("variable", advisories.CHECKOUT_VARIABLES)
@pytest.mark.usefixtures("published")
def test_a_cache_inside_the_checkout_the_ci_names_is_not_used(judged, tmp_path, variable):  # noqa: F811
    """No `.git` there: the checkout is known by the job's variable only."""
    checkout = tmp_path / "checkout"
    for path, text in FILES.items():
        (checkout / "agents" / path).parent.mkdir(parents=True, exist_ok=True)
        (checkout / "agents" / path).write_bytes(text.encode())
    planted(checkout / "cache")
    arguments = (checkout / "agents", "--advisories-live", "--advisories-cache", str(checkout / "cache"))
    assert unused(judged(*arguments, env={variable: str(checkout)})[1])
    assert said(judged(*arguments, env={variable: str(tmp_path / "another")})[1], "advisories_cache_unused") == []


@pytest.mark.skipif(os.name == "nt", reason="needs symbolic links")
@pytest.mark.usefixtures("published")
def test_a_link_hides_no_cache_of_the_checkout(judged, make_repo, tmp_path):  # noqa: F811
    repo = make_repo(tmp_path / "repo", FILES)
    planted(repo / "cache")
    (tmp_path / "outside").mkdir()
    (tmp_path / "away").symlink_to(repo / "cache")
    (tmp_path / "alias").symlink_to(repo)
    (repo / "out").symlink_to(tmp_path / "outside")
    for cache in (tmp_path / "away", tmp_path / "alias" / "cache", repo / "out"):
        assert unused(judged(repo, "--advisories-live", "--advisories-cache", str(cache))[1]), cache
    assert unused(judged(tmp_path / "alias", "--advisories-live", "--advisories-cache", str(repo / "cache"))[1])
    kept = tmp_path / "kept"
    kept.mkdir()
    (kept / "index.json").symlink_to(repo / "cache" / "index.json")
    _, report = judged(repo, "--advisories-live", "--advisories-cache", str(kept))
    assert len(matches(report)) == 1 and said(report, "advisories_cache_unused") == []  # a linked file is no cache file


def test_a_cache_beside_the_checkout_is_used(published, judged, make_repo, tmp_path):  # noqa: F811
    repo = make_repo(tmp_path / "repo", FILES)
    planted(tmp_path / "repo-cache")
    _, report = judged(repo, "--advisories-live", "--advisories-cache", str(tmp_path / "repo-cache"), env={"CI_PROJECT_DIR": str(repo)})
    assert said(report, "advisories_cache_unused") == [] and published.requests == []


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
