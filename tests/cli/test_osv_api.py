"""Engine 1.31.0 (spec 5.10; claims A3, A4, A13, A14, A16 at the lookup): the online lookup asks OSV.dev's `querybatch` once per
1,000 packages and fetches each record once, from the cache when its `modified` is unchanged; it follows `next_page_token` for the
queries that hold one, spends its budget on pinned findings first, and turns every failure into a shortfall, never a clean answer.
The server is `fake_osv.OsvServer`, which answers from fictitious records with an evaluation written apart from the engine's."""
from __future__ import annotations

import json

import pytest
from fake_osv import OsvServer
from osv_records import EVIL, LEFT, ecosystem, record, semver

from spellwarden_scan import RuleSet, osv
from spellwarden_scan.model import Dependency
from spellwarden_scan.scan import evaluate_dependencies

from spellwarden_cli import net, osv_api

RULES = RuleSet.baseline()


@pytest.fixture
def serve(monkeypatch):
    def install(server):
        monkeypatch.setattr(osv_api, "FETCHER", lambda _on_event: server)
        return server
    return install


def test_a_pinned_package_is_one_query_and_one_record(serve):
    server = serve(OsvServer(LEFT, EVIL))
    answer = osv_api.lookup({("npm", "sw-fixture-left", "1.2.0"), ("npm", "sw-fixture-left", "1.2.1")})
    assert answer.confirmed == {("npm", "sw-fixture-left", "1.2.0", "GHSA-sw00-test-0001")} and answer.shortfalls == []
    assert answer.checked == {("npm", "sw-fixture-left", "1.2.0"), ("npm", "sw-fixture-left", "1.2.1")}
    assert [r.id for r in answer.records[("npm", "sw-fixture-left")]] == ["GHSA-sw00-test-0001"]
    (batch,) = server.calls("POST")
    assert batch["body"] == {"queries": [{"package": {"ecosystem": "npm", "name": "sw-fixture-left"}, "version": "1.2.0"},
                                         {"package": {"ecosystem": "npm", "name": "sw-fixture-left"}, "version": "1.2.1"}]}
    assert [call["url"] for call in server.calls("GET")] == ["https://api.osv.dev/v1/vulns/GHSA-sw00-test-0001"]
    assert all("authorization" not in {name.lower() for name in call["headers"]} for call in server.requests)


def test_the_real_fetcher_sends_the_user_agent_and_no_authorization(monkeypatch):
    calls = []

    class Answer:
        status = 200

        def __init__(self, body):
            self.chunks = [body]

        def getheaders(self):
            return [("Content-Type", "application/json")]

        def read(self, amt=None):  # noqa: ARG002
            return self.chunks.pop(0) if self.chunks else b""

    def opener(host, ip, port, timeout):  # noqa: ARG001 -- the shape of `net.pinned_connection`
        class Connection:
            sock = None

            def request(self, method, path, body=None, headers=None):  # noqa: ARG002
                calls.append({"method": method, "path": path, "headers": dict(headers or {}), "timeout": timeout})

            def getresponse(self):
                return Answer(json.dumps({"results": [{}]}).encode())

            def close(self):
                pass
        return Connection()

    monkeypatch.setattr(net, "default_resolver", lambda _host: ["8.8.8.8"])
    monkeypatch.setattr(net, "pinned_connection", opener)
    answer = osv_api.lookup({("PyPI", "sw-fixture-py", "1.0")})
    assert answer.checked == {("PyPI", "sw-fixture-py", "1.0")} and answer.confirmed == set()
    (call,) = calls
    assert call["method"] == "POST" and call["path"] == "/v1/querybatch" and call["headers"]["User-Agent"] == net.USER_AGENT
    assert "authorization" not in {name.lower() for name in call["headers"]} and 29 < call["timeout"] <= osv_api.REQUEST_SECONDS


@pytest.mark.parametrize("fail, words", [
    ({"querybatch": "fetch_failed"}, "could not be reached (fetch_failed)"),
    ({"querybatch": 500}, "OSV.dev answered 500"),
    ({"querybatch": "malformed"}, "did not have the documented shape"),
])
def test_a_failed_batch_checks_nothing_and_says_why(serve, fail, words):
    serve(OsvServer(LEFT, fail=fail))
    answer = osv_api.lookup({("npm", "sw-fixture-left", "1.2.0")})
    assert answer.checked == set() and answer.confirmed == set() and any(words in reason for reason in answer.shortfalls)


def test_a_record_that_cannot_be_read_keeps_the_pinned_answer_as_unread(serve):
    serve(OsvServer(LEFT, fail={"GHSA-sw00-test-0001": 503}))
    answer = osv_api.lookup({("npm", "sw-fixture-left", "1.2.0")})
    assert answer.confirmed == {("npm", "sw-fixture-left", "1.2.0", "GHSA-sw00-test-0001")} and answer.unread == {"GHSA-sw00-test-0001"}
    assert answer.checked == {("npm", "sw-fixture-left", "1.2.0")} and answer.records == {}


def test_the_budget_of_requests_and_the_clock(serve, monkeypatch):
    serve(OsvServer(LEFT))
    monkeypatch.setattr(osv_api, "QUERYBATCH_MAX", 0)
    answer = osv_api.lookup({("npm", "sw-fixture-left", "1.2.0")})
    assert answer.checked == set() and answer.shortfalls == ["the lookup's budget was spent"]
    monkeypatch.setattr(osv_api, "QUERYBATCH_MAX", 20)
    ticks = iter([0.0, 0.0, 1000.0, 1000.0, 1000.0])
    monkeypatch.setattr(osv_api, "CLOCK", lambda: next(ticks, 1000.0))
    answer = osv_api.lookup({("npm", "sw-fixture-left", "1.2.0")})
    assert answer.unread == {"GHSA-sw00-test-0001"} and "the lookup's budget was spent" in answer.shortfalls


def test_pages_are_followed_with_their_tokens_and_capped(serve, monkeypatch):
    many = [record(f"GHSA-sw00-page-000{i}", "sw-fixture-left", ranges=[semver(("introduced", "0"))]) for i in range(3)]
    server = serve(OsvServer(*many, page_size=1))
    answer = osv_api.lookup({("npm", "sw-fixture-left", "1.2.0"), ("npm", "sw-fixture-other", "1.0.0")})
    batches = [call["body"]["queries"] for call in server.calls("POST")]
    assert len(batches) == 3 and len(batches[0]) == 2
    assert batches[1] == [{"package": {"ecosystem": "npm", "name": "sw-fixture-left"}, "version": "1.2.0", "page_token": "1"}]
    assert batches[2][0]["page_token"] == "2" and len(answer.confirmed) == 3 and answer.shortfalls == []
    monkeypatch.setattr(osv_api, "PAGES_MAX", 2)
    answer = osv_api.lookup({("npm", "sw-fixture-left", "1.2.0")})
    assert ("npm", "sw-fixture-left", "1.2.0") not in answer.checked and len(answer.confirmed) == 2
    assert answer.shortfalls == ["a package has more pages of advisories than the lookup reads"]


def test_with_two_fetches_left_pinned_and_malicious_records_come_first(serve, monkeypatch):
    noisy = [record(f"GHSA-sw00-noise-000{i}", "sw-fixture-big", ranges=[semver(("introduced", "1.0.0"), ("fixed", "1.0.1"))])
             for i in range(3)]
    evil = record("MAL-2099-0007", "sw-fixture-big", ranges=[semver(("introduced", "0"))])
    server = serve(OsvServer(LEFT, evil, *noisy))
    monkeypatch.setattr(osv_api, "GETS_MAX", 2)
    answer = osv_api.lookup({("npm", "sw-fixture-left", "1.2.0"), ("npm", "sw-fixture-big")})
    fetched = sorted(call["url"].rsplit("/", 1)[1] for call in server.calls("GET"))
    assert fetched == ["GHSA-sw00-test-0001", "MAL-2099-0007"] and "the lookup's budget was spent" in answer.shortfalls
    assert ("npm", "sw-fixture-big") not in answer.checked and ("npm", "sw-fixture-left", "1.2.0") in answer.checked


def test_the_cache_saves_a_fetch_and_a_changed_or_corrupt_record_is_fetched_again(serve, tmp_path):
    cache = tmp_path / "cache"
    serve(OsvServer(LEFT))
    osv_api.lookup({("npm", "sw-fixture-left", "1.2.0")}, cache=str(cache))
    assert (cache / "GHSA-sw00-test-0001.json").is_file()
    again = serve(OsvServer(LEFT))
    assert osv_api.lookup({("npm", "sw-fixture-left", "1.2.0")}, cache=str(cache)).records and again.calls("GET") == []
    changed = serve(OsvServer(LEFT.replace(b"2099-01-01T00:00:00Z", b"2099-03-01T00:00:00Z")))
    osv_api.lookup({("npm", "sw-fixture-left", "1.2.0")}, cache=str(cache))
    assert len(changed.calls("GET")) == 1
    (cache / "GHSA-sw00-test-0001.json").write_text("{not json", encoding="utf-8")
    corrupt = serve(OsvServer(LEFT.replace(b"2099-01-01T00:00:00Z", b"2099-03-01T00:00:00Z")))
    osv_api.lookup({("npm", "sw-fixture-left", "1.2.0")}, cache=str(cache))
    assert len(corrupt.calls("GET")) == 1


CASES = [
    record("GHSA-sw00-a4-0001", "sw-fixture-a", ranges=[semver(("introduced", "1.0.0"), ("fixed", "1.2.1"), ("introduced", "2.0.0"))]),
    record("GHSA-sw00-a4-0002", "sw-fixture-a", ranges=[semver(("introduced", "0"), ("last_affected", "0.9.0"))]),
    record("GHSA-sw00-a4-0003", "sw-fixture-a", ranges=[semver(("introduced", "1.1.0"), ("limit", "1.5.0"))]),
    record("PYSEC-2099-41", "sw_fixture.b", ecosystem="PyPI", versions=["1.0", "1.1.post1"]),
    record("PYSEC-2099-42", "sw-fixture-b", ecosystem="PyPI", ranges=[ecosystem(("introduced", "1.0"), ("fixed", "1.4"))]),
    record("GHSA-sw00-a4-0004", "sw-fixture-a", ranges=[semver(("introduced", "not-a-version"))], versions=["3.0.0"]),
]
VERSIONS = {"npm": ["0.5.0", "0.9.0", "0.9.1", "1.0.0", "1.1.0", "1.2.0", "1.2.1", "1.4.9", "1.5.0", "2.0.0", "3.0.0", "9.9.9"],
            "PyPI": ["0.9", "1.0", "1.1.post1", "1.3", "1.4", "2.0", "weird-1"]}


def test_offline_and_online_give_the_same_findings_over_the_matcher_cases(serve):
    serve(OsvServer(*CASES))
    dependencies = [Dependency(eco, name, version, "deps.lock", index + 1, "lockfile")
                    for eco, name in (("npm", "sw-fixture-a"), ("PyPI", "sw-fixture-b"))
                    for index, version in enumerate(VERSIONS[eco])]
    keys = {(d.ecosystem, osv.normalise(d.ecosystem, d.name), d.version) for d in dependencies}
    answer = osv_api.lookup(keys)
    online = evaluate_dependencies(dependencies, answer.records, RULES, lookup="osv.dev", confirmed=answer.confirmed)
    records: dict = {}
    for content in CASES:
        parsed = osv.parse_record(content)
        records.setdefault((parsed.affected[0].ecosystem, osv.normalise(parsed.affected[0].ecosystem, parsed.affected[0].name)), []).append(parsed)
    offline = evaluate_dependencies(dependencies, records, RULES, lookup="offline")

    def shown(result):
        return sorted((f.location.line, f.advisory.id, f.advisory.fixed, f.severity) for f in result.findings)

    assert shown(online) == shown(offline) and len(online.findings) >= 8 and answer.shortfalls == []


def test_lookup_never_raises(serve):
    class Broken:
        def post_json(self, *_args, **_kwargs):
            raise RuntimeError("boom")

    serve(Broken())
    answer = osv_api.lookup({("npm", "sw-fixture-left", "1.2.0")})
    assert answer.shortfalls == ["the lookup stopped (RuntimeError)"] and answer.checked == set()
