"""What the probe does not ask, it says: every `https` server of a configuration is probed or has a skipped report and a notice; a
redirect that readers take to different places is not followed; a host two versions of one standard read differently is not asked.
No socket is opened."""
from __future__ import annotations

import json

import pytest
from a2a_cards import card_bytes, clean_card
from a2a_wire import Wire
from test_long_addresses import AGENT, CARD_PATH, JSON, McpWire, Opener, card_with, fetcher_over, probed, scan, servers, signed_in

from spellwarden_cli import a2a_probe, agents, net
from spellwarden_cli.net import FetchError, Fetcher
from spellwarden_scan import RuleSet

UNREADABLE = ["https://[abc/mcp", "https://a\u2100b.example/mcp", "https://city.example:99999/mcp", "https://city.example:port/mcp",
              "ht\ttps://[abc/mcp"]
TWO_NAMES = ["https://stra\u00dfe.example/", "https://\u03b1\u03c2.example/", "https://a\u200cb.example/", "https://a\u200db.example/",
             "https://STRA\u1e9eE.example/"]
SLASHES = ("The address has a backslash before its path, and URL readers disagree about the host of such an address. Write the address "
           "with slashes only.")
each_two_names = pytest.mark.parametrize("url", TWO_NAMES)


def said(report, code: str) -> dict[str, str]:
    return {notice.path: notice.message for notice in report.notices if notice.code == code}


def states(report) -> dict[str, tuple]:
    return {probe.item: (probe.status, probe.skip_reason) for probe in report.probes}


# --- every https server is probed or said ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("url", UNREADABLE)
def test_a_server_whose_address_does_not_parse_is_skipped_with_the_reason(tmp_path, monkeypatch, url):
    wire = McpWire(monkeypatch)
    report = scan(tmp_path, files=servers(odd=url, city="https://city.example/mcp"))
    assert states(report) == {".mcp.json#city": ("probed", None), ".mcp.json#odd": ("skipped", "refused")}
    assert said(report, "probe_skipped") == {".mcp.json#odd": "not probed (refused: address_unreadable). The address cannot be read as "
                                             "an https URL. Check its host and its port."}
    assert len(wire.calls) and {call["host"] for call in wire.calls} == {"city.example"}
    assert report.errors == ()


@pytest.mark.parametrize("kind", ["websocket", "HTTP", 7])
def test_a_server_of_a_type_the_probe_does_not_know_is_skipped_with_the_reason(tmp_path, monkeypatch, kind):
    wire = McpWire(monkeypatch)
    config = json.dumps({"mcpServers": {"odd": {"type": kind, "url": "https://city.example/mcp"},
                                        "plain": {"type": kind, "url": "http://city.example/mcp"},
                                        "local": {"command": "npx", "args": ["x"], "url": "https://city.example/mcp"}}})
    report = scan(tmp_path, files={".mcp.json": config})
    assert states(report) == {".mcp.json#odd": ("skipped", "refused")} and wire.calls == []
    assert said(report, "probe_skipped") == {".mcp.json#odd": "not probed (refused: unknown_type). The type of the server is none the "
                                             "probe knows. Write http or sse."}


@pytest.mark.parametrize("url", ["http://[abc/mcp", "[abc", "ftp://a\u2100b.example/", "https"])
def test_an_address_that_is_not_https_is_no_server_to_probe_as_before(tmp_path, monkeypatch, url):
    McpWire(monkeypatch)
    report = scan(tmp_path, files=servers(odd=url))
    assert report.probes == () or list(report.probes) == []
    assert said(report, "probe_skipped") == {}


@pytest.mark.parametrize("url", [UNREADABLE[0], "HTTPS://[abc/mcp", TWO_NAMES[0]])
def test_pinning_the_tools_of_such_a_server_says_why_it_did_not(tmp_path, monkeypatch, make_repo, run_cli, url):
    McpWire(monkeypatch)
    repo = make_repo(tmp_path / "repo", servers(odd=url))
    code, _out, err = run_cli(["lock", "--probe", str(repo)])
    assert code == 0 and ".mcp.json#odd: not pinned: the server was not probed (refused)" in err


# --- redirects ------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("location", ["///b.example/x", "https:///b.example/x", "https:////b.example/x", "/\t//b.example/x", "http:///b.example"])
def test_a_redirect_that_starts_with_three_slashes_is_not_followed(location):
    opener = Opener({"/": (302, {"Location": location})})
    with pytest.raises(FetchError) as caught:
        fetcher_over(opener).get("https://a.example/", max_bytes=10)
    assert (caught.value.code, caught.value.detail) == ("fetch_failed", f"redirect {net.MANY_SLASHES}")
    assert opener.calls == [("a.example", "/")]


@pytest.mark.parametrize(("location", "path"), [("a\\b", "/dir/a\\b"), ("\\b.example/x", "/dir/\\b.example/x"), ("stra\u00dfe/x", "/dir/stra\u00dfe/x"),
                                                ("/x///y", "/x///y"), ("?next=https:///b", "/dir/x?next=https:///b")])
def test_a_redirect_that_names_no_host_is_followed_on_the_same_host(location, path):
    opener = Opener({"/dir/x": (302, {"Location": location})})
    assert fetcher_over(opener).get("https://a.example/dir/x", max_bytes=10).status == 200
    assert opener.calls == [("a.example", "/dir/x"), ("a.example", path)]


@pytest.mark.parametrize(("location", "why"), [
    ("https://b.example\\@c.example/", "has a backslash before its path"), ("https:///b.example/", "starts with three or more slashes"),
    (f"https://{'b' * 300}.example/", "is too long"), (TWO_NAMES[0], "has a host name that not every reader looks up as the same name"),
    ("https://b.example:port/", "cannot be read"),
])
def test_an_agent_that_redirects_there_is_not_checked_and_the_notice_says_what_helps(tmp_path, monkeypatch, location, why):
    wire = Wire(monkeypatch, {AGENT + CARD_PATH: (302, {"Location": location}, b"")})
    report = scan(tmp_path, listed=[AGENT])
    [agent] = report.agents
    assert (agent.status, agent.fail_reason, wire.urls) == ("failed", "network", [AGENT + CARD_PATH])
    [message] = said(report, "a2a_fetch_failed").values()
    assert message == (f"the agent's card could not be fetched (network). The agent's server redirects to an address that {why}, and the "
                       "scanner does not follow it. List the address the card is really at.")
    assert len(message) <= 300


def test_any_other_failure_keeps_its_hint(tmp_path, monkeypatch):
    Wire(monkeypatch, {AGENT + CARD_PATH: (500, {}, b"")})
    [message] = said(scan(tmp_path, listed=[AGENT]), "a2a_fetch_failed").values()
    assert message.endswith(a2a_probe.FETCH_HINT)


# --- a host two versions of the standard read differently ------------------------------------------------------------------------

@each_two_names
def test_the_fetcher_looks_up_and_opens_nothing_for_a_name_read_in_two_ways(url):
    opener, looked_up = Opener(), []
    with pytest.raises(FetchError) as caught:
        fetcher_over(opener, looked_up).get(url, max_bytes=10)
    assert (caught.value.code, caught.value.detail) == ("fetch_failed", net.TWO_NAMES) and opener.calls == looked_up == []
    assert not Fetcher(private_origins=[url])._private_origins


@each_two_names
def test_a_server_with_such_a_name_is_skipped_and_the_notice_says_why(tmp_path, monkeypatch, url):
    wire = McpWire(monkeypatch)
    report = scan(tmp_path, files=servers(odd=url, city="https://m\u00fcnchen.example/mcp"))
    assert states(report) == {".mcp.json#city": ("probed", None), ".mcp.json#odd": ("skipped", "refused")}
    [message] = said(report, "probe_skipped").values()
    assert message == f"not probed (refused: host_read_two_ways). {net.ADVICE[net.TWO_NAMES]}" and len(message) <= 300
    assert "xn--" in message and {call["host"] for call in wire.calls} == {"m\u00fcnchen.example"}


@each_two_names
def test_neither_the_card_nor_the_key_set_at_such_a_name_is_fetched(tmp_path, monkeypatch, url):
    wire = Wire(monkeypatch, {AGENT + CARD_PATH: (200, JSON, card_with(url + "keys"))})
    report = scan(tmp_path, listed=[AGENT, url])
    assert sorted((agent.status, agent.fail_reason) for agent in report.agents) == [("checked", None), ("failed", "network")]
    assert wire.urls == [AGENT + CARD_PATH]
    [message] = said(report, "a2a_fetch_failed").values()
    assert message == f"the agent's card was not fetched. {net.ADVICE[net.TWO_NAMES]}"
    [message] = said(report, "a2a_keys_unavailable").values()
    assert message.endswith(net.ADVICE[net.TWO_NAMES])


@each_two_names
def test_an_authorization_server_at_such_a_name_is_not_asked_and_the_probe_stands(url):
    fetcher = signed_in(url)
    result = probed(fetcher)
    assert (result.reachable, result.error, result.auth_server_metadata) == (True, None, None)
    assert not any(request["url"].startswith(url) for request in fetcher.requests)


# --- what a report writes of an address that names two hosts ----------------------------------------------------------------------

@pytest.mark.parametrize("probe", [False, True], ids=["without --probe", "with --probe"])
@pytest.mark.parametrize("url", ["https://a.example\\@agent.example.com/keys", "https://agent.example.com\\@b.example/keys",
                                 "https:\\\\agent.example.com/keys"])
def test_a_key_set_address_is_written_as_the_card_has_it(tmp_path, monkeypatch, url, probe):
    wire = Wire(monkeypatch)
    report = scan(tmp_path, files={CARD_PATH: card_with(url + "?token=1")}, probe=probe)
    [agent] = report.agents
    [signature] = agent.result.signatures
    assert signature.jku == url and wire.calls == []
    assert [found.finding.evidence for found in report.findings if found.finding.rule_id == "SW-A2A-013"] == [
        f"/signatures/0: key set on another host: {url}"]
    if probe:
        [message] = said(report, "a2a_keys_unavailable").values()
        assert message == f"the key set {url} could not be used (network); the signature was not verified. {SLASHES}"


@pytest.mark.parametrize(("url", "shown"), [
    ("https://user:pw@a.example\\@b.example/k?q#f", "https://a.example\\@b.example/k"), ("https://a.example\\b.example/", "https://a.example\\b.example/"),
    ("https://" + "u" * 2000 + "@a.example\\@b.example/", "https://a.example\\@b.example/")])
def test_such_an_address_is_reduced_to_both_hosts(url, shown):
    assert agents.reduced(url) == shown


@pytest.mark.parametrize("url", ["https://agent.example.com\\@b.example/c", "https://b.example\\@agent.example.com/c"])
def test_a_card_a_caller_s_own_fetcher_brings_from_there_is_from_another_host(url):
    class Own:
        def get(self, _url, **_options):
            return net.Response(200, JSON, card_bytes(clean_card()), url)

    check = a2a_probe.check_agent(Own(), AGENT, rules=RuleSet.baseline(), location_path="agents.yml")
    [finding] = [found.finding for found in check.findings if found.finding.rule_id == "SW-A2A-016"]
    assert finding.evidence.endswith(f"agent.example.com to {url}")


@pytest.mark.parametrize("url", ["http://public.example\\.internal/", "http://10.0.0.5\\.public.example/"])
def test_a_listed_agent_at_two_hosts_is_not_taken_for_an_internal_one(tmp_path, url):
    report = scan(tmp_path, listed=[url, "http://billing.internal/"], probe=False)
    assert [(found.finding.rule_id, found.item) for found in report.findings] == [("SW-A2A-004", f"a2a-agent:{url}")]


def test_the_ai_bom_names_a_listed_agent_at_two_hosts_without_an_endpoint(tmp_path, make_repo, run_cli):
    listed = ["https://a.example\\b.example/", "https://a.example\\c.example/", "https://city.example/"]
    settings = "version: 1\na2a:\n  agents:\n" + "".join(f"    - '{url}'\n" for url in listed)
    repo = make_repo(tmp_path / "repo", {".spellwarden/config.yml": settings})
    code, out, _err = run_cli(["scan", str(repo), "--format", "cyclonedx"])
    services = json.loads(out)["services"]
    assert code == 0 and {service["name"]: service.get("endpoints") for service in services} == {
        listed[0]: None, listed[1]: None, listed[2]: [listed[2]]}
    assert len({service["bom-ref"] for service in services}) == 3
    assert all(service["bom-ref"].endswith(service["name"]) for service in services)
