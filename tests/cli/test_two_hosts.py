"""No request goes to an address that names two hosts (`hosts.names_two_hosts`): a web client reads its backslash as a slash and
`urlsplit` does not, so what the probe fetched would say nothing about the host a client talks to. A server of the configuration with
such an address is skipped with the reason, as one whose address is too long; one that a server or a card names is not asked. No socket
is opened."""
from __future__ import annotations

import base64
import io
import json

import pytest
from a2a_cards import card_bytes, clean_card
from a2a_wire import Wire
from fake_net import FakeFetcher
from test_long_addresses import JSON, McpWire, Opener, SIGNATURE, fetcher_over, probed, scan, servers, signed_in

from spellwarden_cli import net
from spellwarden_cli.a2a_probe import check_agent
from spellwarden_cli.net import FetchError, Fetcher
from spellwarden_scan import RuleSet

TWO_HOSTS = {
    "a user name": "https://a.example\\@b.example/mcp",
    "slashes": "https:\\\\a.example/mcp",
    "one slash": "https:/a.example\\@b.example/mcp",
    "a tab between the slashes": "https:/\t/a.example\\@b.example/mcp",
    "a tab in the scheme": "ht\ttps://a.example\\@b.example/mcp",
    "a control character in front": "\x01https://a.example\\@b.example/mcp",
    "a line break": "https:\n//a.example\\@b.example/mcp",
    "brackets": "https://[::1]\\@b.example/mcp",
    "no path": "https://a.example\\",
}
each_address = pytest.mark.parametrize("url", list(TWO_HOSTS.values()), ids=list(TWO_HOSTS))
ADVICE = ("The address has a backslash before its path, and URL readers disagree about the host of such an address. Write the address "
          "with slashes only.")


@pytest.mark.parametrize("fetch", [
    lambda fetcher, url: fetcher.get(url, max_bytes=10),
    lambda fetcher, url: fetcher.post_json(url, {}, {}),
    lambda fetcher, url: fetcher.get_stream_head(url),
    lambda fetcher, url: fetcher.download(url, io.BytesIO(), max_bytes=10, total_seconds=5, idle_seconds=5),
], ids=["get", "post", "stream head", "download"])
@each_address
def test_the_fetcher_looks_up_and_opens_nothing(fetch, url):
    opener, looked_up, gate = Opener(), [], []
    fetcher = fetcher_over(opener, looked_up)
    fetcher._gate = lambda: gate.append(1)
    with pytest.raises(FetchError) as caught:
        fetch(fetcher, url)
    assert (caught.value.code, caught.value.detail) == ("fetch_failed", net.TWO_HOSTS)
    assert opener.calls == looked_up == gate == []


@pytest.mark.parametrize("location", [*TWO_HOSTS.values(), "//a.example\\@b.example/x", "/\\b.example/x", "/\t\\b.example/x"])
def test_a_redirect_there_is_not_followed(location):
    opener = Opener({"/": (302, {"Location": location})})
    with pytest.raises(FetchError) as caught:
        fetcher_over(opener).get("https://a.example/", max_bytes=10)
    assert (caught.value.code, caught.value.detail) == ("fetch_failed", f"redirect {net.TWO_HOSTS}")
    assert opener.calls == [("a.example", "/")]


@pytest.mark.parametrize(("location", "path"), [("/x\\y", "/x\\y"), ("https://a.example/?q=\\", "/?q=\\")])
def test_a_redirect_with_a_backslash_in_its_path_or_query_is_followed(location, path):
    opener = Opener({"/": (302, {"Location": location})})
    assert fetcher_over(opener).get("https://a.example/", max_bytes=10).status == 200
    assert opener.calls == [("a.example", "/"), ("a.example", path)]


@each_address
def test_it_is_no_private_origin(url):
    assert Fetcher(private_origins=[url, "https://c.example/"])._private_origins == {("https", "c.example", 443)}


@each_address
def test_the_prober_asked_for_such_an_endpoint_sends_nothing(url):
    fetcher = FakeFetcher()
    result = probed(fetcher, url)
    assert (result.reachable, result.error, fetcher.requests) == (False, "fetch_failed", [])


@each_address
def test_an_address_a_probed_server_names_is_not_asked_and_the_probe_stands(url):
    fetcher = signed_in(url)
    result = probed(fetcher)
    assert (result.reachable, result.unauthenticated_status, result.error, result.auth_server_metadata) == (True, 401, None, None)
    assert not any("b.example" in request["url"] or "a.example" in request["url"] for request in fetcher.requests)


@pytest.mark.parametrize("private", [False, True], ids=["", "--probe-private"])
@each_address
def test_a_configured_server_is_skipped_with_the_reason_and_what_to_do_and_the_others_are_probed(tmp_path, monkeypatch, url, private):
    wire = McpWire(monkeypatch)
    report = scan(tmp_path, files=servers(odd=url, city="https://city.example/mcp"), probe_private=private)
    assert {probe.item: (probe.status, probe.skip_reason) for probe in report.probes} == {
        ".mcp.json#city": ("probed", None), ".mcp.json#odd": ("skipped", "refused")}
    assert [(notice.path, notice.message) for notice in report.notices if notice.code == "probe_skipped"] == [
        (".mcp.json#odd", f"not probed (refused: address_names_two_hosts). {ADVICE}")]
    assert {call["host"] for call in wire.calls} == {"city.example"} and report.errors == ()


def test_the_exit_code_is_the_one_of_a_server_whose_address_is_too_long(tmp_path, monkeypatch):
    McpWire(monkeypatch)
    (tmp_path / "odd").mkdir()
    (tmp_path / "long").mkdir()
    odd = scan(tmp_path / "odd", files=servers(only=TWO_HOSTS["a user name"]))
    long = scan(tmp_path / "long", files=servers(only=f"https://{'a' * 300}.example/mcp"))
    assert odd.exit_code() == long.exit_code() == 0
    assert [probe.skip_reason for probe in odd.probes] == [probe.skip_reason for probe in long.probes] == ["refused"]


def test_an_ordinary_address_with_a_backslash_in_its_path_is_probed(tmp_path, monkeypatch):
    wire = McpWire(monkeypatch)
    report = scan(tmp_path, files=servers(only="https://city.example/a\\b"))
    assert [probe.status for probe in report.probes] == ["probed"] and {call["path"] for call in wire.calls} == {"/a\\b"}


def test_pinning_its_tools_says_why_it_did_not(tmp_path, monkeypatch, make_repo, run_cli):
    McpWire(monkeypatch)
    repo = make_repo(tmp_path / "repo", servers(odd=TWO_HOSTS["a user name"]))
    code, _out, err = run_cli(["lock", "--probe", str(repo)])
    assert code == 0 and ".mcp.json#odd: not pinned: the server was not probed (refused)" in err


# --- agents: the settings take no user name in an address, so the backslash stands without one ------------------------------------

AGENTS = ["https://a.example\\b.example/", "https:/\t/a.example\\b.example/card.json", "https://a.example\\"]
CARD_PATH = ".well-known/agent-card.json"


@pytest.mark.parametrize("url", AGENTS)
def test_the_card_of_a_listed_agent_is_not_fetched_and_the_notice_says_why(tmp_path, monkeypatch, url):
    wire = Wire(monkeypatch)
    report = scan(tmp_path, listed=[url])
    [agent] = report.agents
    assert (agent.status, agent.fail_reason, wire.calls) == ("failed", "network", [])
    [notice] = [notice for notice in report.notices if notice.code == "a2a_fetch_failed"]
    assert notice.message == f"the agent's card was not fetched. {ADVICE}"
    assert report.exit_code() == 0 and report.errors == ()


@pytest.mark.parametrize("url", AGENTS)
def test_an_agent_checked_with_another_fetcher_is_not_fetched_either(url):
    class Never(Fetcher):
        def get(self, *_args, **_options):
            raise AssertionError("no request")

    checked = check_agent(Never(), url, rules=RuleSet.baseline(), location_path="settings")
    assert (checked.report.status, checked.report.fail_reason) == ("failed", "network") and ADVICE in checked.notices[0].message


@each_address
def test_a_key_set_there_is_not_fetched(tmp_path, monkeypatch, url):
    header = json.dumps({"alg": "ES256", "kid": "k", "jku": url}).encode()
    protected = base64.urlsafe_b64encode(header).rstrip(b"=").decode()
    card = card_bytes({**clean_card(), "signatures": [{"protected": protected, "signature": SIGNATURE}]})
    listed = "https://agent.example.com/"
    wire = Wire(monkeypatch, {listed + CARD_PATH: (200, JSON, card)})
    report = scan(tmp_path, files={CARD_PATH: card}, listed=[listed])
    assert wire.urls == [listed + CARD_PATH]
    assert [signature.detail for agent in report.agents for signature in agent.result.signatures] == ["network", "network"]


# --- what a document shows -----------------------------------------------------------------------------------------------------

@each_address
def test_the_ai_bom_shows_the_server_without_an_address(tmp_path, make_repo, run_cli, url):
    repo = make_repo(tmp_path / "repo", servers(odd=url, city="https://city.example/mcp"))
    code, out, _err = run_cli(["scan", str(repo), "--format", "cyclonedx"])
    document = json.loads(out)
    assert code == 0 and {service["name"]: service.get("endpoints") for service in document["services"]} == {
        "city": ["https://city.example/mcp"], "odd": None}
