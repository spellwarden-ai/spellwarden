"""1.47.0: MCP servers that answer slowly beside the remote agents of `a2a.agents`, in one run with `--probe`.

The probe phase starts the servers before the agents, and its time is one for all of them. Without a delegation policy and without
the registry gate for agents that stays so: a repository that lists an agent loses no probe of a server to it. In a run whose
agents are judged, slow servers would leave a call that reads as allowed and a card nobody looked at. There the agents, and the key
sets that the repository's own cards name, have workers and connections of their own, and an agent whose card was still not read is a
notice in every output, whether the phase did not reach it or its own fetch failed.

The servers and the agents are scripted, and the phase's clock is one the test moves: no socket is opened and no limit is waited
for."""
from __future__ import annotations

import functools
import json
import threading

import pytest
from a2a_cards import card_bytes, clean_card
from a2a_wire import Wire
from conftest import SCANS_PATH, admit_all, policy_answer
from deadline_clock import Clock
from test_a2a_probe import JSON, RULES, card_routes, signed
from test_a2a_run import WELL_KNOWN
from test_connected_agents import answering, gated
from test_connected_gate import env_of, mcp, serve
from test_delegation_connected import scan as scan_connected
from test_delegation_connected import served
from test_delegation_in_force import every_output
from test_delegation_request import OTHER, scan
from test_delegation_run import BILLING, CONFIG, ES256_KEY, POLICY, on_push, policy_of, settings_of
from test_rules_a2a_delegation import policy_agent

from spellwarden_cli import escape, net, probing
from spellwarden_cli.output import FORMATS
from spellwarden_cli.output.attestation import REMOTE_NOTICES
from spellwarden_cli.report import EVERY_OUTPUT_NOTICES

WAIT = 20.0  # the most real seconds a scripted server waits for the agent's turn, so that a fault fails and does not hang
NOTICE = "a2a_card_not_checked"
CARDS = {**card_routes("billing.example.com", body=card_bytes(clean_card())), **card_routes("other.example.com", body=card_bytes(clean_card()))}
SLOW = {f"slow{n}": {"url": f"https://slow{n}.example.net/mcp"} for n in range(2 * probing.MAX_WORKERS)}
SERVERS = {".mcp.json": mcp(SLOW)}


class SlowServers(Wire):
    """The wire of the agent card tests on which every request to a server takes a minute of the phase's clock. With
    `until_an_agent` that minute starts when an agent's card or a key set was asked for: a phase that keeps those behind the servers
    never gets there, and the wait ends by `WAIT`."""

    def __init__(self, monkeypatch, *, until_an_agent: bool, routes: dict = CARDS) -> None:
        super().__init__(monkeypatch, routes)
        self.clock, self.until_an_agent, self.asked = Clock(1000.0), until_an_agent, threading.Event()
        monkeypatch.setattr(probing, "run_combined", functools.partial(probing.run_combined, clock=self.clock))

    def open(self, host, ip, port, timeout):
        connection = super().open(host, ip, port, timeout)
        send = connection.request

        def request(*args, **given) -> None:
            send(*args, **given)
            if not host.startswith("slow"):
                self.asked.set()
                return
            if self.until_an_agent:
                self.asked.wait(WAIT)
            with self.lock:
                self.clock.now += 60.0

        connection.request = request
        return connection


def states(report: dict) -> dict[str, tuple[str, str | None]]:
    return {entry["item"].partition(":")[2]: (entry["status"], entry["skip_reason"]) for entry in report["agents"]}


def not_checked(report: dict) -> list[tuple[str, str]]:
    return [(entry["path"], entry["message"]) for entry in report["notices"] if entry["code"] == NOTICE]


# --- an agent does not wait behind the servers ---------------------------------------------------------------------------

def test_with_a_policy_slow_servers_leave_no_agent_unchecked(run_cli, make_repo, tmp_path, monkeypatch):
    SlowServers(monkeypatch, until_an_agent=True)
    files = {**SERVERS, CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent())}
    code, report = scan(run_cli, make_repo(tmp_path / "repo", files), on_push(tmp_path), "--probe")
    assert code == 0 and report["errors"] == []
    assert states(report) == {BILLING: ("checked", None)} and report["agents"][0]["delegation"] == "allowed"
    assert not_checked(report) == []
    assert "budget" in {probe["skip_reason"] for probe in report["probes"]}  # the servers did use up the phase's time


def test_with_the_registry_gate_for_agents_they_leave_none_unchecked_either(run_cli, make_repo, tmp_path, api_double, monkeypatch):
    fake, _ = api_double
    SlowServers(monkeypatch, until_an_agent=True)
    repo = make_repo(tmp_path / "repo", {**SERVERS, CONFIG: settings_of(BILLING, policy=None)})
    code, report = gated(fake, run_cli, repo, env_of(), answering(None), "--probe")
    assert code == 0 and states(report) == {BILLING: ("checked", None)} and not_checked(report) == []


@pytest.mark.parametrize("connected", [False, True], ids=["free", "connected without the gate for agents"])
def test_without_a_policy_and_without_the_gate_the_servers_come_first_as_before(run_cli, make_repo, tmp_path, api_double, monkeypatch,
                                                                                connected):
    wire = SlowServers(monkeypatch, until_an_agent=False)
    repo = make_repo(tmp_path / "repo", {**SERVERS, CONFIG: settings_of(BILLING, policy=None)})
    if connected:
        fake, _ = api_double
        serve(fake, admit_all, policy=policy_answer([]))
        fake.script("POST", SCANS_PATH, 201, {"scan_id": "s1"})
        code, report = scan_connected(run_cli, repo, env_of(), "--probe")
    else:
        code, report = scan(run_cli, repo, on_push(tmp_path), "--probe")
    assert code == 0 and states(report) == {BILLING: ("skipped", "budget")}
    assert "billing.example.com" not in {call["host"] for call in wire.calls}
    assert not_checked(report) == []  # nothing here says of the agent more than its own entry did


AGENT = "https://agent.example.com/"  # its card `es256-jku` names a key set on the same host
KEYS = {f"{AGENT}.well-known/jwks.json": (200, JSON, signed("jwks"))}


def signed_card_files(**policy: object) -> dict[str, object]:
    """A repository that builds the agent AGENT, whose card names its key set, beside servers that answer slowly."""
    listed = policy_agent(card_url=AGENT, endpoint="https://agent.example.com/a2a", **policy)
    return {**SERVERS, CONFIG: settings_of(), POLICY: policy_of(listed), WELL_KNOWN: signed("es256-jku")}


@pytest.mark.parametrize(("key", "rules"), [(ES256_KEY, []), ("0" * 43, ["SW-A2A-023"])], ids=["the policy's key", "another key"])
def test_with_a_policy_slow_servers_leave_no_signature_of_the_repositorys_own_card_unjudged(run_cli, make_repo, tmp_path, monkeypatch, key,
                                                                                            rules):
    SlowServers(monkeypatch, until_an_agent=True, routes=KEYS)
    _code, report = scan(run_cli, make_repo(tmp_path / "repo", signed_card_files(signing_key=key)), on_push(tmp_path), "--probe")
    [card] = report["agents"]
    assert (card["status"], card["delegation"]) == ("checked", "governed") and report["errors"] == []
    assert [row["rule_id"] for row in report["findings"] if row["rule_id"].startswith("SW-A2A-02")] == rules
    assert "a2a_keys_unavailable" not in [entry["code"] for entry in report["notices"]]
    assert "budget" in {probe["skip_reason"] for probe in report["probes"]}  # the servers did use up the phase's time


def test_without_a_policy_the_key_set_comes_after_the_servers_as_before(run_cli, make_repo, tmp_path, monkeypatch):
    wire = SlowServers(monkeypatch, until_an_agent=False, routes=KEYS)
    files = {**signed_card_files(), CONFIG: settings_of(policy=None)}
    code, report = scan(run_cli, make_repo(tmp_path / "repo", files), on_push(tmp_path), "--probe")
    assert code == 0 and "agent.example.com" not in {call["host"] for call in wire.calls}
    assert ["(budget)" in entry["message"] for entry in report["notices"] if entry["code"] == "a2a_keys_unavailable"] == [True]


# --- workers and connections of their own -----------------------------------------------------------------------------------

class Task:
    """An agent or a key set task that takes `connections` of the budget it is given."""

    def __init__(self, item: str, connections: int) -> None:
        self.item, self.connections = item, connections

    def run(self, _fetcher_factory, budget):
        return (self.item, all([budget.take() for _ in range(self.connections)]))

    def skipped(self):
        return (self.item, False)


def together(monkeypatch, agents: list[Task], *, apart: bool, keysets: tuple[Task, ...] = ()) -> probing.PhaseResult:
    Wire(monkeypatch)  # each server answers 404 to everything
    targets = [probing.ProbeTarget(f".mcp.json#s{n}", ".mcp.json", 1, f"https://s{n}.example.net/mcp") for n in (2, 0, 1)]
    return probing.run_combined(targets, RULES, agent_tasks=agents, keyset_tasks=keysets, fetcher_factory=net.Fetcher,
                                now_iso="2026-12-24T00:00:00Z", agents_apart=apart)


def test_the_connections_of_the_agents_and_the_key_sets_are_not_the_servers(monkeypatch):
    greedy = [Task(f"a{n}", probing.MAX_AGENT_REQUESTS) for n in range(3)]
    assert (probing.MAX_AGENT_REQUESTS, probing.MAX_REQUESTS) == (200, 300)
    monkeypatch.setattr(probing, "MAX_REQUESTS", 100)
    result = together(monkeypatch, greedy, apart=True)
    assert [report.status for report in result.reports] == ["probed"] * 3
    assert sum(whole for _, whole in result.agents) <= 1  # their own allowance ends all the same
    monkeypatch.setattr(probing, "MAX_REQUESTS", 0)
    result = together(monkeypatch, [Task("a0", 1)], keysets=(Task("k0", 1),), apart=True)
    assert [report.skip_reason for report in result.reports] == ["budget"] * 3
    assert (result.agents, result.keysets) == ([("a0", True)], [("k0", True)])
    result = together(monkeypatch, [Task("a0", 1)], keysets=(Task("k0", 1),), apart=False)
    assert (result.agents, result.keysets) == ([("a0", False)], [("k0", False)])


def test_the_most_agents_and_key_sets_find_a_connection_each_for_every_request_and_its_redirect(monkeypatch):
    agents = [Task(f"a{n}", 8) for n in range(probing.MAX_AGENTS)]
    keysets = tuple(Task(f"k{n}", 2) for n in range(probing.MAX_CARD_KEYSETS))
    result = together(monkeypatch, agents, keysets=keysets, apart=True)
    assert {whole for _, whole in (*result.agents, *result.keysets)} == {True}


@pytest.mark.parametrize("apart", [False, True])
def test_the_results_keep_their_order(monkeypatch, apart):
    names = [f"a{n}" for n in range(probing.MAX_AGENTS + 2)]
    sets = [f"k{n}" for n in range(probing.MAX_CARD_KEYSETS + 2)]
    result = together(monkeypatch, [Task(name, 0) for name in names], keysets=tuple(Task(name, 0) for name in sets), apart=apart)
    assert [report.item for report in result.reports] == [".mcp.json#s0", ".mcp.json#s1", ".mcp.json#s2"]
    assert result.agents == [(name, n < probing.MAX_AGENTS) for n, name in enumerate(names)]
    assert result.keysets == [(name, n < probing.MAX_CARD_KEYSETS) for n, name in enumerate(sets)]


# --- an agent the phase did not reach -----------------------------------------------------------------------------------------

def stands_in_every_output(texts: dict[str, str], code: str, item: str, message: str) -> None:
    """The notice `code` stands in each format that is a report, with the item it is about."""
    for name, escaped in (("text", escape.terminal), ("markdown", escape.markdown), ("html", escape.html)):
        assert escaped(message) in texts[name] and item in texts[name], name
    placed = f"{item}: {message}"
    (run,) = json.loads(texts["sarif"])["runs"]
    assert (code, placed) in [(entry["descriptor"]["id"], entry["message"]["text"])
                              for invocation in run.get("invocations", ()) for entry in invocation["toolExecutionNotifications"]]
    assert placed in [line for issue in json.loads(texts["gitlab-codequality"])[:1] for line in issue["description"].split("\n")]
    assert (f"spellwarden:{code}", placed) in [(entry["name"], entry["value"])
                                               for entry in json.loads(texts["cyclonedx"])["metadata"]["properties"]]


def said_in_every_output(texts: dict[str, str], address: str, why: str) -> None:
    """The notice names the agent and says that its card was not checked and `why`, in each format that is a report."""
    [message] = [text for path, text in not_checked(json.loads(texts["json"])) if path == f"a2a-agent:{address}"]
    assert message.startswith("the agent's card was not checked, because ") and why in message
    stands_in_every_output(texts, NOTICE, f"a2a-agent:{address}", message)


JUDGES = ("the repository's policy", "the organisation's policy", "the registry gate")


def judged_run(run_cli, make_repo, tmp_path, fake, judged_by: str) -> tuple[int, dict[str, str]]:
    """One scan with `--probe`, in every format, of a repository that calls two agents, both allowed by what judges them."""
    own = judged_by == JUDGES[0]
    env = on_push(tmp_path) if own else env_of()
    allowed = (policy_agent(), policy_agent("other"))
    files = {CONFIG: settings_of(BILLING, OTHER, policy=POLICY if own else None), POLICY: policy_of(*allowed)}
    if not own:
        gate = judged_by == JUDGES[2]
        serve(fake, answering(None, None) if gate else admit_all, policy=policy_answer([], gate={"agents": True}) if gate else served(*allowed))
        fake.script("POST", SCANS_PATH, 201, {"scan_id": "s1"})
    code, texts = every_output(run_cli, make_repo(tmp_path / "repo", files), env, tmp_path / "out", "--probe")
    assert set(FORMATS) >= set(texts)
    return code, texts


@pytest.mark.parametrize("judged_by", JUDGES)
def test_an_agent_the_phase_did_not_reach_is_said_in_every_output(run_cli, make_repo, tmp_path, api_double, monkeypatch, judged_by):
    """The agents themselves used up the time here: nothing but a notice can say it, since the call reads as allowed."""
    Wire(monkeypatch, CARDS)
    monkeypatch.setattr(probing, "BUDGET_SECONDS", 0.0)
    code, texts = judged_run(run_cli, make_repo, tmp_path, api_double[0], judged_by)
    assert code == 0
    assert states(json.loads(texts["json"])) == {BILLING: ("skipped", "budget"), OTHER: ("skipped", "budget")}
    for address in (BILLING, OTHER):
        said_in_every_output(texts, address, "the probe phase ran out of time")


# --- an agent whose own fetch failed ------------------------------------------------------------------------------------------

class LateAnswers(Wire):
    """The wire on which a request to an address that holds `late` is answered only after the fetcher's deadline: that fetcher's
    clock moves a minute, and the connection ends as one whose socket was shut. Each fetcher has a clock of its own, so an agent
    that answers late takes no time from another one."""

    def __init__(self, monkeypatch, routes: dict, late: str) -> None:
        super().__init__(monkeypatch, routes)
        self.late = late
        fetcher = net.Fetcher

        def with_a_clock(**given):
            clock = Clock(1000.0)
            return fetcher(**given, clock=clock, opener=functools.partial(self.open_late, clock))

        monkeypatch.setattr(net, "Fetcher", with_a_clock)

    def open_late(self, clock: Clock, host, ip, port, timeout):
        connection = self.open(host, ip, port, timeout)
        send = connection.request

        def request(method, path, *args, **given) -> None:
            send(method, path, *args, **given)
            if self.late in f"{host}{path}":
                clock.now += 60.0
                raise TimeoutError

        connection.request = request
        return connection


def failures(report: dict) -> dict[str, tuple[str, str | None]]:
    return {entry["item"].partition(":")[2]: (entry["status"], entry["fail_reason"]) for entry in report["agents"]}


@pytest.mark.parametrize("judged_by", JUDGES)
def test_an_agent_that_answers_too_late_is_said_in_every_output(run_cli, make_repo, tmp_path, api_double, monkeypatch, judged_by):
    """The phase had time left and the agent's server did not use it: the card is as unread as one the phase did not reach."""
    LateAnswers(monkeypatch, CARDS, "other.example.com")
    code, texts = judged_run(run_cli, make_repo, tmp_path, api_double[0], judged_by)
    report = json.loads(texts["json"])
    assert code == 0 and failures(report) == {BILLING: ("checked", None), OTHER: ("failed", "timeout")}
    assert [path for path, _message in not_checked(report)] == [f"a2a-agent:{OTHER}"]  # the other one was read
    said_in_every_output(texts, OTHER, "its server did not answer in time")


@pytest.mark.parametrize(("answer", "words"), [
    ((500, {}, b""), "(http_status 500)"), ((200, {}, b"{nope"), "(not_json)"), ((302, {"location": "http://other.example.com/"}, b""), "(not_https)"),
], ids=["an error", "no card", "a redirect the fetcher refuses"])
def test_an_agent_whose_address_gives_no_card_is_said_in_every_output_too(run_cli, make_repo, tmp_path, api_double, monkeypatch, answer,
                                                                         words):
    """Whatever kept the card from being read, the rules about it did not run and the call reads as allowed."""
    Wire(monkeypatch, {**CARDS, f"{OTHER}.well-known/agent-card.json": answer})
    code, texts = judged_run(run_cli, make_repo, tmp_path, api_double[0], JUDGES[0])
    assert code == 0 and [path for path, _message in not_checked(json.loads(texts["json"]))] == [f"a2a-agent:{OTHER}"]
    said_in_every_output(texts, OTHER, f"no card could be read from its address {words}")


@pytest.mark.parametrize(("card", "options", "item", "code"), [
    (None, ("--probe",), f"a2a-agent:{AGENT}", "a2a_keys_unavailable"),
    (WELL_KNOWN, ("--probe",), f"a2a-card:{WELL_KNOWN}", "a2a_keys_unavailable"),
    (WELL_KNOWN, (), f"a2a-card:{WELL_KNOWN}", "a2a_signature_unverified"),
], ids=["an agent's keys come too late", "the repository's own come too late", "no keys asked for"])
def test_a_signature_the_policy_could_not_judge_is_said_in_every_output(run_cli, make_repo, tmp_path, monkeypatch, card, options, item,
                                                                        code):
    """The card was read and its key set was not, so whether the key the policy names signed the card is not known."""
    LateAnswers(monkeypatch, card_routes(body=signed("es256-jku")), "jwks.json")
    listed = policy_agent(card_url=AGENT, endpoint="https://agent.example.com/a2a", signing_key=ES256_KEY)
    calls = (AGENT,) if card is None else ()
    files = {CONFIG: settings_of(*calls), POLICY: policy_of(listed), **({card: signed("es256-jku")} if card else {})}
    repo = make_repo(tmp_path / "repo", files)
    exit_code, texts = every_output(run_cli, repo, on_push(tmp_path), tmp_path / "out", *options)
    report = json.loads(texts["json"])
    assert exit_code == 0 and report["findings"] == [] and [entry["delegation"] for entry in report["agents"]] == ["not_judged"]
    [message] = [entry["message"] for entry in report["notices"] if (entry["code"], entry["path"]) == (code, item)]
    stands_in_every_output(texts, code, item, message)
    [issue] = json.loads(texts["gitlab-codequality"])
    assert issue["check_name"] == "spellwarden-delegation"
    # without a policy nothing depended on the signature, and these reports are what they were
    (repo / CONFIG).write_text(settings_of(*calls, policy=None), encoding="utf-8")
    _code, texts = every_output(run_cli, repo, on_push(tmp_path), tmp_path / "out", *options)
    assert code in [entry["code"] for entry in json.loads(texts["json"])["notices"]]
    assert "invocations" not in json.loads(texts["sarif"])["runs"][0] and json.loads(texts["gitlab-codequality"]) == []
    assert "spellwarden:a2a_" not in texts["cyclonedx"]


def test_an_agent_that_was_not_asked_for_has_words_of_its_own(run_cli, make_repo, tmp_path):
    files = {CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent())}
    _code, report = scan(run_cli, make_repo(tmp_path / "repo", files), on_push(tmp_path))
    assert states(report) == {BILLING: ("skipped", "probe_off")} and not_checked(report) == []


def test_where_nothing_judges_the_agents_a_failed_fetch_is_the_notice_it_was(run_cli, make_repo, tmp_path, monkeypatch):
    LateAnswers(monkeypatch, CARDS, "billing.example.com")
    repo = make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING, policy=None)})
    code, texts = every_output(run_cli, repo, on_push(tmp_path), tmp_path / "out", "--probe")
    report = json.loads(texts["json"])
    assert code == 0 and failures(report) == {BILLING: ("failed", "timeout")}
    assert [entry["code"] for entry in report["notices"]] == ["a2a_fetch_failed"]
    assert "invocations" not in json.loads(texts["sarif"])["runs"][0] and json.loads(texts["gitlab-codequality"]) == []
    assert "spellwarden:a2a_" not in texts["cyclonedx"]


def test_the_notice_is_a_limit_of_the_other_party_in_a_statement():
    assert NOTICE in EVERY_OUTPUT_NOTICES and NOTICE in REMOTE_NOTICES
