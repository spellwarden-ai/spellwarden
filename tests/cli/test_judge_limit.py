"""How long `spellwarden scan --probe` judges what one MCP server sent. The probe phase judges one server at a time, each for
`probing.JUDGE_SECONDS` or for what `--time-limit` leaves, and says with the notice `probe_not_judged` when that was not enough. A
server decides how much it sends, so the notice never fails a scan, and one slow server takes nothing from the time of the next.
The servers are scripted: no socket is opened, and no test here waits for a limit to pass."""
from __future__ import annotations

import dataclasses
import json
import threading
from collections.abc import Callable

import pytest
from deadline_clock import Clock, stop_judging
from fake_net import FakeFetcher
from homes import isolate
from test_probing import OPEN_SERVER, Server, targets_of
from test_schema_notices import CONFIG, ENDPOINT, EVIL, ITEM, NOW, RULES, discover, rpc, scan, server, tool, wire  # noqa: F401 -- wire is a fixture

from spellwarden_scan import Deadline, NotJudged, OrgRuleBudget, ProbeResult, RuleSet, evaluate_probe
from spellwarden_cli import a2a_probe, connected, main, probing, run, settings
from spellwarden_cli import probe as prober
from spellwarden_cli.agents import Trust
from spellwarden_cli.report import Notice, ProbeReport

WAIT = 30.0  # the most real seconds a thread of a test waits for another, so that a fault fails and does not hang
TARGET = probing.ProbeTarget(ITEM, ".mcp.json", 3, ENDPOINT)
WHOLE = evaluate_probe(ProbeResult(), RULES)
SERVERS_LIMIT = "the 30 seconds for judging one server passed before this server was judged in full"
SCANS_LIMIT = "the scan's --time-limit passed before this server was judged in full"
KEPT = "The findings until then are kept"


def phase(targets: list[probing.ProbeTarget], factory: Callable, **given) -> tuple[list[ProbeReport], list, list[Notice]]:
    notices: list[Notice] = []
    result = probing.run_combined(targets, given.pop("rules", RULES), fetcher_factory=factory, now_iso=NOW, notices=notices, **given)
    return result.reports, [row.finding for row in result.findings], notices


def left(seconds: float, reading: float = 5.0) -> Deadline:
    """The deadline of a scan that has `seconds` left. Its clock stands at `reading`, which is not where the phase's stands."""
    return Deadline(reading + seconds, Clock(reading))


def judged_in_part(limit: str = "server", rules: tuple[str, ...] = ("SW-MCP-011",), **counts: int) -> ProbeReport:
    return ProbeReport(ITEM, "probed", None, dataclasses.replace(WHOLE, not_judged=NotJudged(rules, **counts)), judge_limit=limit)


def message_of(report: ProbeReport) -> str:
    (notice,) = probing.judging_notices(report)
    assert (notice.code, notice.path) == ("probe_not_judged", ITEM)
    return notice.message


def said(notices: list[Notice]) -> list[tuple[str, str]]:
    """The code and the first sentence of each notice."""
    return [(notice.code, notice.message.split(". ")[0]) for notice in notices]


class Lock:
    """The phase's lock for judging, which writes down when it is taken and given back, and says when somebody has to wait for it."""

    def __init__(self, lock, log: list) -> None:
        self.lock, self.log, self.awaited = lock, log, threading.Event()

    def __enter__(self) -> None:
        if not self.lock.acquire(blocking=False):
            self.awaited.set()
            assert self.lock.acquire(timeout=WAIT)
        self.log.append("lock")

    def __exit__(self, *_exc) -> None:
        self.log.append("free")
        self.lock.release()


@pytest.fixture
def locks(monkeypatch) -> list[Lock]:
    """The `Lock` of each phase started from now on; they all write into the first one's `log`."""
    made: list[Lock] = []

    class Budget(probing._Budget):
        def __init__(self, *args, **given) -> None:
            super().__init__(*args, **given)
            self.judging = Lock(self.judging, made[0].log if made else [])
            made.append(self.judging)

    monkeypatch.setattr(probing, "_Budget", Budget)
    return made


# --- the seconds of a server ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("rest, expected", [
    (100.0, (30.0, "server")), (30.0, (30.0, "server")), (29.5, (29.5, "scan")), (2.0, (2.0, "scan")), (0.5, (2.0, "scan")),
    (0.0, (2.0, "scan")), (-50.0, (2.0, "scan")),
])
def test_the_seconds_of_a_server(rest, expected):
    assert (probing.JUDGE_SECONDS, probing.JUDGE_LEAST_SECONDS, probing.BUDGET_SECONDS) == (30.0, 2.0, 120.0)
    assert probing.judge_seconds(None) == (30.0, "server")
    assert probing.judge_seconds(left(rest)) == expected


def test_a_changed_limit_holds_at_once(monkeypatch):
    monkeypatch.setattr(probing, "JUDGE_SECONDS", 45.0)
    monkeypatch.setattr(probing, "JUDGE_LEAST_SECONDS", 7.0)
    assert probing.judge_seconds(None) == probing.judge_seconds(left(50.0)) == (45.0, "server")
    assert probing.judge_seconds(left(40.0)) == (40.0, "scan") and probing.judge_seconds(left(1.0)) == (7.0, "scan")


def test_a_rest_that_is_no_number_gives_the_least_time():
    infinite = float("inf")
    assert probing.judge_seconds(Deadline(infinite, Clock(infinite))) == (2.0, "scan")  # inf - inf; `Deadline.after` refuses nan


@pytest.mark.parametrize("deadline, seconds, limit, words", [
    (None, 30.0, "server", SERVERS_LIMIT), (left(100.0), 30.0, "server", SERVERS_LIMIT), (left(12.0), 12.0, "scan", SCANS_LIMIT),
    (left(-3.0), 2.0, "scan", SCANS_LIMIT),
], ids=["no-limit", "more-left", "less-left", "passed"])
def test_the_phase_gives_the_engine_those_seconds(monkeypatch, deadline, seconds, limit, words):
    clock, given = Clock(1000.0), []

    def judge(probe, rules, *, deadline):
        given.append((deadline.at - clock.now, deadline.clock))
        clock.now = deadline.at  # the time is up at the first reading
        return evaluate_probe(probe, rules, deadline=deadline)

    monkeypatch.setattr(probing, "evaluate_probe", judge)
    (report,), _, notices = phase([TARGET], lambda: server([tool("a")]), clock=clock, deadline=deadline)
    assert given == [(seconds, clock)]
    assert report.result.not_judged is not None and report.judge_limit == limit
    assert said(notices) == [("probe_not_judged", words)]


def test_the_scan_gives_the_phase_its_limit(monkeypatch, wire, make_repo, run_cli, tmp_path):  # noqa: F811
    monkeypatch.setattr(run, "CLOCK", Clock(700.0))
    seen: list[Deadline | None] = []
    combined = probing.run_combined
    monkeypatch.setattr(probing, "run_combined", lambda *args, **given: seen.append(given["deadline"]) or combined(*args, **given))
    repo = make_repo(tmp_path / "repo", CONFIG)
    wire["tools/list"] = rpc({"tools": [tool("a")]}, 2)
    scan(run_cli, repo)
    scan(run_cli, repo, "--time-limit", "12")
    assert seen == [None, Deadline(712.0, run.CLOCK)]


# --- one server at a time ---------------------------------------------------------------------------------------------------

def test_one_server_is_judged_at_a_time(monkeypatch, locks):
    """The second server is contacted, and answers, while the first one is judged. It then waits longer than the time for one server and
    still has all of its own."""
    clock, began, judged = Clock(), threading.Event(), []
    first, second = targets_of(2)
    ask = prober.probe

    def probe(fetcher, url, **given):
        if url == second.url:
            assert began.wait(WAIT)
        return ask(fetcher, url, **given)

    def judge(probe, rules, *, deadline):
        locks[0].log.append(probe.endpoint)
        judged.append((probe.endpoint, deadline.at - 30.0))
        if probe.endpoint == first.url:
            began.set()
            assert locks[0].awaited.wait(WAIT)
            clock.now = 45.0
        return evaluate_probe(probe, rules, deadline=deadline)

    monkeypatch.setattr(prober, "probe", probe)
    monkeypatch.setattr(probing, "evaluate_probe", judge)
    reports, _, notices = phase([first, second], Server(OPEN_SERVER).factory(), clock=clock)
    assert locks[0].log == ["lock", first.url, "free", "lock", second.url, "free"]
    assert judged == [(first.url, 0.0), (second.url, 45.0)]
    assert [report.judge_limit for report in reports] == ["server", None]
    assert [notice.path for notice in notices] == [first.item]


def test_what_is_done_while_the_lock_is_held(monkeypatch, locks):
    """The scan's clock is read when the turn of the server has come, not when its answers are there: it may have waited for others. The
    listing is taken there too."""
    def noted(name: str, call: Callable) -> Callable:
        def wrapped(*args, **given):
            locks[0].log.append(name)
            return call(*args, **given)
        return wrapped

    monkeypatch.setattr(prober, "probe", noted("probe", prober.probe))
    monkeypatch.setattr(probing, "evaluate_probe", noted("judge", evaluate_probe))
    monkeypatch.setattr(probing.toolhash, "listing_of", noted("listing", probing.toolhash.listing_of))
    scans = Deadline(12.0, noted("scan's clock", Clock()))
    phase([TARGET], lambda: server([tool("a")]), deadline=scans, org_budget=noted("budget", lambda: OrgRuleBudget(10.0, Clock())))
    assert locks[0].log == ["probe", "lock", "scan's clock", "budget", "judge", "listing", "free"]


def test_the_organisations_budget_is_made_when_the_judging_starts(monkeypatch, locks):
    clock = Clock()
    made: list[OrgRuleBudget] = []

    def org_budget() -> OrgRuleBudget:
        locks[0].log.append("budget")
        made.append(OrgRuleBudget(10.0, clock))
        return made[-1]

    def judge(probe, rules, *, deadline, org_rule_budget):
        locks[0].log.append(org_rule_budget)
        return evaluate_probe(probe, rules, deadline=deadline, org_rule_budget=org_rule_budget)

    monkeypatch.setattr(probing, "evaluate_probe", judge)
    phase(targets_of(3), Server(OPEN_SERVER).factory(), clock=clock, org_budget=org_budget)
    assert len(made) == 3
    assert locks[0].log == [step for budget in made for step in ("lock", "budget", budget, "free")]


@pytest.mark.parametrize("place", ["a rule", "the listing", "the organisation's budget", "the scan's clock"])
def test_the_lock_is_free_after_a_rule_raised(monkeypatch, place):
    budget, rules, given, held = probing._Budget(Clock(), seconds=120.0, requests=300), RULES, {}, []

    def failing(*_args, **_given):
        held.append(budget.judging.locked())
        raise ValueError("a fault")

    if place == "a rule":
        rules = RuleSet(dataclasses.replace(rule, detect=failing) if rule.id == "SW-MCP-013" else rule for rule in RULES)
    elif place == "the listing":
        monkeypatch.setattr(probing.toolhash, "listing_of", failing)
    elif place == "the organisation's budget":
        given = {"org_budget": failing}
    else:
        given = {"deadline": Deadline(12.0, failing)}
    with pytest.raises(ValueError, match="a fault"):
        probing._probe_one(TARGET, rules, budget, lambda: server([tool("a")]), NOW, **given)
    assert (held, budget.judging.locked()) == ([True], False)


def test_a_server_answered_in_time_is_judged_after_the_phase_ended(monkeypatch):
    monkeypatch.setattr(probing, "MAX_WORKERS", 1)  # with more, the second server connects too and moves the clock they share
    clock, ends = [0.0], []

    def judge(probe, rules, *, deadline):
        ends.append((clock[0], deadline.at))
        return evaluate_probe(probe, rules, deadline=deadline)

    monkeypatch.setattr(probing, "evaluate_probe", judge)
    targets = targets_of(2)
    scripted = Server(OPEN_SERVER, clock=clock, step=61.0)  # two connections for a server: its last answer is there at 122 s
    reports, findings, notices = phase(targets, scripted.factory(), clock=lambda: clock[0])
    assert ends == [(122.0, 152.0)]
    assert [(report.status, report.skip_reason) for report in reports] == [("probed", None), ("skipped", "budget")]
    assert reports[0].result.not_judged is None and "SW-MCP-001" in {finding.rule_id for finding in findings}
    assert said(notices) == [("probe_skipped", "not probed (budget)")]


def test_only_a_server_that_is_judged_waits_for_the_lock(locks):
    """A server that is skipped, an agent's card and a key set are done while the lock is held by somebody else."""
    never = probing.ProbeTarget(".mcp.json#intranet", ".mcp.json", 3, "https://10.0.0.1/mcp")
    spent = probing._Budget(Clock(), seconds=0.0, requests=300)
    assert not spent.take()
    assert probing._probe_one(TARGET, RULES, spent, lambda: server([]), NOW)[0].skip_reason == "budget"
    agent = a2a_probe.AgentTask("https://agent.example/.well-known/agent-card.json", RULES, Trust(), ".spellwarden/config.yml")
    keys = a2a_probe.KeysetTask("https://keys.example/jwks.json")
    result = probing.run_combined([never], RULES, agent_tasks=[agent], keyset_tasks=[keys], fetcher_factory=Server().factory(), now_iso=NOW)
    assert (result.reports[0].skip_reason, result.agents[0].report.fail_reason, result.keysets[0].fetch.reason) == ("refused", "http_status", "http_status")
    assert len(locks) == 2 and locks[0].log == []


# --- what a stop leaves alone ------------------------------------------------------------------------------------------------

def test_a_stop_never_touches_the_listing(monkeypatch, wire, make_repo, run_cli, tmp_path):  # noqa: F811
    """What `lock --probe` pins and `--locked` compares is what the server listed, whatever of it was judged."""
    repo, lock = make_repo(tmp_path / "repo", CONFIG), tmp_path / "repo" / ".spellwarden" / "lock.json"
    tools = [tool("a", None, EVIL), tool("b", {"type": "object"})]
    wire["tools/list"] = rpc({"tools": tools}, 2)
    (whole,), _, _ = phase([TARGET], lambda: server(tools))
    pinned = run_cli(["lock", "--probe", str(repo)]), lock.read_bytes()
    assert pinned[0][0] == 0 and b"mcp-tools" in pinned[1]
    lock.unlink()

    stop_judging(monkeypatch, probing)
    (stopped,), _, notices = phase([TARGET], lambda: server(tools))
    assert [notice.code for notice in notices] == ["probe_not_judged"]
    assert (stopped.listing, stopped.tools) == (whole.listing, whole.tools) and whole.listing is not None
    assert (run_cli(["lock", "--probe", str(repo)]), lock.read_bytes()) == pinned
    assert scan(run_cli, repo, "--locked")[1]["lock"]["status"] == "ok"
    wire["tools/list"] = rpc({"tools": [tools[0], tool("b", {"type": "object"}, "Runs another query.")]}, 2)
    code, report = scan(run_cli, repo, "--locked")
    assert code == 3 and report["lock"]["changed"] == [{"kind": "mcp-tools", "path": ITEM}]
    assert "probe_not_judged" in {notice["code"] for notice in report["notices"]}


def test_a_limit_that_has_passed_stops_no_connection(wire, make_repo, run_cli, tmp_path):  # noqa: F811
    """A server decides how long it takes to answer, so one that answers late must not have its texts left unread."""
    repo = make_repo(tmp_path / "repo", CONFIG)
    wire["tools/list"] = rpc({"tools": [tool("a", None, EVIL)]}, 2)
    code, report = scan(run_cli, repo, "--time-limit", "0.000001")
    assert [(probe["status"], probe["transport"]) for probe in report["probes"]] == [("probed", "streamable-http")]
    assert code == 1 and "SW-MCP-011" in {finding["rule_id"] for finding in report["findings"]}
    assert "probe_not_judged" not in {notice["code"] for notice in report["notices"]} and report["errors"] == []


def test_the_limit_of_the_scan_is_the_one_that_is_named(monkeypatch, wire, make_repo, run_cli, tmp_path):  # noqa: F811
    """The same scan without the least time: nothing that needs time is judged, and the transport and the authentication still are."""
    monkeypatch.setattr(probing, "JUDGE_LEAST_SECONDS", 0.0)
    repo = make_repo(tmp_path / "repo", CONFIG)
    wire["tools/list"] = rpc({"tools": [tool("a", None, EVIL)]}, 2)
    code, report = scan(run_cli, repo, "--time-limit", "0.000001")
    assert code == 0 and "SW-MCP-001" in {finding["rule_id"] for finding in report["findings"]}
    assert [notice["message"].split(". ")[0] for notice in report["notices"] if notice["code"] == "probe_not_judged"] == [SCANS_LIMIT]


def test_a_scan_of_the_users_home_and_the_lock_have_the_limit_of_a_server_too(monkeypatch, wire, make_repo, run_cli, tmp_path):  # noqa: F811
    monkeypatch.setattr(probing, "JUDGE_SECONDS", 0.0)
    wire["tools/list"] = rpc({"tools": [tool("a", None, EVIL)]}, 2)
    home = tmp_path / "home"
    home.mkdir()
    (home / ".claude.json").write_text(CONFIG[".mcp.json"], encoding="utf-8")
    code, out, err = run_cli(["scan", "--user", "--probe", "--format", "json", "--no-telemetry"], env=isolate(monkeypatch, home))
    assert code == 0, (err, json.loads(out)["errors"])
    messages = [notice["message"] for notice in json.loads(out)["notices"] if notice["code"] == "probe_not_judged"]
    assert [message.split(". ")[0] for message in messages] == [SERVERS_LIMIT.replace("30", "0")]
    code, out, err = run_cli(["lock", "--probe", str(make_repo(tmp_path / "repo", CONFIG))])
    assert code == 0 and "judg" not in out + err


# --- the words --------------------------------------------------------------------------------------------------------------

def test_the_whole_message():
    counts = {"tools": 112, "prompts": 200, "resources": 200, "resource_templates": 200, "instructions": 1}
    assert message_of(judged_in_part(**counts)) == (
        "the 30 seconds for judging one server passed before this server was judged in full. Not finished: SW-MCP-011. Not read to the "
        "end: 112 tools, 200 prompts, 200 resources, 200 resource templates, 1 instruction text. The findings until then are kept")
    assert message_of(judged_in_part("scan", **counts)) == (
        "the scan's --time-limit passed before this server was judged in full. Not finished: SW-MCP-011. Not read to the "
        "end: 112 tools, 200 prompts, 200 resources, 200 resource templates, 1 instruction text. The findings until then are kept")


@pytest.mark.parametrize("rules, counts, middle", [
    (1, {}, ["Not finished: SW-MCP-011"]),
    (3, {}, ["Not finished: SW-MCP-011, SW-MCP-012, SW-MCP-013"]),
    (4, {}, ["Not finished: SW-MCP-011, SW-MCP-012, SW-MCP-013 and 1 more rule"]),
    (5, {}, ["Not finished: SW-MCP-011, SW-MCP-012, SW-MCP-013 and 2 more rules"]),
    (1, {"tools": 1}, ["Not finished: SW-MCP-011", "Not read to the end: 1 tool"]),
    (1, {"tools": 2}, ["Not finished: SW-MCP-011", "Not read to the end: 2 tools"]),
    (1, {"prompts": 1}, ["Not finished: SW-MCP-011", "Not read to the end: 1 prompt"]),
    (1, {"prompts": 2}, ["Not finished: SW-MCP-011", "Not read to the end: 2 prompts"]),
    (1, {"resources": 1}, ["Not finished: SW-MCP-011", "Not read to the end: 1 resource"]),
    (1, {"resources": 2}, ["Not finished: SW-MCP-011", "Not read to the end: 2 resources"]),
    (1, {"resource_templates": 1}, ["Not finished: SW-MCP-011", "Not read to the end: 1 resource template"]),
    (1, {"resource_templates": 2}, ["Not finished: SW-MCP-011", "Not read to the end: 2 resource templates"]),
    (1, {"instructions": 1}, ["Not finished: SW-MCP-011", "Not read to the end: 1 instruction text"]),
    (1, {"instructions": 3}, ["Not finished: SW-MCP-011", "Not read to the end: 3 instruction texts"]),
    (1, {"instructions": 1, "tools": 5, "resources": 1}, ["Not finished: SW-MCP-011", "Not read to the end: 5 tools, 1 resource, 1 instruction text"]),
])
@pytest.mark.parametrize("limit, opening", [("server", SERVERS_LIMIT), ("scan", SCANS_LIMIT)])
def test_the_words(rules, counts, middle, limit, opening):
    ids = tuple(f"SW-MCP-{number:03}" for number in range(11, 11 + rules))
    assert message_of(judged_in_part(limit, ids, **counts)) == ". ".join([opening, *middle, KEPT])


@pytest.mark.parametrize("limit, length", [("server", 296), ("scan", 282)])
def test_the_longest_message_is_sent_whole(limit, length):
    """Three ids of ten characters, the longest an id can be, and 1009 more: the scanner's rules and every one an organisation can
    have. The probe keeps at most 400 entries of a list; it sets no bound on the number of instruction texts."""
    rules = tuple(f"SW-MCP-{number:03}" for number in range(1, 14)) + tuple(f"SW-ORG-{number:03}" for number in range(1, 1000))
    message = message_of(judged_in_part(limit, rules, tools=400, prompts=400, resources=400, resource_templates=400, instructions=123456))
    assert " and 1009 more rules. " in message and message.endswith(f"123456 instruction texts. {KEPT}")
    assert len(message) == length <= connected.MESSAGE_MAX


def test_the_number_in_the_words_is_the_limit(monkeypatch):
    monkeypatch.setattr(probing, "JUDGE_SECONDS", 45.0)
    assert message_of(judged_in_part()).startswith("the 45 seconds for judging one server passed before ")


@pytest.mark.parametrize("reason", ["budget", "limit", "refused", "fork", "unresolved"])
def test_a_skipped_server_says_nothing(reason):
    assert probing.judging_notices(ProbeReport(ITEM, "skipped", reason, None)) == []


@pytest.mark.parametrize("deadline", [None, left(12.0), left(-3.0)], ids=["no-limit", "less-left", "passed"])
def test_a_server_judged_in_full_says_nothing(deadline):
    (report,), findings, notices = phase([TARGET], lambda: server([tool("a", None, EVIL)]), deadline=deadline)
    assert "SW-MCP-011" in {finding.rule_id for finding in findings}
    assert (notices, probing.judging_notices(report), report.judge_limit, report.result.not_judged) == ([], [], None, None)
    assert not {"judge_limit", "not_judged"} & set(report.to_dict())


def test_the_limit_that_stopped_it_is_no_part_of_the_reports_entry():
    report = judged_in_part("scan", tools=1)
    assert report == dataclasses.replace(report, judge_limit=None) and "judge_limit" not in report.to_dict()


# --- the notice in a run ------------------------------------------------------------------------------------------------------

def fetcher_of(*lists: tuple[str, bytes, dict[str, bytes]]) -> FakeFetcher:
    """A fetcher that knows several servers, each its address, its answer to `server/discover` and its answers to the lists."""
    fetcher = FakeFetcher()
    for url, opening, answers in lists:
        fetcher.add("POST", url, headers={"Content-Type": "application/json"}, body=opening)
        for method, body in answers.items():
            fetcher.add("POST", f"{url}#{method}", headers={"Content-Type": "application/json"}, body=body)
    return fetcher


def test_the_notice_holds_no_word_of_the_server(monkeypatch):
    word = "zanzibar"
    url = f"https://{word}.example/{word}"
    opening = rpc({"supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "instructions": f"{word}. {EVIL}",
                   "serverInfo": {"name": word, "version": word}}, 1)
    text = {"name": word, "title": word, "description": f"{word}. {EVIL}"}
    answers = {"tools/list": rpc({"tools": [tool(word, {"type": "object", "properties": {word: {"type": "string", "description": word}}}, word)]}, 2),
               "prompts/list": rpc({"prompts": [text]}, 3), "resources/list": rpc({"resources": [{**text, "uri": f"file:///{word}"}]}, 4),
               "resources/templates/list": rpc({"resourceTemplates": [{**text, "uriTemplate": f"file:///{word}/{{id}}"}]}, 5)}
    stop_judging(monkeypatch, probing)
    (report,), _, notices = phase([probing.ProbeTarget(ITEM, ".mcp.json", 3, url)], lambda: fetcher_of((url, opening, answers)))
    (notice,) = [notice for notice in notices if notice.code == "probe_not_judged"]
    assert "Not read to the end: 1 tool, 1 prompt, 1 resource, 1 resource template, 1 instruction text. " in notice.message
    assert notice.path == ITEM and word not in notice.message + json.dumps(report.result.to_dict()["not_judged"])


def test_two_servers_and_two_reasons(monkeypatch):
    first, second = targets_of(2)
    tools = {"tools/list": rpc({"tools": [tool("a")]}, 2)}
    many = {**tools, "prompts/list": rpc({"prompts": [{"name": f"p{n}", "description": f"Case {n}."} for n in range(prober.MAX_LISTED + 1)]}, 3)}
    stop_judging(monkeypatch, probing)
    reports, _, notices = phase([first, second], lambda: fetcher_of((first.url, discover(prompts={}), many), (second.url, discover(), tools)))
    assert [report.judge_limit for report in reports] == ["server", "server"]
    assert [(notice.path, notice.code) for notice in notices] == [
        (first.item, "probe_list_incomplete"), (first.item, "probe_not_judged"), (second.item, "probe_not_judged")]
    assert "200 prompts" in notices[1].message and "prompt" not in notices[2].message


def test_the_exit_code_does_not_depend_on_the_notice(monkeypatch, wire, make_repo, run_cli, tmp_path):  # noqa: F811
    """Wherever the judging stops, the exit code is the one of the findings made until then, and nothing is an error."""
    repo = make_repo(tmp_path / "repo", CONFIG)
    wire["tools/list"] = rpc({"tools": [tool("a", None, EVIL), tool("b")]}, 2)
    seen = set()
    for reads in range(200):
        stop_judging(monkeypatch, probing, reads)
        code, report = scan(run_cli, repo)
        found = "SW-MCP-011" in {finding["rule_id"] for finding in report["findings"] if finding["severity"] == "high"}
        stopped = "probe_not_judged" in {notice["code"] for notice in report["notices"]}
        assert code == (1 if found else 0) and report["errors"] == []
        seen.add((stopped, code))
        if not stopped:
            break
    assert seen == {(True, 0), (True, 1), (False, 1)}


# --- where it is said, and what there is none of ---------------------------------------------------------------------------------

def test_the_module_says_how_a_server_is_judged():
    said_there = " ".join((probing.__doc__ or "").split())
    for words in ("one server at a time", "`JUDGE_SECONDS`", "`JUDGE_LEAST_SECONDS`", "`--time-limit`", "`probe_not_judged`", "listing"):
        assert words in said_there, words


def test_there_is_no_option_for_it():
    (commands,) = [action.choices for action in main.build_parser()._actions if isinstance(action.choices, dict)]
    options = {option for name in ("scan", "lock") for action in commands[name]._actions for option in action.option_strings}
    assert {"--probe", "--time-limit"} <= options and not [option for option in options if "judg" in option]
    keys = {*settings._KEYS, *settings._A2A_KEYS, *settings._CONNECTED_KEYS, *(field.name for field in dataclasses.fields(settings.Settings))}
    assert "probe" in keys and not [key for key in keys if "judg" in key]
