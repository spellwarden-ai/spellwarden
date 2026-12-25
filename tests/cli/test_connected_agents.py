"""The registry gate for the A2A agents of `a2a.agents`: on only when the organisation's CI policy says `gate.agents`, which agents a
push and a request send, what leaves the runner of an address, the scope on a request, the answer and the SW-REG-004 findings.
The API is `FakeApi`, as in `test_connected_gate.py`; a check nobody scripted is an error of the run, and the wire records every
connection and lookup made for an agent."""
from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

import jsonschema
import pytest
from a2a_wire import PUBLIC_IP, Wire
from conftest import (CHECK_PATH, HEAD, SCANS_PATH, admit_all, connected_github, git, policy_answer, scan_json, write_tree)
from test_connected_gate import DASH, ID_TOKEN, block, checks, codes, commit, env_of, mcp, regs, request_env, serve, skill

from spellwarden_scan.identity import agent_identity

from spellwarden_cli import connected, net
from spellwarden_cli.output import FORMATS
from spellwarden_cli.settings import SettingsError, request_a2a

CONFIG = ".spellwarden/config.yml"
OWN_FILE = f"the request's {CONFIG}"
AGENT = "https://agent.example.com/agents/"
AGENT_CARD = "https://agent.example.com/agents/.well-known/agent-card.json"
DIRECT = "https://cards.example.net/v1/card.json?tenant=blue&plan=gold"
DIRECT_SHOWN = "https://cards.example.net/v1/card.json"
OTHER = "https://other.example.org/"
PLAIN = "http://plain.example.com/"
ZONE = "https://[fe80::1%25eth0]/"  # the settings take it, and no identity can be made of it
TWO_HOSTS = "https://agents.example.com\\b.example.net/"  # as little: a backslash before the path ends the host for some readers only
TEMPLATE = f"{DASH}/a2a-agents?add=1&url="
SCHEMA = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
MCP = {".mcp.json": mcp({"docs": {"url": "https://mcp.example.com/docs"}})}
UNPINNED = {".mcp.json": mcp({"loose": {"command": "npx", "args": ["left-pad"]}})}  # SW-REG-003 in every run that ends its check


def config(*agents: str, extra: str = "") -> str:
    """A settings file that lists `agents` (a JSON list is YAML)."""
    return f"version: 1\n{extra}a2a:\n  agents: {json.dumps(list(agents))}\n"


def answering(*links: object, reasons: tuple = (), servers: tuple | None = None):
    """The answer of a check: everything admitted but the agents and `servers`, which get one entry per value in order: None is
    admitted, anything else is the link template of one that is not. `reasons` are their `not_admitted_reason`s, in order."""
    def rows(values: tuple, why: tuple) -> list[dict]:
        made = [{"path": "", "admitted": link is None, "exported_name": None, "request_url_template": link} for link in values]
        for row, reason in zip(made, why, strict=False):
            if reason is not None:
                row["not_admitted_reason"] = reason
        return made

    def answer(body: dict) -> dict:
        given = {**admit_all(body), "agents": rows(links, reasons)}
        return given if servers is None else {**given, "servers": rows(servers, reasons)}
    return answer


def gated(fake, run_cli, repo: Path, env: dict, answer: object = None, *args: str, gate: dict | None = None,
          limit: object = ..., policy: dict | None = None) -> tuple[int, dict]:
    """`(exit code, report)` of a connected run with `gate.agents` on; without `answer` a check is an error of the run."""
    fake.requests.clear()
    fake._answers.clear()
    policy = policy or policy_answer([], gate={"agents": True, **(gate or {})})
    if limit is not ...:
        policy["limits"]["check_max"]["agents"] = limit
    serve(fake, policy=policy)
    if answer is not None:
        fake.script("POST", CHECK_PATH, 200, answer)
    code, report, _, err = scan_json(run_cli, repo, env, *args)
    assert report is not None, err
    jsonschema.validate(report, SCHEMA)
    return code, report


def request_repo(make_repo, tmp_path: Path, base: str | None, head: str | None, *, before: dict | None = None,
                 after: dict | None = None) -> tuple[Path, dict]:
    """A repository whose base revision has the settings file `base` and whose request writes `head` (None: no such file, or
    left as it is), and the environment of that request."""
    repo = make_repo(tmp_path / "repo", {"README.md": "x\n", **(before or {}), **({CONFIG: base} if base is not None else {})})
    sha = git(repo, "rev-parse", "HEAD").strip()
    commit(repo, {**({CONFIG: head} if head is not None else {}), **(after or {})})
    return repo, request_env(tmp_path, sha)


def sent(fake) -> list[str]:
    """The names of the agents in the one check that was made."""
    (body,) = checks(fake)
    return [entry["name"] for entry in body.get("agents", [])]


def agent_items(report: dict) -> list[dict]:
    return [item for item in block(report)["items"] if item["kind"] == "agent"]


def refused(report: dict) -> list[dict]:
    return [finding for finding in regs(report) if finding["rule_id"] == "SW-REG-004"]


# --- the switch -------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("gate, limit", [({}, ...), ({"agents": False}, ...), ({"agents": False}, 20)],
                         ids=["absent", "false", "false with a limit"])
def test_without_the_switch_a_repository_that_lists_agents_is_checked_as_one_that_lists_none(gate, limit, make_repo, run_cli,
                                                                                            tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {**MCP, "skills/deploy/SKILL.md": skill("deploy"), CONFIG: "version: 1\n"})
    code, plain = gated(fake, run_cli, repo, env_of(), admit_all, policy=policy_answer([]))
    (body,) = checks(fake)
    commit(repo, {CONFIG: config(AGENT, DIRECT)})
    listed_code, listed = gated(fake, run_cli, repo, env_of(), admit_all, policy=policy_answer([], gate=gate), limit=limit)
    assert checks(fake) == [body] and "agents" not in body and code == listed_code == 0
    assert "agents" not in listed["connected"]["policy"]["gate"] and "agents" not in block(listed)
    assert agent_items(listed) == [] and listed["connected"] == plain["connected"]
    own = ("a2a_agents_need_probe",)  # what a scan says of listed agents, connected or not
    assert [n for n in listed["notices"] if n["code"] not in own] == plain["notices"]
    assert {k: v for k, v in listed.items() if k not in ("agents", "notices")} == {k: v for k, v in plain.items() if k != "notices"}


def test_without_the_switch_an_invalid_file_of_the_request_is_no_error(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, None, "version: 1\na2a: 3\n")
    code, report = gated(fake, run_cli, repo, env, policy=policy_answer([]))
    assert code == 0 and report["errors"] == []


@pytest.mark.parametrize("value", ["true", 1, None, []], ids=["text", "number", "null", "list"])
def test_a_switch_that_is_no_boolean_is_refused_as_any_other_switch_is(value, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {CONFIG: config(AGENT)})
    messages = []
    for name in ("stdio", "agents"):
        code, report = gated(fake, run_cli, repo, env_of(), gate={name: value})
        assert code == 2 and codes(report["errors"]) == ["connected_unavailable"] and "connected" not in report
        messages.append(report["errors"][0]["message"])
    assert messages[1] == messages[0].replace("gate.stdio", "gate.agents") and "gate.agents" in messages[1]


@pytest.mark.parametrize("gate", [{}, {"agents": False}], ids=["on", "off"])
@pytest.mark.parametrize("value", [None, "20", True, 20.5, [20]], ids=["null", "text", "boolean", "fraction", "list"])
def test_a_limit_for_agents_that_is_no_integer_is_refused_as_an_incomplete_list_of_limits_is(value, gate, make_repo, run_cli,
                                                                                             tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {CONFIG: config(AGENT)})
    code, report = gated(fake, run_cli, repo, env_of(), gate=gate, limit=value)
    incomplete = policy_answer([])
    del incomplete["limits"]["check_max"]["skills"]
    reference = gated(fake, run_cli, repo, env_of(), policy=incomplete)
    assert (code, report["errors"]) == (reference[0], reference[1]["errors"])
    assert code == 2 and codes(report["errors"]) == ["connected_unavailable"]


@pytest.mark.parametrize("policy", [policy_answer([], gate={"agents": True, "enabled": False}),
                                    policy_answer([], gate={"agents": True}, registry=None)], ids=["gate off", "no registry"])
def test_a_gate_that_does_not_run_reads_and_sends_nothing_about_agents(policy, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, None, config(*[f"https://a{n}.example.com/" for n in range(21)]))
    code, report = gated(fake, run_cli, repo, env, policy=policy)
    assert code == 0 and report["errors"] == [] and checks(fake) == [] and report["connected"]["registry"] is None


UNASKED = [[{"path": CONFIG, "admitted": False}], [], "x", None, {"a": 1}, [3]]


@pytest.mark.parametrize("value", UNASKED, ids=["entry", "empty", "text", "null", "object", "number"])
@pytest.mark.parametrize("gate, listed", [({}, (AGENT,)), ({"agents": True}, ())], ids=["not covered", "none to send"])
def test_an_agents_list_nobody_asked_for_is_ignored(gate, listed, value, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {**MCP, CONFIG: config(*listed)})
    policy = policy_answer([], gate=gate)
    reference = gated(fake, run_cli, repo, env_of(), admit_all, policy=policy)
    given = gated(fake, run_cli, repo, env_of(), lambda body: {**admit_all(body), "agents": value}, policy=policy)
    assert given == reference and reference[0] == 0 and "agents" not in checks(fake)[0]


# --- the candidates ---------------------------------------------------------------------------------------------------------------

def test_a_push_sends_each_listed_agent_by_its_address_without_query_and_the_hash_of_the_whole(make_repo, run_cli, tmp_path,
                                                                                              api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {**MCP, CONFIG: config(DIRECT, AGENT)})
    code, report = gated(fake, run_cli, repo, env_of(), answering(None, None))
    (body,) = checks(fake)
    assert code == 0 and list(body)[-1] == "agents"
    assert body["agents"] == [{"path": CONFIG, "name": DIRECT_SHOWN, "identity": agent_identity(DIRECT)},
                              {"path": CONFIG, "name": AGENT, "identity": agent_identity(AGENT)}]
    everything = json.dumps(fake.requests) + json.dumps(report)
    assert not any(word in everything for word in ("tenant", "blue", "gold"))
    assert block(report)["agents"] is True and report["connected"]["policy"]["gate"]["agents"] is True
    assert block(report)["checked"] == 3 and block(report)["not_admitted"] == 0
    assert agent_items(report) == [
        {"kind": "agent", "path": CONFIG, "name": name, "identity": agent_identity(url), "in_scope": True, "admitted": True,
         "request_url": None} for name, url in ((DIRECT_SHOWN, DIRECT), (AGENT, AGENT))]
    assert [item["kind"] for item in block(report)["items"]] == ["server", "agent", "agent"]  # the agents stand last


def test_under_config_the_path_is_the_file_the_settings_came_from(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {"ci/other.yml": config(AGENT), CONFIG: config(OTHER)})
    code, report = gated(fake, run_cli, repo, env_of(), answering(None), "--config", str(repo / "ci" / "other.yml"))
    assert code == 0 and checks(fake)[0]["agents"] == [{"path": "ci/other.yml", "name": AGENT, "identity": agent_identity(AGENT)}]


def test_a_plain_http_agent_is_sent_like_the_others(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {CONFIG: config(PLAIN, AGENT)})
    _, report = gated(fake, run_cli, repo, env_of(), answering(None, None))
    assert sent(fake) == [PLAIN, AGENT] and regs(report) == []
    assert checks(fake)[0]["agents"][0]["identity"] == agent_identity(PLAIN) != agent_identity(PLAIN.replace("http:", "https:"))


@pytest.mark.parametrize("address", [ZONE, TWO_HOSTS])
def test_an_agent_without_an_identity_cannot_be_judged_and_makes_no_call(address, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    code, report = gated(fake, run_cli, make_repo(tmp_path / "repo", {CONFIG: config(address)}), env_of())
    (finding,) = regs(report)
    assert code == 1 and (finding["rule_id"], finding["severity"]) == ("SW-REG-003", "high") and checks(fake) == []
    assert finding["evidence"].endswith(": unresolved") and finding["location"] == {"path": CONFIG, "line": None}
    assert block(report)["unidentified"] == 1 and block(report)["checked"] == 0
    (item,) = agent_items(report)
    assert item["identity"] is None and item["reason"] == "unresolved" and item["admitted"] is None


def test_an_acceptance_of_an_agent_without_an_identity_holds_for_that_address_only(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    prints = []
    for number, address in enumerate((ZONE, ZONE, ZONE + "x?tenant=blue", ZONE + "x?tenant=gold")):
        repo = make_repo(tmp_path / str(number), {CONFIG: config(address)})
        _, report = gated(fake, run_cli, repo, env_of())
        prints.append(regs(report)[0]["fingerprint"])
    assert prints[0] == prints[1] and len(set(prints)) == 3


@pytest.mark.parametrize("with_config", [False, True], ids=["default file", "--config"])
def test_a_request_sends_the_agents_of_its_own_file_and_none_only_the_base_lists(with_config, make_repo, run_cli, tmp_path,
                                                                                api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, config(AGENT), config(DIRECT, OTHER), before={"ci/other.yml": config(PLAIN)})
    option = ("--config", str(repo / "ci" / "other.yml")) if with_config else ()
    code, report = gated(fake, run_cli, repo, env, answering(None, None), *option, gate={"scope": "all"})
    assert code == 0 and sent(fake) == [DIRECT_SHOWN, OTHER] and [i["path"] for i in agent_items(report)] == [CONFIG, CONFIG]


@pytest.mark.parametrize("text", [None, "version: 1\n", "version: 1\na2a: {}\n", ""],
                         ids=["no file", "no mapping", "no agents", "empty file"])
def test_a_request_without_agents_has_no_candidate(text, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, config(AGENT), text, after={CONFIG: None} if text is None else None)
    code, report = gated(fake, run_cli, repo, env, gate={"scope": "all"})
    assert code == 0 and checks(fake) == [] and agent_items(report) == [] and block(report)["agents"] is True


INVALID = {
    "an unknown key": "version: 1\na2a:\n  agent: []\n",
    "21 agents": config(*[f"https://a{number}.example.com/" for number in range(21)]),
    "no list": "version: 1\na2a:\n  agents: https://agent.example.com/\n",
    "a file that is no mapping": "- agents\n",
    "a mapping that is none": "version: 1\na2a: 3\n",
    "no YAML": "a2a: [\n",
    "a card outside": "version: 1\na2a:\n  cards: [../card.json]\n",
}


@pytest.mark.parametrize("text", INVALID.values(), ids=INVALID.keys())
def test_an_invalid_mapping_of_the_request_ends_the_run_with_the_words_of_its_reader(text, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, config(AGENT), text, before=UNPINNED)
    code, report = gated(fake, run_cli, repo, env, gate={"scope": "all"})
    with pytest.raises(SettingsError) as said:
        request_a2a(str(repo))
    assert code == 2 and [(e["code"], e["message"]) for e in report["errors"]] == [("settings_invalid", str(said.value))]
    assert OWN_FILE in str(said.value) and regs(report) == [] and checks(fake) == [] and report["connected"]["registry"] is None


SECRETS = ("deploy", "hunter2", "agent.example.com", "card.json", "tenant")
ENTRY = "https://deploy:hunter2@agent.example.com/v1/card.json?tenant=acme"
REFUSED_ENTRIES = {
    "user information": (ENTRY, "holds userinfo"),
    "a fragment": ("https://agent.example.com/v1/card.json?tenant=acme#deploy:hunter2", "holds a fragment"),
    "a reference": ("https://agent.example.com/v1/card.json?tenant=${deploy}&hunter2", "holds a ${...} reference"),
    "port 0": ("https://agent.example.com:0/v1/card.json?tenant=deploy:hunter2", "has port 0"),
    "too long": (ENTRY + "x" * 1000, "is longer than 1000 characters"),
    "no URL": ("ftp://deploy:hunter2@agent.example.com/v1/card.json?tenant=acme", "is not an absolute http or https URL"),
    "a single quote": (f"https://de'ploy:hunter2@agent.example.com/{ENTRY}", "holds userinfo"),
    "both quotes": (f"https://d'e\"ploy:hunter2@agent.example.com/{ENTRY}", "holds userinfo"),
    "words of the reader": ("https://x' holds userinfo\\' deploy:hunter2@agent.example.com/v1/card.json", "holds userinfo"),
    "a line break": ("https://x\ndeploy:hunter2@agent.example.com/v1/card.json?tenant=acme", "holds userinfo"),
    "a user name past the cut": ("https://" + "deploy" * 330 + ":hunter2@h.example/", "is longer than 1000 characters"),
}


REFUSED_FILES = {name: (config(OTHER, entry), f"`a2a.agents`: entry 2 {problem}")
                 for name, (entry, problem) in REFUSED_ENTRIES.items()}
_OUTSIDE = "is not a path inside the scan root (empty or dot segment)"
_UNKNOWN = "a2a: unknown key at position 1; the keys are cards, keys, agents, policy"
MISPLACED = {  # the address in another place than `a2a.agents`: the whole mapping, and what the error says
    "in cards": (f'a2a: {{cards: ["{ENTRY}"]}}', f"`a2a.cards`: entry 1 {_OUTSIDE}"),
    "as keys": (f'a2a: {{keys: "{ENTRY}"}}', f"`a2a.keys`: its value {_OUTSIDE}"),
    "as a key": (f'a2a: {{"{ENTRY}": 1}}', _UNKNOWN),
    "in a key with a quote": (f'a2a: {{"it\'s {ENTRY}": 1}}', _UNKNOWN),
    "without its scheme": (f'a2a: {{cards: ["../{ENTRY[8:]}"]}}', "`a2a.cards`: entry 1 is not a path inside the scan root "
                           "(parent segment)"),
    "as a tag": (f"a2a: !<{ENTRY}> x", "refused (tag): it holds a YAML tag, line 2"),
}


@pytest.mark.parametrize("own, said", [*REFUSED_FILES.values(), *((f"version: 1\n{own}\n", said) for own, said in MISPLACED.values())],
                         ids=[*REFUSED_FILES, *MISPLACED])
def test_the_error_for_a_refused_entry_shows_nothing_of_the_address(own, said, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    subject = {"skills/review/SKILL.md": skill("review")}  # with an item to name, the signed statement is written too
    repo, env = request_repo(make_repo, tmp_path, None, own, before={**UNPINNED, **subject})
    with pytest.raises(SettingsError):
        request_a2a(str(repo))
    serve(fake, policy=policy_answer([], gate={"agents": True, "scope": "all"}))
    outputs = {name: tmp_path / f"report.{name}" for name in FORMATS}
    words = [word for name, path in outputs.items() for word in ("--format", name, "--output", str(path))]
    code, out, err = run_cli(["scan", str(repo), "--no-telemetry", *words], env=env)
    assert code == 2, err
    report = json.loads(outputs["json"].read_text(encoding="utf-8"))
    message = f"{OWN_FILE}: {said}"
    assert [(e["code"], e["message"]) for e in report["errors"]] == [("settings_invalid", message)]
    assert regs(report) == [] and checks(fake) == []
    (upload,) = [request[3] for request in fake.requests if request[1] == SCANS_PATH]
    assert [error["message"] for error in upload["report"]["errors"]] == [message]
    written = {name: path.read_text(encoding="utf-8") for name, path in outputs.items()}
    sarif = json.loads(written["sarif"])
    del sarif["runs"][0]["tool"]  # the texts of the rules, in which `agent-card.json` is a word
    written["sarif"] = json.dumps(sarif)
    for name, text in {**written, "stdout": out, "stderr": err, "requests": json.dumps(fake.requests)}.items():
        assert not [word for word in SECRETS if word in text], name


def test_the_gate_makes_no_connection_and_no_lookup_for_an_agent(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    fake, _ = api_double
    wire = Wire(monkeypatch)
    asked: list[str] = []
    monkeypatch.setattr(net, "default_resolver", lambda host: asked.append(host) or [PUBLIC_IP])
    repo, env = request_repo(make_repo, tmp_path, config(AGENT), config(AGENT, OTHER, DIRECT))
    gated(fake, run_cli, repo, env, answering(None, None), gate={"scope": "changed"})
    assert sent(fake) == [OTHER, DIRECT_SHOWN] and wire.calls == [] and asked == []
    gated(fake, run_cli, repo, env, answering(None, None, None), "--probe", gate={"scope": "all"})
    assert set(asked) == {"agent.example.com"} == {call["host"] for call in wire.calls}  # the base revision's agent alone


# --- the scope of a request -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("with_config", [False, True], ids=["default file", "--config"])
def test_an_agent_the_request_adds_is_in_scope_and_one_of_the_base_is_not(with_config, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, config(AGENT), config(AGENT, OTHER), before={"ci/other.yml": config(OTHER)})
    option = ("--config", str(repo / "ci" / "other.yml")) if with_config else ()  # its agents are nobody's on a request
    code, report = gated(fake, run_cli, repo, env, answering(None), *option)
    assert code == 0 and sent(fake) == [OTHER] and block(report)["scope_applied"] == "changed"
    assert block(report)["out_of_scope"] == 1 and block(report)["checked"] == 1
    assert {item["name"]: (item["in_scope"], item["admitted"]) for item in agent_items(report)} == {
        AGENT: (False, None), OTHER: (True, True)}


@pytest.mark.parametrize("before, after", [
    (AGENT, "https://AGENT.example.com/agents/"), (AGENT, "https://agent.example.com:443/agents/"), (AGENT, AGENT_CARD),
    (DIRECT, "https://cards.example.net/v1/card.json?plan=gold&tenant=blue"),
], ids=["host in capitals", "default port", "address of the card", "order of the query"])
def test_an_agent_of_the_base_written_another_way_is_not_in_scope(before, after, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, config(before), config(after))
    code, report = gated(fake, run_cli, repo, env)
    assert code == 0 and checks(fake) == [] and block(report)["out_of_scope"] == 1


@pytest.mark.parametrize("base, head, after, expected", [
    (config(DIRECT), config(DIRECT.replace("blue", "green")), None, [DIRECT_SHOWN]),
    (config(AGENT), config(AGENT, extra="fail-on: critical\n"), None, []),
    (config(AGENT), None, {"README.md": "y\n"}, []),
    (None, config(AGENT, DIRECT), None, [AGENT, DIRECT_SHOWN]),
], ids=["another query", "the file changed elsewhere", "the file did not change", "a new file"])
def test_what_a_change_of_the_settings_file_puts_in_scope(base, head, after, expected, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, base, head, after=after)
    code, report = gated(fake, run_cli, repo, env, answering(*[None] * len(expected)) if expected else None)
    assert code == 0 and [item["name"] for item in agent_items(report) if item["in_scope"]] == expected
    assert (sent(fake) if expected else checks(fake)) == expected
    assert block(report)["out_of_scope"] == len(agent_items(report)) - len(expected)


@pytest.mark.parametrize("before, found", [(ZONE, []), (ZONE + "x", ["SW-REG-003"])], ids=["the same address", "another address"])
def test_an_agent_without_an_identity_is_in_scope_unless_the_base_lists_that_very_address(before, found, make_repo, run_cli,
                                                                                         tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, config(before), config(ZONE, extra="fail-on: high\n"))
    code, report = gated(fake, run_cli, repo, env)
    assert [finding["rule_id"] for finding in regs(report)] == found and code == len(found) and checks(fake) == []


def test_an_agent_merged_to_the_target_branch_in_between_is_not_this_requests(make_repo, run_cli, tmp_path, api_double):
    """The run is on the test merge: its settings base is the older commit the event names, its diff starts at the newer tip."""
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {"README.md": "x\n", CONFIG: "version: 1\n"})
    first = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "checkout", "-q", "-b", "feature")
    commit(repo, {"docs.md": "feature\n"}, "feature")
    git(repo, "checkout", "-q", "main")
    commit(repo, {CONFIG: config(AGENT)}, "somebody else's agent")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "feature")
    env = request_env(tmp_path, first, GITHUB_SHA=git(repo, "rev-parse", "HEAD").strip())
    code, report = gated(fake, run_cli, repo, env)
    assert code == 0 and checks(fake) == [] and [item["in_scope"] for item in agent_items(report)] == [False]


def test_a_base_that_cannot_be_read_puts_every_agent_of_the_request_in_scope(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, _ = request_repo(make_repo, tmp_path, config(AGENT), config(AGENT, OTHER))
    payload = {"pull_request": {"number": 3, "head": {"repo": {"full_name": "acme/tools"}, "sha": HEAD, "ref": "f"}}}
    env = connected_github(tmp_path, "pull_request", payload, SPELLWARDEN_ORG="acme", SPELLWARDEN_ID_TOKEN=ID_TOKEN)
    code, report = gated(fake, run_cli, repo, env, answering(None, None))
    assert code == 0 and sent(fake) == [AGENT, OTHER] and block(report)["scope_applied"] == "all"
    assert "gate_scope_all" in codes(report["notices"])


def test_scope_all_judges_the_agents_of_the_base_revision_too(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, config(AGENT), config(AGENT, OTHER))
    code, report = gated(fake, run_cli, repo, env, answering(None, None), gate={"scope": "all"})
    assert code == 0 and sent(fake) == [AGENT, OTHER] and block(report)["out_of_scope"] == 0


# --- the check --------------------------------------------------------------------------------------------------------------------

def test_with_no_agent_in_scope_the_body_has_no_list_of_agents(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, config(AGENT), None, after=MCP)
    code, report = gated(fake, run_cli, repo, env, admit_all)
    (body,) = checks(fake)
    assert code == 0 and list(body) == ["schema", "repository", "skills", "servers", "stdio", "plugins", "marketplaces"]
    assert [server["name"] for server in body["servers"]] == ["docs"] and block(report)["agents"] is True


@pytest.mark.parametrize("limit, count", [(..., 20), (20, 20), (5, 5)], ids=["no limit given", "20", "5"])
def test_as_many_agents_as_the_limit_are_sent(limit, count, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {CONFIG: config(*[f"https://a{n}.example.com/" for n in range(count)])})
    code, _ = gated(fake, run_cli, repo, env_of(), answering(*[None] * count), limit=limit)
    assert code == 0 and len(sent(fake)) == count


def test_more_agents_than_the_limit_are_too_many_for_one_check(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {**UNPINNED, CONFIG: config(*[f"https://a{n}.example.com/" for n in range(6)])})
    code, report = gated(fake, run_cli, repo, env_of(), limit=5)
    (error,) = report["errors"]
    assert code == 2 and error["code"] == "registry_check_too_large" and "6 agents (at most 5)" in error["message"]
    assert checks(fake) == [] and regs(report) == []


def test_the_limit_is_twenty_when_the_server_names_none():
    """No settings file can list more than 20 agents, so the default is asked for where it is used."""
    assert connected._over_limits({"agent": [object()] * 21}, {}) == ["21 agents (at most 20)"]
    assert connected._over_limits({"agent": [object()] * 20}, {}) == []


def test_an_agent_the_registry_does_not_admit_fails_the_scan(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {CONFIG: config(AGENT, OTHER)})
    code, report = gated(fake, run_cli, repo, env_of(), answering(TEMPLATE, None))
    (finding,) = regs(report)
    assert code == 1 and (finding["rule_id"], finding["severity"]) == ("SW-REG-004", "high")
    assert finding["location"] == {"path": CONFIG, "line": None} and finding["item"] == f"a2a-agent:{AGENT}"
    assert finding["item"] in [agent["item"] for agent in report["agents"]]  # the item of the agent's own report
    assert block(report)["not_admitted"] == 1 and block(report)["checked"] == 2
    code, report = gated(fake, run_cli, repo, env_of(), answering(None, None))
    assert code == 0 and regs(report) == []


@pytest.mark.parametrize("probe", [(), ("--probe",)], ids=["not probed", "probed"])
def test_on_a_request_a_refused_agent_of_the_base_counts_and_a_finding_of_its_card_alone_does_not(probe, make_repo, run_cli, tmp_path,
                                                                                                 api_double, monkeypatch):
    fake, _ = api_double
    Wire(monkeypatch)
    repo, env = request_repo(make_repo, tmp_path, config(PLAIN, AGENT), config(PLAIN, AGENT, extra="fail-on: high\n"))
    code, report = gated(fake, run_cli, repo, env, answering(None, None), *probe, gate={"scope": "all"})
    assert code == 0 and regs(report) == []
    assert [(f["rule_id"], f["severity"], f["item"]) for f in report["findings"]] == [("SW-A2A-004", "high", f"a2a-agent:{PLAIN}")]
    for links, item in (((TEMPLATE, None), PLAIN), ((None, TEMPLATE), AGENT)):
        code, report = gated(fake, run_cli, repo, env, answering(*links), *probe, gate={"scope": "all"})
        assert code == 1 and [finding["item"] for finding in refused(report)] == [f"a2a-agent:{item}"]
        assert all(agent["counts_toward_exit"] is False for agent in report["agents"])


@pytest.mark.parametrize("listed, address", [
    ("https://agent.example.com/agents/?x=1", AGENT_CARD), (DIRECT, DIRECT_SHOWN), ("https://agent.example.com",
                                                                                   "https://agent.example.com/.well-known/agent-card.json"),
], ids=["base address", "direct address", "host alone"])
def test_the_request_link_carries_the_address_of_the_card_without_its_query(listed, address, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {CONFIG: config(listed)})
    code, report = gated(fake, run_cli, repo, env_of(), answering(TEMPLATE))
    (item,) = agent_items(report)
    assert code == 1 and item["request_url"] == TEMPLATE + quote(address, safe="") and item["admitted"] is False
    if address == AGENT_CARD:
        assert item["request_url"].endswith("https%3A%2F%2Fagent.example.com%2Fagents%2F.well-known%2Fagent-card.json")


@pytest.mark.parametrize("entry", [
    {}, {"request_url_template": None}, {"request_url_template": 3}, {"request_url_template": "https://evil.example/?url="},
    {"request_url_template": f"{DASH}.evil.example/?url="}, {"request_url": f"{DASH}/a2a-agents?add=1"},
], ids=["missing", "null", "number", "elsewhere", "another host", "a whole link"])
def test_a_link_that_cannot_be_used_is_left_out_and_the_finding_stays(entry, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {CONFIG: config(AGENT)})
    code, report = gated(fake, run_cli, repo, env_of(), lambda body: {**admit_all(body), "agents": [{"admitted": False, **entry}]})
    assert code == 1 and agent_items(report)[0]["request_url"] is None and len(refused(report)) == 1


MALFORMED = {
    "no list": {}, "null": {"agents": None}, "text": {"agents": "ab"}, "an object": {"agents": {"0": {"admitted": True}}},
    "none": {"agents": []}, "fewer": {"agents": [{"admitted": True}]}, "more": {"agents": [{"admitted": True}] * 3},
    "an entry that is no object": {"agents": [{"admitted": True}, True]},
    "no verdict": {"agents": [{"admitted": True}, {"path": CONFIG}]},
    "a verdict that is no boolean": {"agents": [{"admitted": False}, {"admitted": 1}]},
}


@pytest.mark.parametrize("given", MALFORMED.values(), ids=MALFORMED.keys())
def test_an_answer_that_does_not_judge_every_agent_that_was_sent_fails_closed(given, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {**UNPINNED, CONFIG: config(AGENT, OTHER)})
    code, report = gated(fake, run_cli, repo, env_of(), lambda body: {**admit_all(body), **given})
    (error,) = report["errors"]
    assert code == 2 and error["code"] == "registry_check_failed" and "(malformed_answer)" in error["message"]
    assert regs(report) == [] and report["connected"]["registry"] is None


def test_an_agent_refused_as_unreachable_is_named_after_the_servers_in_one_notice(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {**MCP, CONFIG: config(OTHER, AGENT)})
    code, report = gated(fake, run_cli, repo, env_of(),
                         answering(TEMPLATE, TEMPLATE, reasons=("unreachable", "unreachable"), servers=(TEMPLATE,)))
    (message,) = [notice["message"] for notice in report["notices"] if notice["code"] == "registry_server_unreachable"]
    assert message.startswith(f"The private registry does not admit docs, {OTHER}, {AGENT}, because Spellwarden's latest scans")
    assert code == 1 and [item["not_admitted_reason"] for item in agent_items(report)] == ["unreachable"] * 2
    assert [finding["rule_id"] for finding in regs(report)] == ["SW-REG-002", "SW-REG-004", "SW-REG-004"]
    code, report = gated(fake, run_cli, repo, env_of(), answering(None, TEMPLATE, reasons=(None, "unreachable")))
    (message,) = [notice["message"] for notice in report["notices"] if notice["code"] == "registry_server_unreachable"]
    assert f"does not admit {AGENT}, because Spellwarden's latest scan could not reach it" in message and code == 1


@pytest.mark.parametrize("link, reason", [(TEMPLATE, "other"), (TEMPLATE, 3), (TEMPLATE, ["unreachable"]), (None, "unreachable")],
                         ids=["another word", "a number", "a list", "an admitted agent"])
def test_any_other_reason_and_one_on_an_admitted_agent_are_ignored(link, reason, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {CONFIG: config(AGENT)})
    code, report = gated(fake, run_cli, repo, env_of(), answering(link, reasons=(reason,)))
    assert "registry_server_unreachable" not in codes(report["notices"]) and "not_admitted_reason" not in agent_items(report)[0]
    assert code == len(refused(report)) == (0 if link is None else 1)


def test_an_admitted_agent_the_probe_cannot_reach_is_a_notice_only(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    fake, _ = api_double
    Wire(monkeypatch)  # every address answers 404
    repo = make_repo(tmp_path / "repo", {CONFIG: config(AGENT)})
    code, report = gated(fake, run_cli, repo, env_of(), answering(None), "--probe")
    assert code == 0 and regs(report) == [] and "a2a_fetch_failed" in codes(report["notices"])


def test_an_address_listed_twice_is_two_entries_and_two_findings_with_one_fingerprint(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {CONFIG: config(AGENT, AGENT)})
    code, report = gated(fake, run_cli, repo, env_of(), answering(TEMPLATE, TEMPLATE))
    assert code == 1 and sent(fake) == [AGENT, AGENT] and len(agent_items(report)) == 2 and block(report)["not_admitted"] == 2
    assert len(refused(report)) == 2 and len({finding["fingerprint"] for finding in refused(report)}) == 1


def _accept(repo: Path, finding: dict, days: int) -> None:
    added = datetime.now(UTC).date() - timedelta(days=1)
    lines = ["version: 1", "accepted:", f"  - fingerprint: \"{finding['fingerprint']}\"", f"    rule: {finding['rule_id']}",
             f"    path: {finding['location']['path']}", "    reason: accepted by the test", f"    added: {added.isoformat()}",
             f"    expires: {(added + timedelta(days=days)).isoformat()}"]
    write_tree(repo, {".spellwarden/baseline.yml": "\n".join(lines) + "\n"})


def test_a_baseline_accepts_a_refused_agent_for_90_days_and_on_a_request_from_the_base_only(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {CONFIG: config(AGENT)})
    before = git(repo, "rev-parse", "HEAD").strip()
    everything = {"scope": "all"}
    _, report = gated(fake, run_cli, repo, env_of(), answering(TEMPLATE))
    (finding,) = refused(report)
    _accept(repo, finding, 91)
    code, report = gated(fake, run_cli, repo, env_of(), answering(TEMPLATE))
    assert code == 2 and codes(report["errors"]) == ["baseline_invalid"] and refused(report)[0]["suppressed"] is False
    _accept(repo, finding, 90)
    code, report = gated(fake, run_cli, repo, env_of(), answering(TEMPLATE))
    assert code == 0 and refused(report)[0]["suppressed"] is True
    base = commit(repo, {})  # the acceptance is in this commit: a request on top of it has it, one from before it does not
    commit(repo, {"README.md": "x\n"})
    code, report = gated(fake, run_cli, repo, request_env(tmp_path, base), answering(TEMPLATE), gate=everything)
    assert code == 0 and refused(report)[0]["suppressed"] is True
    code, report = gated(fake, run_cli, repo, request_env(tmp_path, before), answering(TEMPLATE), gate=everything)
    assert code == 1 and refused(report)[0]["suppressed"] is False


# --- the report -------------------------------------------------------------------------------------------------------------------

def test_the_report_schema_describes_the_members_for_agents():
    connected = SCHEMA["$defs"]["connected"]["properties"]
    gate = connected["policy"]["properties"]["gate"]
    registry = connected["registry"]["oneOf"][1]
    for owner in (gate, registry):
        assert owner["properties"]["agents"]["type"] == "boolean" and "agents" not in owner.get("required", [])
    reason = registry["properties"]["items"]["items"]["properties"]["not_admitted_reason"]
    assert reason["const"] == "unreachable" and "1.47.0" in reason["description"] and "agent" in reason["description"]


def test_a_depth_one_checkout_reads_the_agents_of_the_request(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    origin, _ = request_repo(make_repo, tmp_path, config(AGENT), config(AGENT, OTHER))
    base = git(origin, "rev-parse", "HEAD~1").strip()
    git(origin, "config", "uploadpack.allowAnySHA1InWant", "true")
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", "--depth=1", origin.resolve().as_uri(), str(clone)], check=True, capture_output=True)
    code, _ = gated(fake, run_cli, clone, request_env(tmp_path, base), answering(None))
    assert code == 0 and sent(fake) == [OTHER]
