"""1.47.0: a delegation policy and the registry gate for agents in one connected run.

Both judge the agents of `a2a.agents`: the policy says which agents a repository may call, the registry which agents the
organisation admits. Each has its own tests (`tests/cli/test_delegation_connected.py`, `tests/cli/test_connected_agents.py`). These
are about the two together. The faults they guard against: a refusal of one that hides or replaces the other's, a request that
passes because each of the two takes the agent for the other's, an acceptance of one that also accepts the other, and a report,
an upload or a statement that holds one of them only. The API is scripted, and nothing here opens a connection."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from a2a_cards import card_bytes, clean_card
from a2a_wire import Wire
from conftest import CHECK_PATH, SCANS_PATH, policy_answer
from deadline_clock import stop_judging
from html_checks import inert_problems
from test_a2a_probe import card_routes
from test_attestation_output import by_subject
from test_connected_agents import TEMPLATE, answering, request_repo
from test_connected_agents import config as listing
from test_connected_gate import block, checks, commit, env_of, request_env, serve
from test_connected_policy import PARCEL
from test_delegation_connected import codes_of, scan, uploaded, values
from test_delegation_in_force import accepting, every_output
from test_delegation_request import ARCHIVE, OTHER, said_of
from test_delegation_run import BILLING, NOT_HTTPS, NOT_LISTED, a_call, policy_of
from test_rules_a2a_delegation import policy_agent
from test_schema_notices import CONFIG as SERVER
from test_schema_notices import ITEM, rpc, tool, wire  # noqa: F401 -- wire is a fixture

from spellwarden_cli import probing
from spellwarden_cli.output import FORMATS
from spellwarden_scan.packs import ENFORCEMENT_IDS, make_pack_document

CONFIG = ".spellwarden/config.yml"
BASELINE = ".spellwarden/baseline.yml"
CALL, ADMISSION, UNIDENTIFIED = "SW-A2A-020", "SW-REG-004", "SW-REG-003"
NO_BASE = "9" * 40  # a commit no checkout here has
SETTINGS_ERROR = "settings_invalid"


# --- builders ---------------------------------------------------------------------------------------------------------

def of_both(*, org_rules: tuple[dict, ...] = (), **gate: object) -> dict:
    """The answer to the policy request of an organisation that lets its repositories call `ARCHIVE` and `BILLING`, and whose
    registry gate judges agents."""
    return policy_answer(gate={"agents": True, **gate}, document=make_pack_document(
        pack_id="a" * 32, name="Organisation rules", version="2.0", description="", rules=dict.fromkeys(ENFORCEMENT_IDS, True),
        org_rules=list(org_rules), delegation=json.loads(policy_of(policy_agent("archive"), policy_agent()))))


def script(fake, answer: object, policy: dict | None = None) -> None:
    fake.requests.clear()
    fake._answers.clear()
    serve(fake, policy=policy or of_both())
    fake.script("POST", SCANS_PATH, 201, {"scan_id": "s1"})
    fake.script("POST", CHECK_PATH, 200, answer)


def judged(fake, run_cli, repo: Path, env: dict, answer: object, *args: str, policy: dict | None = None) -> tuple[int, dict]:
    script(fake, answer, policy)
    return scan(run_cli, repo, env, *args)


def refuse_all(body: dict) -> dict:
    """A registry that admits no agent."""
    return answering(*[TEMPLATE] * len(body.get("agents", [])))(body)


def refusals(report: dict) -> list[tuple[str, str]]:
    """The findings of the policy and of the gate, by rule and by the address of the agent."""
    return sorted((row["rule_id"], row["item"].removeprefix("a2a-agent:")) for row in report["findings"]
                  if row["rule_id"] in (CALL, ADMISSION, UNIDENTIFIED))


def open_refusals(report: dict) -> list[str]:
    return sorted(row["rule_id"] for row in report["findings"] if row["rule_id"] in (CALL, ADMISSION) and not row["suppressed"])


@pytest.fixture
def adds_other(make_repo, tmp_path) -> tuple[Path, dict]:
    """A request that adds `OTHER`, which the policy does not list, to a repository that calls `BILLING`."""
    return request_repo(make_repo, tmp_path, listing(BILLING), listing(BILLING, OTHER))


# --- a request that adds an agent -------------------------------------------------------------------------------------

@pytest.mark.parametrize(("added", "link", "expected"), [
    (OTHER, None, [(CALL, OTHER)]), (ARCHIVE, TEMPLATE, [(ADMISSION, ARCHIVE)]),
    (OTHER, TEMPLATE, [(CALL, OTHER), (ADMISSION, OTHER)]), (ARCHIVE, None, [])],
    ids=["the policy refuses", "the registry refuses", "both refuse", "neither refuses"])
def test_an_agent_a_request_adds_needs_the_policy_and_the_registry(make_repo, run_cli, tmp_path, api_double, added, link, expected):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, listing(BILLING), listing(BILLING, added))
    code, report = judged(fake, run_cli, repo, env, answering(link))
    assert code == (1 if expected else 0) and report["errors"] == [] and refusals(report) == expected
    refused_call = (CALL, added) in expected
    assert said_of(report) == {BILLING: ("allowed_unchecked", "probe_off", False),
                               added: ("not_allowed" if refused_call else "allowed_unchecked", "from_request", True)}
    (body,) = checks(fake)
    assert [entry["name"] for entry in body["agents"]] == [added]  # the gate's scope: what the request changes
    assert (block(report)["checked"], block(report)["not_admitted"]) == (1, 1 if link else 0)
    # the organisation gets the same findings, values and exit code
    sent = uploaded(fake)
    assert refusals(sent) == expected and values(sent) == values(report) and sent["exit_code"] == code


def test_two_refusals_of_one_agent_are_two_findings_a_baseline_can_tell_apart(run_cli, api_double, adds_other):
    fake, _ = api_double
    _code, report = judged(fake, run_cli, *adds_other, answering(TEMPLATE))
    rows = [row for row in report["findings"] if row["rule_id"] in (CALL, ADMISSION)]
    assert len(rows) == len({row["fingerprint"] for row in rows}) == 2
    assert {(row["severity"], row["item"], row["location"]["path"]) for row in rows} == {("high", f"a2a-agent:{OTHER}", CONFIG)}


def test_the_same_agent_with_another_query_is_new_to_neither(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, listing(OTHER), listing(OTHER, f"{OTHER}?v=2"))
    code, report = judged(fake, run_cli, repo, env, refuse_all)
    assert code == 0 and checks(fake) == [] and refusals(report) == [(CALL, OTHER)]  # shown, for an agent of the base
    assert said_of(report) == {OTHER: ("not_allowed", "probe_off", False)}


@pytest.mark.parametrize(("scope", "exit_code", "expected"), [
    ("changed", 0, [(CALL, OTHER)]), ("all", 1, [(CALL, OTHER), (ADMISSION, OTHER)])])
def test_an_agent_of_the_base_fails_a_request_by_the_gate_alone_and_only_in_scope(make_repo, run_cli, tmp_path, api_double, scope,
                                                                                  exit_code, expected):
    """What the policy says of an agent the request did not add is shown and does not count; the gate's own scope decides the rest."""
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, listing(OTHER), None, after={"README.md": "y\n"})
    code, report = judged(fake, run_cli, repo, env, answering(TEMPLATE), policy=of_both(scope=scope))
    assert code == exit_code and refusals(report) == expected
    assert said_of(report) == {OTHER: ("not_allowed", "probe_off", False)} and block(report)["out_of_scope"] == (scope == "changed")


def test_with_scope_changed_an_added_agent_and_one_of_the_base_are_told_apart(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    old = "https://old.example.com/"
    repo, env = request_repo(make_repo, tmp_path, listing(old), listing(old, OTHER))
    code, report = judged(fake, run_cli, repo, env, answering(TEMPLATE))
    assert code == 1 and refusals(report) == [(CALL, old), (CALL, OTHER), (ADMISSION, OTHER)]
    assert said_of(report) == {old: ("not_allowed", "probe_off", False), OTHER: ("not_allowed", "from_request", True)}


@pytest.mark.parametrize(("link", "expected"), [(None, [(CALL, OTHER)]), (TEMPLATE, [(CALL, OTHER), (ADMISSION, OTHER)])],
                         ids=["admitted", "not admitted"])
def test_without_the_base_revision_both_judge_every_agent_of_the_request(run_cli, tmp_path, api_double, adds_other, link, expected):
    fake, _ = api_double
    code, report = judged(fake, run_cli, adds_other[0], request_env(tmp_path, NO_BASE), answering(None, link))
    assert code == 1 and refusals(report) == expected
    assert said_of(report) == {BILLING: ("allowed_unchecked", "from_request", True), OTHER: ("not_allowed", "from_request", True)}
    (said,) = [entry["message"] for entry in report["notices"] if entry["code"] == "base_unavailable"]
    assert said.endswith("to judge them by the delegation policy and the private registry.")


def test_a_settings_file_of_the_request_neither_can_use_is_one_error(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    own = listing("https://user:tok3n@other.example.com/?t=tok3n")
    repo, env = request_repo(make_repo, tmp_path, listing(BILLING), own)
    code, report = judged(fake, run_cli, repo, env, refuse_all)
    (error,) = report["errors"]
    assert code == 2 and error["code"] == SETTINGS_ERROR and "tok3n" not in json.dumps(report)
    assert checks(fake) == [] and refusals(report) == [] and uploaded(fake)["exit_code"] == 2


def test_agents_of_a_config_file_are_judged_on_a_push_and_said_not_to_be_on_a_request(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, None, None, before={"ci/sw.yml": listing(BILLING)},
                             after={"ci/sw.yml": listing(BILLING, OTHER)})
    options = ("--config", str(repo / "ci" / "sw.yml"))
    code, report = judged(fake, run_cli, repo, env, refuse_all, *options)
    assert code == 0 and refusals(report) == [] and checks(fake) == []
    assert len([entry for entry in report["notices"] if "so 2 agents that the --config file lists were not judged" in entry["message"]]) == 1
    code, report = judged(fake, run_cli, repo, env_of(), answering(None, TEMPLATE), *options)
    assert code == 1 and refusals(report) == [(CALL, OTHER), (ADMISSION, OTHER)]


# --- the baseline ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", [None, "own.yml"], ids=["the default file", "a file of its own"])
def test_a_request_accepts_the_refusal_of_neither(run_cli, api_double, adds_other, name):
    fake, _ = api_double
    repo, env = adds_other
    _code, first = judged(fake, run_cli, repo, env, answering(TEMPLATE))
    commit(repo, {name or BASELINE: accepting(first["findings"])})
    code, report = judged(fake, run_cli, repo, env, answering(TEMPLATE), *(("--baseline", name) if name else ()))
    assert code == 1 and open_refusals(report) == [CALL, ADMISSION]


@pytest.mark.parametrize(("accepted", "exit_code"), [((CALL,), 1), ((ADMISSION,), 1), ((CALL, ADMISSION), 0)],
                         ids=["the call", "the admission", "both"])
def test_an_acceptance_of_the_base_revision_holds_for_the_finding_it_names(make_repo, run_cli, tmp_path, api_double, accepted, exit_code):
    fake, _ = api_double
    repo, _env = request_repo(make_repo, tmp_path, listing(OTHER), None)
    _code, first = judged(fake, run_cli, repo, env_of(), answering(TEMPLATE))
    base = commit(repo, {BASELINE: accepting([row for row in first["findings"] if row["rule_id"] in accepted])})
    commit(repo, {BASELINE: None, CONFIG: listing(OTHER, extra="fail-on: high\n")})
    left = [rule for rule in (CALL, ADMISSION) if rule not in accepted]
    code, report = judged(fake, run_cli, repo, env_of(), refuse_all)
    assert code == 1 and open_refusals(report) == [CALL, ADMISSION]  # a push reads its own file, which is gone
    # a request on the revision that accepts: that file decides, whatever file the command names
    for options in ((), ("--baseline", "none.yml")):
        commit(repo, {"none.yml": "version: 1\naccepted: []\n"})
        code, report = judged(fake, run_cli, repo, request_env(tmp_path, base), refuse_all, *options, policy=of_both(scope="all"))
        assert open_refusals(report) == left, options
        # the agent is the base's, so an open call does not count here, and an open admission does
        assert code == (1 if ADMISSION in left else 0), options
    commit(repo, {BASELINE: accepting([row for row in first["findings"] if row["rule_id"] in accepted])})
    code, report = judged(fake, run_cli, repo, env_of(), refuse_all)
    assert code == exit_code and open_refusals(report) == left


# --- presets --------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("preset", ["strict", "low-noise"])
def test_a_preset_lowers_and_drops_neither(run_cli, api_double, adds_other, preset):
    fake, _ = api_double
    code, report = judged(fake, run_cli, *adds_other, answering(TEMPLATE), "--preset", preset)
    assert code == 1 and refusals(report) == [(CALL, OTHER), (ADMISSION, OTHER)]
    assert {row["severity"] for row in report["findings"]} == {"high"} and not [row for row in report["findings"] if "preset_from" in row]
    assert refusals(uploaded(fake)) == refusals(report)


def test_fail_on_holds_for_both(run_cli, api_double, adds_other):
    fake, _ = api_double
    code, report = judged(fake, run_cli, *adds_other, answering(TEMPLATE), "--fail-on", "critical")
    assert code == 0 and refusals(report) == [(CALL, OTHER), (ADMISSION, OTHER)] and uploaded(fake)["exit_code"] == 0


# --- the answer of the registry -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("answer", [
    lambda body: {name: rows for name, rows in answering(None)(body).items() if name != "agents"}, answering(), answering(None, None)],
    ids=["no list", "fewer", "more"])
def test_a_check_that_failed_leaves_what_the_policy_found(run_cli, api_double, adds_other, answer):
    fake, _ = api_double
    code, report = judged(fake, run_cli, *adds_other, answer)
    assert code == 2 and [error["code"] for error in report["errors"]] == ["registry_check_failed"]
    assert refusals(report) == [(CALL, OTHER)] == refusals(uploaded(fake))


def test_more_agents_than_a_check_may_carry_leave_what_the_policy_found(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    policy = of_both()
    policy["limits"]["check_max"]["agents"] = 1
    code, report = judged(fake, run_cli, make_repo(tmp_path / "repo", {CONFIG: listing(BILLING, OTHER)}), env_of(), refuse_all, policy=policy)
    assert code == 2 and [error["code"] for error in report["errors"]] == ["registry_check_too_large"]
    assert checks(fake) == [] and refusals(report) == [(CALL, OTHER)]


# --- with --probe ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("org_rules", [(), (PARCEL,)], ids=["built-in rules", "a rule of the organisation"])
def test_a_server_judged_only_in_part_takes_nothing_from_either(make_repo, run_cli, tmp_path, api_double, monkeypatch, wire,  # noqa: F811
                                                                org_rules):
    """The time for judging a server passed. That is a notice, or exit 2 when a rule of the organisation did not finish."""
    fake, _ = api_double
    wire["tools/list"] = rpc({"tools": [tool("a", None, "Looks up a parcel.")]}, 2)
    stop_judging(monkeypatch, probing)
    repo = make_repo(tmp_path / "repo", {**SERVER, CONFIG: listing(OTHER)})
    code, report = judged(fake, run_cli, repo, env_of(), answering(TEMPLATE), "--probe", policy=of_both(org_rules=org_rules))
    assert (code, [(error["code"], error["path"]) for error in report["errors"]]) == (
        (2, [("org_rules_incomplete", ITEM)]) if org_rules else (1, []))
    assert "probe_not_judged" in codes_of(report) and refusals(report) == [(CALL, OTHER), (ADMISSION, OTHER)]
    assert refusals(uploaded(fake)) == refusals(report) and uploaded(fake)["exit_code"] == code


def test_a_statement_counts_both_refusals_outside_the_agents_card(make_repo, run_cli, tmp_path, api_double, monkeypatch):
    """A statement speaks of the card by its digest. Neither refusal is about the card: they say who may call the agent."""
    fake, _ = api_double
    Wire(monkeypatch, card_routes("other.example.com", body=card_bytes(clean_card())))
    repo = make_repo(tmp_path / "repo", {CONFIG: listing(OTHER)})
    made = {}
    for name, answer, policy in (("neither", answering(None), policy_answer([], gate={"agents": True})),
                                 ("both", answering(TEMPLATE), of_both())):
        script(fake, answer, policy)
        code, texts = every_output(run_cli, repo, env_of(), tmp_path / name, "--probe")
        assert code == (name == "both")
        made[name] = json.loads(texts["attestation"])
    subject = f"agent-card:{OTHER}"
    assert by_subject(made["both"], subject) == by_subject(made["neither"], subject)
    before, after = (made[name]["predicate"]["outside_items"]["open_counts"] for name in ("neither", "both"))
    assert after == {**before, "high": before["high"] + 2}


# --- what the reports show of an address ----------------------------------------------------------------------------------

HOSTILE = ("https://other.example.com/<script>alert(1)</script>/", "https://other.example.com/a](https://evil.example/x)[b/",
           "https://other.example.com/|x|`y`*z*_w_/card.json", "https://other.example.com/\u202egnp.exe/", "https://other.example.com/a\x1b[31mred/",
           "https://other.example.com/<img src=x onerror=alert(1)>", "https://other.example.com/x\n\n**bold** [l](http://e.example)/")


def test_the_query_of_an_added_agent_is_in_no_report_and_in_no_request(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    secret, plain = "https://other.example.com/card.json", "http://plain.example.com/a"
    repo, env = request_repo(make_repo, tmp_path, listing(BILLING), listing(BILLING, f"{secret}?token=tok3n&x=1", f"{plain}?key=tok3n"))
    script(fake, refuse_all)
    code, texts = every_output(run_cli, repo, env, tmp_path / "out")
    report = json.loads(texts["json"])
    assert code == 1 and refusals(report) == [(CALL, plain), (CALL, secret), (ADMISSION, plain), (ADMISSION, secret)]
    assert {a_call(secret, NOT_LISTED)[1], a_call(plain, NOT_HTTPS)[1]} <= {row["evidence"] for row in report["findings"]}
    assert [name for name, text in texts.items() if "tok3n" in text] == []
    assert "tok3n" not in json.dumps([request[3] for request in fake.requests])


def test_an_address_made_to_be_read_as_markup_stays_text_in_every_report(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo, env = request_repo(make_repo, tmp_path, listing(BILLING), listing(BILLING, *HOSTILE))
    script(fake, refuse_all)
    code, texts = every_output(run_cli, repo, env, tmp_path / "out")
    report = json.loads(texts["json"])
    counts = {rule: len([1 for name, _ in refusals(report) if name == rule]) for rule in (CALL, ADMISSION, UNIDENTIFIED)}
    # an address no identity can be made of is refused by the policy, and the gate says that it cannot judge it
    assert code == 1 and report["errors"] == [] and counts == {CALL: 7, ADMISSION: 4, UNIDENTIFIED: 3}
    assert set(FORMATS) >= set(texts) >= {"text", "markdown", "html"}
    for name in ("text", "markdown", "html"):
        assert [mark for mark in ("\x1b", "\u202e") if mark in texts[name]] == [], name
    assert inert_problems(texts["html"]) == [] and "&lt;script&gt;alert(1)" in texts["html"]
    outside_code = re.sub(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)", "", texts["markdown"])
    assert "other.example.com" in texts["markdown"]
    assert [mark for mark in ("<script", "<img", "https://evil.example", "**bold**") if mark in outside_code] == []
