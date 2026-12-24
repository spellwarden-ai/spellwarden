"""1.47.0: a delegation policy on a pull or merge request: the agents the request adds to `a2a.agents`, and what they are judged by.

Everything that judges comes from the base revision: the policy, the trusted keys, the agents that are fetched. The request's own
settings file is read for one thing, the addresses it adds, and those are judged and never opened. Each test guards against one
of these faults: a request that adds a forbidden call and passes, a request that changes what judges it, a connection to an
address a request chose, and a request that fails for something it did not change. Nothing here opens a connection."""
from __future__ import annotations

import json
import socket
from dataclasses import replace
from datetime import date
from pathlib import Path

import jsonschema
import pytest
from a2a_cards import card_bytes, clean_card
from a2a_wire import PUBLIC_IP, Wire
from conftest import cyclonedx_problems, write_tree
from test_a2a_probe import FORK, REQUEST, card_routes, signed
from test_a2a_run import CONFIG, SCHEMA, WELL_KNOWN
from test_base_revision import codes, commit, merge_request, notice, pull_request, two_commits
from test_base_revision import scan as scan_again
from test_delegation_run import (BILLING, ENDPOINT, ES256_KEY, HERE, JWKS, MCP, NOT_HTTPS, NOT_LISTED, NOT_NAMED, OTHER_KEY, POLICY,
                                 REPOSITORY, a_call, delegations, judge_here, of_the_policy, on_push, policy_of, settings_of)
from test_outputs import make_report
from test_rules_a2a_delegation import policy_agent
from test_statement_identities import identify

from spellwarden_cli import delegation, net, run
from spellwarden_cli.output import cyclonedx
from spellwarden_cli.report import AgentReport, Notice
from spellwarden_cli.settings import A2a, Settings
from spellwarden_scan.identity import agent_identity
from spellwarden_scan.packs import validate_delegation

ARCHIVE = "https://archive.example.com/"  # the card address of `policy_agent("archive")`
OTHER = "https://other.example.com/"  # an agent no policy here lists, unless a request writes one that does
ON_REQUEST = replace(REQUEST, repository_identity=REPOSITORY)
ON_FORK = replace(FORK, repository_identity=REPOSITORY)
BASE = {CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent("archive"), policy_agent())}


# --- builders ---------------------------------------------------------------------------------------------------------

def on_request(tmp_path: Path, base: str | None) -> dict[str, str]:
    """The environment of a pull request in GitHub Actions, which names the repository by its server too."""
    return {**pull_request(tmp_path, base), "GITHUB_SERVER_URL": "https://github.com"}


def on_merge_request(_tmp_path: Path, base: str) -> dict[str, str]:
    return {**merge_request(base), "CI_PROJECT_URL": "https://gitlab.com/acme/agents"}


def scan(run_cli, repo: Path, env: dict | None, *args: str) -> tuple[int, dict]:
    code, report = scan_again(run_cli, repo, env, *args)
    jsonschema.validate(report, SCHEMA)
    return code, report


def said_of(report: dict) -> dict[str, tuple[str, str | None, bool]]:
    """What the report says of each agent: the policy's value, why its card was not read, and whether it counts."""
    return {entry["item"].partition(":")[2]: (entry["delegation"], entry["skip_reason"], entry["counts_toward_exit"])
            for entry in report["agents"]}


def calls_refused(report: dict) -> list[tuple[str, str]]:
    return [(row["rule_id"], row["evidence"]) for row in of_the_policy(report)]


def reads(monkeypatch) -> list[str]:
    """Counts the reads of the request's own mapping, which still happen."""
    seen: list[str] = []
    read = delegation.request_a2a

    def counted(root: str) -> dict:
        seen.append(root)
        return read(root)

    monkeypatch.setattr(delegation, "request_a2a", counted)
    return seen


# --- what a request adds ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("environment", [on_request, on_merge_request])
def test_a_request_that_adds_an_agent_outside_the_policy_fails(run_cli, make_repo, tmp_path, environment):
    repo, base = two_commits(make_repo, tmp_path, BASE, {CONFIG: settings_of(BILLING, OTHER)})
    code, report = scan(run_cli, repo, environment(tmp_path, base))
    [finding] = report["findings"]
    assert code == 1 and report["errors"] == []
    assert (finding["rule_id"], finding["severity"], finding["item"]) == ("SW-A2A-020", "high", f"a2a-agent:{OTHER}")
    assert finding["evidence"] == f"a2a.agents: {OTHER}: {NOT_LISTED}"
    assert (finding["location"]["path"], finding["location"]["line"]) == (CONFIG, None)
    assert said_of(report) == {BILLING: ("allowed_unchecked", "probe_off", False), OTHER: ("not_allowed", "from_request", True)}
    added = next(entry for entry in report["agents"] if entry["skip_reason"] == "from_request")
    assert (added["item"], added["source"], added["status"], added["path_form"]) == (
        f"a2a-agent:{OTHER}", "remote", "skipped", "well_known")
    assert (added["fetch"], added["fail_reason"], added["signatures"], added["checklist"]) == (None, None, [], [])
    # `--probe` would fetch the base's agent alone
    assert notice(report, "a2a_agents_need_probe")["message"].startswith("1 remote agents named in a2a.agents were not fetched")


def test_the_notice_about_the_settings_names_what_is_read_from_the_request(run_cli, make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, BASE, {CONFIG: settings_of(BILLING, OTHER)})
    _code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert notice(report, "settings_from_base")["message"].endswith(f"once it is merged. {delegation.REQUEST_AGENTS_READ.format('the delegation policy')}")


def test_without_a_policy_the_notice_about_the_settings_is_the_one_of_1_46_0(run_cli, make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {CONFIG: settings_of(BILLING, policy=None)}, {CONFIG: settings_of(BILLING, OTHER, policy=None)})
    _code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert notice(report, "settings_from_base")["message"].endswith("once it is merged.")


def test_a_request_that_adds_an_agent_of_the_policy_passes_and_says_that_the_card_was_not_read(run_cli, make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, BASE, {CONFIG: settings_of(BILLING, ARCHIVE)})
    code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert code == 0 and report["findings"] == [] and report["errors"] == []
    assert said_of(report) == {BILLING: ("allowed_unchecked", "probe_off", False),
                               ARCHIVE: ("allowed_unchecked", "from_request", True)}


def test_an_agent_of_the_base_fails_the_push_and_not_a_request_that_did_not_add_it(run_cli, make_repo, tmp_path):
    """A policy that grew stricter lands on the next push, never on the open requests."""
    files = {CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent("archive"))}
    repo, base = two_commits(make_repo, tmp_path, files, {"README.md": "a request about something else\n"})
    code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert code == 0 and calls_refused(report) == [a_call(BILLING, NOT_LISTED)]
    assert said_of(report) == {BILLING: ("not_allowed", "probe_off", False)}
    code, report = scan(run_cli, repo, on_push(tmp_path))
    assert code == 1 and calls_refused(report) == [a_call(BILLING, NOT_LISTED)]
    assert said_of(report) == {BILLING: ("not_allowed", "probe_off", True)}


def test_a_request_that_takes_an_agent_out_is_still_shown_the_bases_list(run_cli, make_repo, tmp_path):
    files = {CONFIG: settings_of(BILLING, OTHER), POLICY: policy_of(policy_agent())}
    repo, base = two_commits(make_repo, tmp_path, files, {CONFIG: settings_of(BILLING)})
    code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert code == 0 and calls_refused(report) == [a_call(OTHER, NOT_LISTED)]
    assert {reason for _value, reason, _counts in said_of(report).values()} == {"probe_off"}


def test_what_a_card_of_the_base_agent_says_does_not_fail_a_request(tmp_path, monkeypatch):
    Wire(monkeypatch, {**card_routes("billing.example.com", body=signed("es256-jku")), **JWKS})
    strict = policy_of(policy_agent(skills=["pay"], signing_key=OTHER_KEY), kinds=("mtls",))
    for context, code in ((ON_REQUEST, 0), (HERE, 1)):
        report = judge_here(tmp_path, BILLING, policy=strict, probe=True, context=context, files={CONFIG: settings_of(BILLING)})
        assert [rule for rule, _evidence in delegations(report)] == ["SW-A2A-022", "SW-A2A-023", "SW-A2A-021"]
        assert report.exit_code() == code and report.errors == ()


@pytest.mark.parametrize("listed", [False, True])
def test_an_address_that_differs_in_its_query_alone_is_an_agent_of_its_own(run_cli, make_repo, tmp_path, listed):
    """The two are one item of the report, and what was accepted or allowed for the first one never covers the second."""
    address = "https://agents.example.com/card.json"
    policy = policy_of(policy_agent(card_url=f"{address}?tenant=a") if listed else policy_agent())
    repo = make_repo(tmp_path / "repo", {CONFIG: settings_of(f"{address}?tenant=a"), POLICY: policy})
    base = commit(repo, {})
    head = {CONFIG: settings_of(f"{address}?tenant=a", f"{address}?tenant=b")}
    if not listed:
        [accepted] = scan(run_cli, repo, on_push(tmp_path))[1]["findings"]
        base = commit(repo, {".spellwarden/baseline.yml": (
            f"version: 1\naccepted:\n  - fingerprint: \"{accepted['fingerprint']}\"\n    rule: SW-A2A-020\n"
            "    reason: Ours.\n    added: 2026-11-30\n    expires: 2026-12-30\n")})
        assert scan(run_cli, repo, on_push(tmp_path))[0] == 0
    commit(repo, head)
    code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert code == 1 and {row["item"] for row in report["findings"]} == {f"a2a-agent:{address}"}
    assert sorted(row["suppressed"] for row in report["findings"]) == ([False] if listed else [False, True])
    assert [(entry["skip_reason"], entry["counts_toward_exit"]) for entry in report["agents"]] == [
        ("probe_off", False), ("from_request", True)]


def test_an_added_http_agent_is_a_call_the_policy_refuses_and_no_other_finding(run_cli, make_repo, tmp_path):
    address = "http://tools.example.com/"
    repo, base = two_commits(make_repo, tmp_path, BASE, {CONFIG: settings_of(BILLING, address)})
    code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert code == 1 and [row["rule_id"] for row in report["findings"]] == ["SW-A2A-020"]
    assert calls_refused(report) == [a_call(address, NOT_HTTPS)]
    assert said_of(report)[address] == ("not_allowed", "from_request", True)


def test_a_repository_whose_only_agent_is_the_one_the_request_adds_has_agent_content(run_cli, make_repo, tmp_path):
    files = {CONFIG: settings_of(), POLICY: policy_of(policy_agent())}
    repo, base = two_commits(make_repo, tmp_path, files, {"README.md": "nothing about agents\n"})
    assert "no_agent_content" in codes(scan(run_cli, repo, on_request(tmp_path, base))[1]["notices"])
    commit(repo, {CONFIG: settings_of(BILLING)})
    code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert code == 0 and said_of(report) == {BILLING: ("allowed_unchecked", "from_request", True)}
    assert not {"no_agent_content", "a2a_agents_need_probe"} & set(codes(report["notices"]))


# --- what a request cannot change -------------------------------------------------------------------------------------

@pytest.mark.parametrize("environment", [on_request, on_merge_request])
@pytest.mark.parametrize("names", [{"policy": POLICY, "keys": "keys.json"}, {"policy": "mine.json", "keys": "my-keys.json"}])
def test_a_request_is_judged_by_the_policy_and_the_keys_of_the_base(run_cli, make_repo, tmp_path, monkeypatch, environment, names):
    """The request writes a policy that allows the agent it adds and asks for no key, and a key file of its own, in place of the
    base's files or under new names. Once it is merged they apply, which the push shows."""
    Wire(monkeypatch, card_routes("billing.example.com", body=signed("es256")))
    base_files = {CONFIG: settings_of(BILLING, keys="keys.json"), "keys.json": signed("jwks"),
                  POLICY: policy_of(policy_agent(signing_key=ES256_KEY))}
    loose = policy_of(policy_agent(), policy_agent("other"))
    repo, base = two_commits(make_repo, tmp_path, base_files, {
        CONFIG: settings_of(BILLING, OTHER, **names), names["policy"]: loose, names["keys"]: signed("jwks-stranger")})
    code, report = scan(run_cli, repo, environment(tmp_path, base), "--probe")
    assert code == 1 and calls_refused(report) == [a_call(OTHER, NOT_LISTED)] and len(report["findings"]) == 1
    assert said_of(report) == {BILLING: ("allowed", None, False), OTHER: ("not_allowed", "from_request", True)}
    [signature] = report["agents"][0]["signatures"]
    assert (signature["outcome"], signature["key_source"], signature["key_thumbprint"]) == ("verified", "keys_file", ES256_KEY)
    _code, report = scan(run_cli, repo, on_push(tmp_path), "--probe")
    assert calls_refused(report) == [] and said_of(report)[OTHER][0] == "allowed_unchecked"
    assert report["agents"][0]["signatures"][0]["outcome"] == "untrusted_key"


def test_a_request_that_takes_the_policy_out_is_judged_by_it(run_cli, make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, BASE, {CONFIG: settings_of(BILLING, OTHER, policy=None), POLICY: None})
    code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert code == 1 and calls_refused(report) == [a_call(OTHER, NOT_LISTED)]


ADDED = [OTHER, ARCHIVE, "https://10.0.0.5/", "https://169.254.169.254/latest/card.json", "http://tools.example.com/"]


def test_an_added_agent_causes_no_connection_and_no_lookup(tmp_path, monkeypatch):
    """An address a request chose is never opened and its name never looked up, whoever sent the request."""
    looked_up: list[str] = []

    def resolver(host: str) -> list[str]:
        looked_up.append(host)
        return [PUBLIC_IP]

    def system_lookup(host, *_args, **_options):
        looked_up.append(host)
        raise OSError("no lookup in a test")

    wire = Wire(monkeypatch, {**card_routes("billing.example.com", body=signed("es256-jku")), **JWKS,
                              **card_routes("other.example.com", body=signed("es256-jku")), **card_routes("archive.example.com")})
    monkeypatch.setattr(net, "default_resolver", resolver)
    monkeypatch.setattr(socket, "getaddrinfo", system_lookup)
    request = {CONFIG: settings_of(BILLING, *ADDED)}
    policy = policy_of(policy_agent("archive"), policy_agent())
    report = judge_here(tmp_path / "branch", BILLING, policy=policy, probe=True, context=ON_REQUEST, files=request)
    # the base's agent and the key set its card names, and nothing else
    assert {call["host"] for call in wire.calls} == set(looked_up) == {"billing.example.com", "agent.example.com"}
    assert {entry.item: entry.skip_reason for entry in report.agents} == {
        f"a2a-agent:{BILLING}": None, **{f"a2a-agent:{address}": "from_request" for address in ADDED}}
    assert report.exit_code() == 1 and len(delegations(report)) == 4  # each but the archive
    wire.calls.clear()
    looked_up.clear()
    report = judge_here(tmp_path / "fork", BILLING, policy=policy, probe=True, context=ON_FORK, files=request)
    assert wire.calls == [] and looked_up == [] and report.exit_code() == 1 and len(delegations(report)) == 4
    assert {entry.skip_reason for entry in report.agents} == {"fork", "from_request"}


def test_a_card_merged_first_does_not_let_the_next_request_call_as_its_agent(run_cli, make_repo, tmp_path):
    """Two changes, each harmless by itself: a card that declares the endpoint of `orders`, then the call only `orders` may make."""
    orders = policy_agent("orders", endpoint=ENDPOINT, repository="github:github.com/acme/other")
    policy = policy_of(policy_agent(callers=["agent:orders"]), orders)
    repo, first = two_commits(make_repo, tmp_path, {CONFIG: settings_of(), POLICY: policy}, {WELL_KNOWN: card_bytes(clean_card())})
    code, report = scan(run_cli, repo, on_request(tmp_path, first))
    assert code == 0 and calls_refused(report) == [] and report["agents"][0]["delegation"] == "governed"
    merged = commit(repo, {})
    commit(repo, {CONFIG: settings_of(BILLING)})
    for environment in (on_request(tmp_path, merged), on_push(tmp_path)):
        code, report = scan(run_cli, repo, environment)
        assert code == 1 and calls_refused(report) == [a_call(BILLING, NOT_NAMED)]


# --- a request whose file cannot be used -----------------------------------------------------------------------------

@pytest.mark.parametrize(("content", "message"), [
    (json.dumps({"version": 1, "a2a": [OTHER]}), "`a2a` must be a mapping"),
    (json.dumps({"version": 1, "a2a": {"agents": [OTHER], "agent": []}}), "a2a: unknown key at position 2;"),
    (settings_of(*(f"https://a{number}.example.com/" for number in range(21))), "`a2a.agents` lists 21 entries; at most 20"),
    (json.dumps({"version": 1, "a2a": None}), "`a2a` must be a mapping"),
    ("a2a: [\n", "refused (not_yaml)"),
], ids=["list", "unknown-key", "21-agents", "null", "not-yaml"])
def test_a_request_whose_a2a_mapping_is_invalid_is_incomplete_and_the_rest_is_judged(run_cli, make_repo, tmp_path, content, message):
    files = {CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent("archive")), ".mcp.json": MCP}
    repo, base = two_commits(make_repo, tmp_path, files, {CONFIG: content})
    code, report = scan(run_cli, repo, on_request(tmp_path, base))
    [error] = report["errors"]
    assert code == 2 and (error["code"], error["path"]) == ("settings_invalid", CONFIG)
    assert error["message"].startswith("the request's .spellwarden/config.yml: ") and message in error["message"]
    assert sorted(row["rule_id"] for row in report["findings"]) == ["SW-A2A-020", "SW-CFG-001"]
    assert said_of(report) == {BILLING: ("not_allowed", "probe_off", False)}  # no agent of the request


def test_no_other_key_of_the_requests_file_is_looked_at(run_cli, make_repo, tmp_path):
    head = {"version": 7, "fail-on": "sometimes", "exclude": 3, "no-such-key": 1, "a2a": {"agents": [BILLING, OTHER]}}
    repo, base = two_commits(make_repo, tmp_path, BASE, {CONFIG: json.dumps(head)})
    code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert code == 1 and report["errors"] == [] and calls_refused(report) == [a_call(OTHER, NOT_LISTED)]


# --- when the request's file is not read ------------------------------------------------------------------------------

@pytest.mark.parametrize("content", [json.dumps({"version": 1, "a2a": 3}), settings_of(OTHER)])
def test_without_a_policy_in_the_base_the_requests_file_is_not_read(run_cli, make_repo, tmp_path, monkeypatch, content):
    seen = reads(monkeypatch)
    files = {CONFIG: settings_of(BILLING, policy=None), POLICY: policy_of(policy_agent())}
    repo, base = two_commits(make_repo, tmp_path, files, {"README.md": "a request\n"})
    untouched = scan(run_cli, repo, on_request(tmp_path, base))
    commit(repo, {CONFIG: content})
    assert scan(run_cli, repo, on_request(tmp_path, base)) == untouched
    assert untouched[0] == 0 and "delegation" not in untouched[1]["agents"][0] and seen == []


def test_a_base_policy_that_cannot_be_used_reads_nothing_of_the_request(run_cli, make_repo, tmp_path, monkeypatch):
    seen = reads(monkeypatch)
    repo, base = two_commits(make_repo, tmp_path, {**BASE, POLICY: "{"}, {CONFIG: settings_of(BILLING, OTHER)})
    code, report = scan(run_cli, repo, on_request(tmp_path, base))
    assert code == 2 and [error["path"] for error in report["errors"]] == [POLICY] and seen == []
    assert [entry["item"] for entry in report["agents"]] == [f"a2a-agent:{BILLING}"]


@pytest.mark.parametrize("case", ["push", "local", "staged"])
def test_only_the_scan_of_a_request_reads_it(run_cli, make_repo, tmp_path, monkeypatch, case):
    """On a push and on a workstation the working tree is what was read already; under `--staged` the index is all that is read."""
    seen = reads(monkeypatch)
    repo, base = two_commits(make_repo, tmp_path, BASE, {CONFIG: settings_of(BILLING, OTHER)})
    env = {"push": on_push(tmp_path), "local": None, "staged": on_request(tmp_path, base)}[case]
    _code, report = scan(run_cli, repo, env, *(["--staged"] if case == "staged" else []))
    assert seen == [] and calls_refused(report) == [a_call(OTHER, NOT_LISTED)]
    assert {reason for _value, reason, _counts in said_of(report).values()} == {"probe_off"}
    scan(run_cli, repo, on_request(tmp_path, base))
    assert seen == [str(repo)]  # once, on the request


def test_a_staged_scan_of_a_request_judges_by_the_policy_file_in_the_index(run_cli, make_repo, tmp_path):
    """As it does by the settings file and the baseline there, so it is not the check that decides a merge."""
    files = {CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent(callers=["repo:github:github.com/acme/other"]))}
    repo, base = two_commits(make_repo, tmp_path, files, {POLICY: policy_of(policy_agent())})
    for args, value in (((), "not_allowed"), (("--staged",), "allowed_unchecked")):
        _code, report = scan(run_cli, repo, on_request(tmp_path, base), *args)
        assert [entry["delegation"] for entry in report["agents"]] == [value], args


def test_without_the_base_revision_there_is_no_policy_and_no_delegation_rule(run_cli, make_repo, tmp_path, monkeypatch):
    seen = reads(monkeypatch)
    repo, _base = two_commits(make_repo, tmp_path, BASE, {CONFIG: settings_of(BILLING, OTHER)})
    code, report = scan(run_cli, repo, on_request(tmp_path, None))
    assert code == 0 and report["findings"] == [] and "agents" not in report and seen == []
    assert "base_unavailable" in codes(report["notices"])


def test_a_settings_file_named_on_the_command_line_does_not_decide_the_agents_of_a_request(run_cli, make_repo, tmp_path):
    files = {**BASE, "ci/scan.yml": settings_of("https://named.example.com/", policy=None)}
    repo, base = two_commits(make_repo, tmp_path, files, {CONFIG: settings_of(BILLING, OTHER)})
    code, report = scan(run_cli, repo, on_request(tmp_path, base), "--config", str(repo / "ci" / "scan.yml"))
    assert code == 1 and set(said_of(report)) == {BILLING, OTHER}
    assert [(row["evidence"], row["location"]["path"]) for row in report["findings"]] == [(a_call(OTHER, NOT_LISTED)[1], CONFIG)]


def test_a_context_nobody_gave_is_read_from_the_environment(tmp_path):
    """A caller of `run.scan` may leave `context` out: what the CI variables call a request is one."""
    root = write_tree(tmp_path / "repo", {CONFIG: settings_of(BILLING, OTHER)})
    a2a = A2a(agents=(BILLING,), policy=POLICY, policy_bytes=policy_of(policy_agent()).encode())
    options = run.ScanOptions(root=str(root), settings=Settings(a2a=a2a), as_of=date(2026, 12, 1), env=on_request(tmp_path, "a" * 40))
    report = run.scan(options)
    assert delegations(report) == [a_call(OTHER, NOT_LISTED)] and report.exit_code() == 1


# --- the two functions ------------------------------------------------------------------------------------------------

def test_an_agent_is_added_when_its_address_is_not_the_bases(tmp_path):
    """Compared as the policy compares them, so another spelling of an address of the base is no added agent. An address that has
    no identity (a tab in the host) is compared as text."""
    odd, odder = "https://t.exa\tmple.com/", "https://u.exa\tmple.com/"
    assert agent_identity(odd) is agent_identity(odder) is None
    base = ["https://a.example.com/", "https://c.example.com/card.json?x=1&y=2", odd]
    listed = ["https://d.example.com/", "https://A.example.com:443/.well-known/agent-card.json",
              "https://c.example.com/card.json?y=2&x=1", odd, "https://b.example.com/", odder,
              "https://b.example.com/.well-known/agent-card.json", odder, "https://c.example.com/card.json?x=1",
              "http://a.example.com/"]
    write_tree(tmp_path, {CONFIG: settings_of(*listed)})
    errors: list[Notice] = []
    assert delegation.added_agents(base, str(tmp_path), errors) == (
        "https://d.example.com/", "https://b.example.com/", odder, "https://c.example.com/card.json?x=1", "http://a.example.com/")
    # a base revision that could not be read gives no agents, so each one of the request is an added one
    assert len(delegation.added_agents((), str(tmp_path), errors)) == 8 and errors == []


def test_a_request_without_a_file_or_with_one_that_cannot_be_read_adds_nothing(tmp_path):
    errors: list[Notice] = []
    assert delegation.added_agents([BILLING], str(tmp_path), errors) == () and errors == []
    write_tree(tmp_path, {CONFIG: "a2a: 3\n"})
    assert delegation.added_agents([BILLING], str(tmp_path), errors) == ()
    [error] = errors
    assert (error.code, error.path) == ("settings_invalid", CONFIG)
    assert error.message.startswith("the request's .spellwarden/config.yml: `a2a` must be a mapping")


def test_the_report_of_an_added_agent():
    direct = "https://agents.example.com/card.json?tenant=b"
    assert delegation.added_reports([direct, OTHER]) == [
        AgentReport("a2a-agent:https://agents.example.com/card.json", "remote", "direct", "skipped", skip_reason="from_request"),
        AgentReport(f"a2a-agent:{OTHER}", "remote", "well_known", "skipped", skip_reason="from_request")]
    [first, second] = delegation.added_reports([direct, OTHER])
    assert (first.url, second.url) == (direct, OTHER) and first.counts_toward_exit and second.counts_toward_exit
    assert (first.document, first.origin, first.result) == (None, None, None)


def test_an_added_agent_in_the_other_reports(tmp_path):
    """It is one more service of the CycloneDX document and one more card the statement could not name. An agent of the base and an
    added one can be one item, and then the finding still names one of the two."""
    address = "https://agents.example.com/card.json"
    of_the_base = AgentReport(f"a2a-agent:{address}", "remote", "direct", "skipped", skip_reason="probe_off",
                              counts_toward_exit=False, url=f"{address}?tenant=a")
    policy = validate_delegation(json.loads(policy_of(policy_agent(card_url=f"{address}?tenant=a"))))
    agents, findings = delegation.judge([of_the_base, *delegation.added_reports([f"{address}?tenant=b"])], policy, REPOSITORY,
                                        CONFIG, [])
    assert [(entry.delegation, entry.skip_reason) for entry in agents] == [
        ("allowed_unchecked", "probe_off"), ("not_allowed", "from_request")]
    text = cyclonedx.render(replace(make_report(), agents=tuple(agents), findings=tuple(findings)))
    document = json.loads(text)
    assert cyclonedx_problems(document) == []
    services = [service for service in document["services"] if service["bom-ref"].startswith("agent:")]
    assert [service["bom-ref"] for service in services] == [f"agent:a2a-agent:{address}", f"agent:a2a-agent:{address}:2"]
    for service in services:
        assert service["endpoints"] == [address]
        assert {"name": "spellwarden:status", "value": "skipped"} in service["properties"]
    [vulnerability] = document["vulnerabilities"]
    [affected] = vulnerability["affects"]
    assert affected["ref"] in {service["bom-ref"] for service in services}
    _found, identities = identify(tmp_path, {"README.md": "x\n"}, agents=agents)
    assert ("agent-card", address, "from_request") in identities.unidentified and identities.items == ()
    assert "tenant" not in text and "tenant" not in repr(identities)
