"""1.47.0: a delegation policy in connected mode, in whole runs against the scripted API: the organisation's pack holds the policy,
the server says which repository the run is of, and the results go to the organisation.

Each test guards against one of these faults: a repository that is judged by its own policy file and not by the organisation's, a
repository that takes another one's name through a variable of its job, a request that passes because its base could not be read,
and a repository whose organisation sets no policy that sees a change. What the pass says of a call or a card is in
`tests/cli/test_delegation_run.py`, what a request adds in `tests/cli/test_delegation_request.py`."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from a2a_cards import card_bytes, clean_card
from conftest import (EXCHANGE_PATH, KEY_PATH, SCANS_PATH, connected_github, connected_gitlab, orgs_answer, policy_answer, scan_json,
                      session_answer)
from test_a2a_run import CONFIG, SCHEMA, WELL_KNOWN
from test_base_revision import commit, two_commits
from test_connected_policy import ID_TOKEN, env_of, notice, serve
from test_connected_upload import key_env, unlisted_fields, validate_fields
from test_delegation_request import OTHER, calls_refused, said_of
from test_delegation_run import BILLING, ENDPOINT, NOT_LISTED, NOT_NAMED, POLICY, a_call, policy_of, settings_of
from test_rules_a2a_delegation import policy_agent

from spellwarden_cli.delegation import REQUEST_AGENTS_READ
from spellwarden_cli.settings import A2A_POLICY_MAX
from spellwarden_scan.packs import ENFORCEMENT_IDS, make_pack_document

HERE = "gitlab:gitlab.com/acme/tools"  # what the variables of `env_of` say, and the server's reading of the run in `serve`
IGNORED = {"code": "a2a_policy_ignored", "path": "",
           "message": "The organisation's pack sets the delegation policy; a2a.policy is not used."}
NEEDS_SCANNER = [{"id": "delegation", "why": "needs_scanner", "version": "1.47.0"}]


# --- builders ---------------------------------------------------------------------------------------------------------

def served(*policy_agents: dict, gate: dict | None = None) -> dict:
    """The answer to the policy request of an organisation whose pack holds a delegation policy with these agents."""
    return policy_answer(gate=gate, document=make_pack_document(
        pack_id="a" * 32, name="Organisation rules", version="2.0", description="", rules=dict.fromkeys(ENFORCEMENT_IDS, True),
        org_rules=[], delegation=json.loads(policy_of(*policy_agents))))


def scan(run_cli, repo: Path, env: dict, *args: str) -> tuple[int, dict]:
    code, report, _out, err = scan_json(run_cli, repo, env, *args)
    assert report is not None, err
    jsonschema.validate(report, SCHEMA)
    return code, report


def codes_of(report: dict) -> list[str]:
    """The codes of the notices, without the word on the upload that every run here ends with."""
    return [entry["code"] for entry in report["notices"] if entry["code"] != "uploaded"]


def uploaded(fake) -> dict:
    """The one body the run sent. The server takes a body the shared field table describes."""
    [body] = [sent for _method, path, _headers, sent in fake.requests if path == SCANS_PATH]
    assert [problem for problem in validate_fields(body) if problem.startswith("report.")] == []
    assert not any(path.startswith("report.agents") for path in unlisted_fields(body))
    return body["report"]


def values(report: dict) -> dict[str, str | None]:
    return {entry["item"].partition(":")[2]: entry["delegation"] for entry in report["agents"]}


# --- the organisation's policy ----------------------------------------------------------------------------------------

def test_the_organisations_policy_judges_the_calls_and_the_cards_of_a_repository(run_cli, make_repo, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, served(policy_agent(), policy_agent("invoices", endpoint=ENDPOINT)))
    repo = make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING, OTHER, policy=None), WELL_KNOWN: card_bytes(clean_card())})
    code, report = scan(run_cli, repo, env_of())
    assert code == 1 and report["errors"] == [] and calls_refused(report) == [a_call(OTHER, NOT_LISTED)]
    [finding] = [row for row in report["findings"] if row["rule_id"] == "SW-A2A-020"]
    assert (finding["severity"], finding["item"], finding["location"]["path"]) == ("high", f"a2a-agent:{OTHER}", CONFIG)
    assert report["connected"]["policy"]["delegation"] is True and "a2a_policy_ignored" not in codes_of(report)
    said = {BILLING: "allowed_unchecked", OTHER: "not_allowed", WELL_KNOWN: "governed"}
    assert values(report) == said
    # the organisation gets the same: the value of each agent, the finding and the exit code
    body = uploaded(fake)
    assert values(body) == said and calls_refused(body) == [a_call(OTHER, NOT_LISTED)] and body["exit_code"] == 1
    assert body["connected"]["policy"]["delegation"] is True


def test_a_repository_whose_calls_the_organisation_allows_passes(run_cli, make_repo, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, served(policy_agent(callers=[f"repo:{HERE}"])))
    code, report = scan(run_cli, make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING, policy=None)}), env_of())
    assert code == 0 and report["findings"] == [] and values(uploaded(fake)) == {BILLING: "allowed_unchecked"}


@pytest.mark.parametrize(("server_says", "refused"), [
    (HERE, True), ("gitlab:gitlab.com/Acme/Storefront", False), ("gitlab:gitlab.com/acme/orders", False)])
def test_the_caller_is_the_repository_the_server_read_from_the_run(run_cli, make_repo, tmp_path, api_double, server_says, refused):
    """The variables of the job name `acme/tools` in every case. The last two are callers of the agent, one by its name and one as
    the repository an agent of the policy is built from."""
    fake, _ = api_double
    fake.script("POST", EXCHANGE_PATH, 201, session_answer(run={"identity": server_says, "event": "push"}))  # answers first
    serve(fake, served(policy_agent(callers=["agent:orders", "repo:gitlab:gitlab.com/acme/storefront"]),
                       policy_agent("orders", repository="gitlab:gitlab.com/acme/orders")))
    code, report = scan(run_cli, make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING, policy=None)}), env_of())
    assert report["connected"]["run"]["identity"] == server_says
    assert (code, calls_refused(report)) == ((1, [a_call(BILLING, NOT_NAMED)]) if refused else (0, []))
    assert values(report) == {BILLING: "not_allowed" if refused else "allowed_unchecked"}


def test_a_variable_of_the_job_does_not_make_a_repository_a_caller(run_cli, make_repo, tmp_path, api_double):
    fake, _ = api_double
    fake.script("POST", EXCHANGE_PATH, 201, session_answer(run={"identity": HERE, "event": "push"}))
    serve(fake, served(policy_agent(callers=["repo:gitlab:gitlab.com/acme/storefront"])))
    repo = make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING, policy=None)})
    code, report = scan(run_cli, repo, env_of(CI_PROJECT_URL="https://gitlab.com/acme/storefront"))
    assert code == 1 and calls_refused(report) == [a_call(BILLING, NOT_NAMED)]


def test_with_a_key_the_caller_is_the_repository_of_the_job(run_cli, make_repo, tmp_path, api_double):
    """A key says which organisation a run belongs to and not which repository: the server reads none, so the CI variables do."""
    fake, _ = api_double
    fake.script("GET", KEY_PATH, 200, orgs_answer())
    serve(fake, served(policy_agent(callers=["repo:github:github.com/acme/tools"])))
    code, report = scan(run_cli, make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING, policy=None)}), key_env(tmp_path))
    assert report["connected"]["credential"] == "key" and "a2a_caller_unknown" not in codes_of(report)
    assert code == 0 and values(report) == {BILLING: "allowed_unchecked"}


# --- the repository's own policy file ---------------------------------------------------------------------------------

@pytest.mark.parametrize("own", [policy_of(policy_agent()), "not json", policy_of(policy_agent()) + " " * A2A_POLICY_MAX, None],
                         ids=["allows the call", "not JSON", "over the limit", "absent"])
def test_the_repositorys_own_policy_file_is_not_used(run_cli, make_repo, tmp_path, api_double, own):
    fake, _ = api_double
    serve(fake, served(policy_agent("archive")))
    files = {CONFIG: settings_of(BILLING), **({POLICY: own} if own is not None else {})}
    code, report = scan(run_cli, make_repo(tmp_path / "repo", files), env_of())
    assert code == 1 and calls_refused(report) == [a_call(BILLING, NOT_LISTED)] and report["errors"] == []
    assert notice(report, "a2a_policy_ignored") == IGNORED and codes_of(report).count("a2a_policy_ignored") == 1
    assert "a2a_policy_missing" not in codes_of(report)


# --- an organisation without a policy ---------------------------------------------------------------------------------

@pytest.mark.parametrize("skipped", [[], NEEDS_SCANNER], ids=["a pack without one", "one this scanner is not sent"])
def test_a_served_pack_without_a_policy_runs_no_delegation_rule(run_cli, make_repo, tmp_path, api_double, skipped):
    """Also when the repository's own file forbids the call: it does not take the place of what the organisation did not set."""
    fake, _ = api_double
    answer = policy_answer([], skipped=skipped)
    assert answer["policy"]["document"]["schema"] == 1
    serve(fake, answer)
    repo = make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING, policy=None)})
    code, report = scan(run_cli, repo, env_of())
    assert code == 0 and report["findings"] == [] and report["errors"] == []
    assert codes_of(report) == ["a2a_agents_need_probe", *(["org_rules_skipped"] if skipped else [])]
    assert report["connected"]["policy"]["skipped"] == skipped and "delegation" not in report["connected"]["policy"]
    assert [("delegation" in entry, entry["status"]) for entry in report["agents"]] == [(False, "skipped")]
    assert values(uploaded(fake)) == {BILLING: None}  # sent as null

    fake.requests.clear()
    serve(fake, answer)
    commit(repo, {CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent("archive"))})
    code, own = scan(run_cli, repo, env_of())
    assert code == 0 and own["findings"] == [] and own["errors"] == [] and own["agents"] == report["agents"]
    assert notice(own, "a2a_policy_ignored") == IGNORED
    assert [entry for entry in own["notices"] if entry["code"] != "a2a_policy_ignored"] == report["notices"]


# --- a request --------------------------------------------------------------------------------------------------------

def on_merge_request(base: str) -> dict[str, str]:
    return connected_gitlab(SPELLWARDEN_ORG="acme", SPELLWARDEN_ID_TOKEN=ID_TOKEN, CI_PIPELINE_SOURCE="merge_request_event",
                            CI_MERGE_REQUEST_IID="5", CI_MERGE_REQUEST_SOURCE_PROJECT_ID="42", CI_MERGE_REQUEST_DIFF_BASE_SHA=base)


def test_a_request_is_judged_by_the_organisations_policy_and_fails_for_what_it_adds(run_cli, make_repo, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, served(policy_agent("archive")))
    repo, base = two_commits(make_repo, tmp_path, {CONFIG: settings_of(BILLING, policy=None)}, {"README.md": "something else\n"})
    code, report = scan(run_cli, repo, on_merge_request(base))
    assert code == 0 and calls_refused(report) == [a_call(BILLING, NOT_LISTED)]  # the base's call: the next push fails
    assert said_of(report) == {BILLING: ("not_allowed", "probe_off", False)}
    serve(fake, served(policy_agent("archive")))
    commit(repo, {CONFIG: settings_of(BILLING, OTHER), POLICY: policy_of(policy_agent("other"))})  # with a policy of its own
    code, report = scan(run_cli, repo, on_merge_request(base))
    assert code == 1 and calls_refused(report) == [a_call(BILLING, NOT_LISTED), a_call(OTHER, NOT_LISTED)]
    assert said_of(report) == {BILLING: ("not_allowed", "probe_off", False), OTHER: ("not_allowed", "from_request", True)}


def test_the_policy_and_the_registry_read_the_requests_file_and_say_so_once(run_cli, make_repo, tmp_path, api_double):
    """Both judge the agents of the request's own file. One notice names both, and a file neither can read is one error, without
    the address: it is uploaded."""
    fake, _ = api_double
    both = served(policy_agent(), gate={"agents": True})
    serve(fake, both)
    repo, base = two_commits(make_repo, tmp_path, {CONFIG: settings_of(policy=None)}, {"README.md": "something else\n"})
    _code, report = scan(run_cli, repo, on_merge_request(base))
    [said] = [entry["message"] for entry in report["notices"] if entry["code"] == "settings_from_base"]
    assert said.endswith(REQUEST_AGENTS_READ.format("the delegation policy and the private registry"))
    serve(fake, both)
    commit(repo, {CONFIG: settings_of("https://deploy:hunter2@agent.example.com/", policy=None)})
    code, report = scan(run_cli, repo, on_merge_request(base))
    [error] = report["errors"]
    assert code == 2 and error["code"] == "settings_invalid" and "`a2a.agents`: an address holds userinfo" in error["message"]
    assert "hunter2" not in json.dumps(report)


def on_pull_request_without_a_base(tmp_path: Path) -> dict[str, str]:
    payload = {"pull_request": {"number": 7, "head": {"repo": {"full_name": "acme/tools"}}}, "repository": {"default_branch": "main"}}
    return connected_github(tmp_path, "pull_request", payload, SPELLWARDEN_ORG="acme", SPELLWARDEN_ID_TOKEN=ID_TOKEN)


@pytest.mark.parametrize("environment", [on_pull_request_without_a_base, lambda _tmp_path: on_merge_request("f" * 40)],
                         ids=["no base named", "a base the checkout does not have"])
def test_without_a_readable_base_every_agent_of_the_requests_file_counts(run_cli, make_repo, tmp_path, api_double, environment):
    """What was there before cannot be told from what the request adds, so a call the policy forbids fails either way."""
    fake, _ = api_double
    serve(fake, served(policy_agent()))
    repo, _base = two_commits(make_repo, tmp_path, {CONFIG: settings_of(BILLING, OTHER, policy=None)}, {"README.md": "x\n"})
    code, report = scan(run_cli, repo, environment(tmp_path))
    assert "base_unavailable" in codes_of(report) and report["connected"]["run"]["kind"] == "request"
    assert code == 1 and calls_refused(report) == [a_call(OTHER, NOT_LISTED)] and report["errors"] == []
    assert said_of(report) == {BILLING: ("allowed_unchecked", "from_request", True), OTHER: ("not_allowed", "from_request", True)}
    body = uploaded(fake)
    assert {entry["skip_reason"] for entry in body["agents"]} == {"from_request"}
    assert values(body) == {BILLING: "allowed_unchecked", OTHER: "not_allowed"}


# --- a run that could not connect -------------------------------------------------------------------------------------

def test_a_run_that_falls_back_to_free_mode_is_judged_by_the_repositorys_file(run_cli, make_repo, tmp_path, api_double):
    fake, _ = api_double
    fake.script("POST", EXCHANGE_PATH, 503, {"error": "internal"}, times=2)
    repo = make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING, OTHER), POLICY: policy_of(policy_agent(callers=[f"repo:{HERE}"]))})
    code, report = scan(run_cli, repo, env_of())
    assert "connected" not in report and "connected_fallback" in codes_of(report) and "a2a_policy_ignored" not in codes_of(report)
    assert code == 1 and calls_refused(report) == [a_call(OTHER, NOT_LISTED)] and report["errors"] == []
    assert values(report) == {BILLING: "allowed_unchecked", OTHER: "not_allowed"}
