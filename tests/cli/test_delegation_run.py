"""1.47.0: a delegation policy in a scan. Which policy is in force, who the repository is as a caller, what the report says of each
agent, and what fails the build, on a push and on a workstation.

What each test guards against is one of three faults: a call the policy forbids that passes, content that was not read shown as
allowed, and a change for a repository that sets no policy. What the pass itself says of a card is in
`tests/test_rules_a2a_delegation.py`. Nothing here opens a connection: a remote agent answers over the scripted wire."""
from __future__ import annotations

import gc
import json
import weakref
from dataclasses import replace
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest
from a2a_cards import card_bytes, clean_card
from a2a_wire import Wire
from test_a2a_probe import FORK, JSON, PUSH, agent, card_routes, codes, signed
from test_a2a_probe import scan as scan_here
from test_a2a_run import CONFIG, WELL_KNOWN
from test_a2a_run import scan as scan_repository
from test_base_revision import push
from test_base_revision import scan as scan_again
from test_rules_a2a_delegation import policy_agent

from spellwarden_cli import a2a_probe, agents, delegation, jws, probing, run
from spellwarden_cli.ci import LOCAL
from spellwarden_cli.output import FORMATS
from spellwarden_cli.output.attestation import _notice_class
from spellwarden_cli.report import Notice, to_json_dict
from spellwarden_cli.settings import A2A_POLICY_MAX, A2a, Settings
from spellwarden_scan import validate_pack
from spellwarden_scan.a2a import CAPS, parse_agent_card
from spellwarden_scan.packs import DelegationPolicy, validate_delegation
from spellwarden_scan.rules.a2a import DELEGATION_RULE_IDS

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
A2A_REPOSITORY = FIXTURES / "repos" / "a2a" / "repo"
POLICY = "policy.json"
REPOSITORY = "github:github.com/acme/agents"  # the repository of `on_push`
HERE = replace(PUSH, repository_identity=REPOSITORY)
BILLING = "https://billing.example.com/"  # the card address of `policy_agent()`
BILLING_CARD = card_routes("billing.example.com")
JWKS = {"https://agent.example.com/.well-known/jwks.json": (200, JSON, signed("jwks"))}  # what the card `es256-jku` names
ENDPOINT = "https://agent.example.com/a2a"  # the interface address of `clean_card()`
ES256_KEY = next(jws.jwk_thumbprint(key) for key in jws.load_jwks(signed("jwks"), max_keys=jws.KEYS_MAX).keys if key.kid == "es256")
OTHER_KEY = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbW"

NOT_LISTED = "not in the delegation policy"
NOT_HTTPS = "the policy names agents by https address only"
NOT_NAMED = "the policy does not name this repository among its callers"


# --- builders ---------------------------------------------------------------------------------------------------------

def policy_of(*policy_agents: dict, kinds: tuple[str, ...] = ("oauth2",), max_chain: int | None = None) -> str:
    """The text of a policy file. The clean card signs in with OAuth 2.0, which it accepts."""
    return json.dumps({"max_chain": max_chain, "accept_identities": list(kinds), "agents": list(policy_agents)})


def settings_of(*urls: str, policy: str | None = POLICY, **more) -> str:
    """The text of `.spellwarden/config.yml`; JSON is YAML too."""
    mapping = {"agents": list(urls), **({"policy": policy} if policy is not None else {}), **more}
    return json.dumps({"version": 1, "a2a": mapping})


def judge_here(tmp_path, *urls: str, policy: str, context=HERE, probe: bool = False, files: dict | None = None, **a2a):
    """A scan in this process of a repository that calls the agents `urls`, under `policy`."""
    a2a = A2a(agents=urls, policy=POLICY, policy_bytes=policy.encode(), **a2a)
    return scan_here(tmp_path, a2a=a2a, context=context, probe=probe, files=files)


def on_push(tmp_path: Path) -> dict[str, str]:
    """The environment of a push in GitHub Actions, which names the repository by its server too."""
    return {**push(tmp_path), "GITHUB_SERVER_URL": "https://github.com"}


def of_the_policy(report: dict) -> list[dict]:
    """The findings about the policy of a report read back from JSON. The clean card is unsigned, which is a finding of its own."""
    return [row for row in report["findings"] if row["rule_id"] in DELEGATION_RULE_IDS]


def delegations(report) -> list[tuple[str, str]]:
    """The rule and the evidence of each finding about the policy."""
    return [(row.finding.rule_id, row.finding.evidence) for row in report.findings if row.finding.rule_id in DELEGATION_RULE_IDS]


def said(report, code: str) -> list[tuple[str, str]]:
    return [(notice.path, notice.message) for notice in report.notices if notice.code == code]


def a_call(address: str, reason: str) -> tuple[str, str]:
    return ("SW-A2A-020", f"a2a.agents: {address}: {reason}")


def outputs_of(run_cli, repo: Path, *args: str, env: dict | None = None) -> dict[str, str]:
    """The same scan as text, Markdown, HTML and JSON, without the escapes Markdown and HTML write."""
    shown = {}
    for name in ("text", "markdown", "html", "json"):
        code, out, err = run_cli(["scan", str(repo), "--format", name, "--no-telemetry", *args], env=env or {})
        assert code == 0 and out, err
        shown[name] = " ".join(out.replace("\\", "").split())
    return shown


# --- a call of the repository -----------------------------------------------------------------------------------------

def test_a_call_the_policy_does_not_list_fails_the_build(run_cli, make_repo, tmp_path):
    files = {CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent("archive"))}
    code, report, _ = scan_repository(run_cli, make_repo, tmp_path, files, env=on_push(tmp_path))
    [finding] = report["findings"]
    assert code == 1 and report["errors"] == []
    assert (finding["rule_id"], finding["severity"], finding["item"]) == ("SW-A2A-020", "high", f"a2a-agent:{BILLING}")
    assert finding["location"]["path"] == CONFIG and finding["location"]["line"] is None
    assert finding["evidence"] == f"a2a.agents: {BILLING}: {NOT_LISTED}"
    [entry] = report["agents"]
    assert (entry["delegation"], entry["status"], entry["counts_toward_exit"]) == ("not_allowed", "skipped", True)
    code, report = scan_again(run_cli, tmp_path / "repo", on_push(tmp_path), "--fail-on", "critical")
    assert code == 0 and [row["rule_id"] for row in report["findings"]] == ["SW-A2A-020"]


def test_an_allowed_call_passes_and_is_allowed_only_once_the_card_was_read(run_cli, make_repo, tmp_path, monkeypatch):
    Wire(monkeypatch, BILLING_CARD)
    files = {CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent(callers=[f"repo:{REPOSITORY}"]))}
    code, report, _ = scan_repository(run_cli, make_repo, tmp_path, files, env=on_push(tmp_path))
    assert code == 0 and report["findings"] == [] and report["agents"][0]["delegation"] == "allowed_unchecked"
    assert [entry["code"] for entry in report["notices"] if entry["code"].startswith("a2a_")] == ["a2a_agents_need_probe"]
    code, report = scan_again(run_cli, tmp_path / "repo", on_push(tmp_path), "--probe")
    assert code == 0 and of_the_policy(report) == [] and report["agents"][0]["delegation"] == "allowed"


ORDERS = {"callers": ["agent:orders"]}


@pytest.mark.parametrize(("policy", "reason"), [
    ([policy_agent()], None),
    ([policy_agent(callers=[f"repo:{REPOSITORY}"])], None),
    ([policy_agent(callers=["repo:github:github.com/Acme/Agents"])], None),  # a repository is one in any case of its name
    ([policy_agent(callers=["repo:github:github.com/acme/other"])], NOT_NAMED),
    ([policy_agent(**ORDERS), policy_agent("orders", repository=REPOSITORY)], None),
    ([policy_agent(**ORDERS), policy_agent("orders", repository="github:github.com/Acme/Agents")], None),
    ([policy_agent(**ORDERS), policy_agent("orders", repository="github:github.com/acme/other")], NOT_NAMED),
    ([policy_agent(**ORDERS), policy_agent("orders")], NOT_NAMED),  # an agent no repository is named for
    ([policy_agent(), policy_agent("orders", repository=REPOSITORY)], NOT_NAMED),  # `*` is a caller outside the policy
    ([], "not_governed"),  # a policy that names no agent governs no call
])
def test_who_may_call_an_agent(tmp_path, policy, reason):
    report = judge_here(tmp_path, BILLING, policy=policy_of(*policy))
    if reason in (None, "not_governed"):
        assert delegations(report) == [] and report.exit_code() == 0
        assert agent(report).delegation == ("allowed_unchecked" if reason is None else "not_governed")
    else:
        assert delegations(report) == [a_call(BILLING, reason)] and report.exit_code() == 1
        assert agent(report).delegation == "not_allowed"


def test_an_http_entry_is_not_allowed_whatever_the_policy_lists(tmp_path):
    report = judge_here(tmp_path, "http://localhost:9000/", policy=policy_of(policy_agent()))
    assert delegations(report) == [a_call("http://localhost:9000/", NOT_HTTPS)]
    assert (agent(report).delegation, agent(report).skip_reason) == ("not_allowed", "not_https")


def test_the_address_is_compared_as_the_policy_reads_it(tmp_path):
    """The query in another order, the host in capitals and the default port name the same agent; another query does not."""
    policy = policy_of(policy_agent(card_url="https://billing.example.com/card.json?a=1&b=2"))
    listed = ["https://BILLING.example.com:443/card.json?b=2&a=1", "https://billing.example.com/card.json?a=1"]
    report = judge_here(tmp_path, *listed, policy=policy)
    assert sorted(entry.delegation for entry in report.agents) == ["allowed_unchecked", "not_allowed"]
    assert delegations(report) == [a_call("https://billing.example.com/card.json", NOT_LISTED)]


def test_a_finding_points_at_the_settings_file_that_lists_the_agents(run_cli, make_repo, tmp_path):
    files = {"ci/scan.yml": settings_of(BILLING), POLICY: policy_of(policy_agent("archive"))}
    repo = make_repo(tmp_path / "repo", files)
    code, report = scan_again(run_cli, repo, on_push(tmp_path), "--config", str(repo / "ci" / "scan.yml"))
    assert code == 1 and [row["location"]["path"] for row in report["findings"]] == ["ci/scan.yml"]


def test_a_context_nobody_gave_is_read_from_the_environment(tmp_path):
    """A caller of `run.scan` may leave `context` out; the repository is then the one the CI variables name."""
    a2a = A2a(agents=(BILLING,), policy=POLICY, policy_bytes=policy_of(policy_agent(callers=[f"repo:{REPOSITORY}"])).encode())
    (tmp_path / "repo").mkdir()
    options = run.ScanOptions(root=str(tmp_path / "repo"), settings=Settings(a2a=a2a), as_of=date(2026, 12, 1), env=on_push(tmp_path))
    assert agent(run.scan(options)).delegation == "allowed_unchecked"


def test_a_repository_that_lists_its_own_agent(run_cli, make_repo, tmp_path):
    """The repository that builds an agent of the policy is that agent as a caller, and an agent is no caller of itself. It is let
    through by its own name among the callers, or by an acceptance in the baseline."""
    own = {"repository": REPOSITORY, "endpoint": None}
    files = {CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent(**own))}
    code, report, _ = scan_repository(run_cli, make_repo, tmp_path / "refused", files, env=on_push(tmp_path))
    [finding] = report["findings"]
    assert (code, finding["rule_id"], finding["severity"]) == (1, "SW-A2A-020", "high")
    assert finding["evidence"] == f"a2a.agents: {BILLING}: {NOT_NAMED}" and report["agents"][0]["delegation"] == "not_allowed"
    accepted = ("version: 1\naccepted:\n"
                f"  - fingerprint: \"{finding['fingerprint']}\"\n    rule: SW-A2A-020\n    reason: The agent calls itself.\n"
                "    added: 2026-11-30\n    expires: 2026-12-30\n")
    (tmp_path / "refused" / "repo" / ".spellwarden" / "baseline.yml").write_text(accepted, encoding="utf-8")
    code, report = scan_again(run_cli, tmp_path / "refused" / "repo", on_push(tmp_path))
    assert code == 0 and [(row["rule_id"], row["suppressed"]) for row in report["findings"]] == [("SW-A2A-020", True)]
    assert report["agents"][0]["delegation"] == "not_allowed"  # accepted, and still what the policy says
    named = policy_of(policy_agent(**own, callers=[f"repo:{REPOSITORY}"]))
    code, report, _ = scan_repository(run_cli, make_repo, tmp_path / "named", {**files, POLICY: named}, env=on_push(tmp_path))
    assert code == 0 and report["findings"] == [] and report["agents"][0]["delegation"] == "allowed_unchecked"


# --- the card of a remote agent ---------------------------------------------------------------------------------------

def test_a_remote_card_is_judged_by_its_skills_its_sign_in_and_its_key(tmp_path, monkeypatch):
    Wire(monkeypatch, {**card_routes("billing.example.com", body=signed("es256-jku")), **JWKS})
    strict = policy_agent(skills=["pay"], signing_key=OTHER_KEY)
    report = judge_here(tmp_path, BILLING, policy=policy_of(strict, kinds=("mtls",)), probe=True)
    assert delegations(report) == [
        ("SW-A2A-022", "/securityRequirements/0: accepts oauth2 only"),
        ("SW-A2A-023", "signatures: not signed by the named key (other_key)"),
        ("SW-A2A-021", "skills[summarise]: not among the skills the policy allows")]
    assert {(row.item, row.finding.location.path) for row in report.findings} == {(f"a2a-agent:{BILLING}", CONFIG)}
    assert agent(report).delegation == "allowed" and report.exit_code() == 1  # the call is allowed; what the card says is not


def test_a_remote_card_signed_by_the_named_key_is_allowed_and_the_report_names_the_key(tmp_path, monkeypatch):
    Wire(monkeypatch, {**card_routes("billing.example.com", body=signed("es256-jku")), **JWKS})
    report = judge_here(tmp_path, BILLING, policy=policy_of(policy_agent(signing_key=ES256_KEY)), probe=True)
    assert delegations(report) == [] and report.exit_code() == 0
    [entry] = to_json_dict(report)["agents"]
    assert entry["delegation"] == "allowed" and entry["signatures"][0]["key_thumbprint"] == ES256_KEY


def test_an_unsigned_card_that_takes_an_api_key_only(tmp_path, monkeypatch):
    card = clean_card()
    card["securitySchemes"] = {"key": {"apiKeySecurityScheme": {"location": "header", "name": "X-Key"}}}
    card["securityRequirements"] = [{"schemes": {"key": {"list": []}}}]
    Wire(monkeypatch, card_routes("billing.example.com", body=card_bytes(card)))
    report = judge_here(tmp_path, BILLING, policy=policy_of(policy_agent(signing_key=ES256_KEY)), probe=True)
    assert sorted(delegations(report)) == [("SW-A2A-022", "/securityRequirements/0: accepts api_key only"),
                                           ("SW-A2A-023", "signatures: not signed by the named key (unsigned)")]


def test_a_skill_anyone_can_call_beside_one_that_asks_for_a_sign_in_fails_the_build(run_cli, make_repo, tmp_path, monkeypatch):
    """The card asks for nothing and one of its skills does, so SW-A2A-007 does not report it. The skill the policy allows is open."""
    [skill] = clean_card()["skills"]
    card = {**clean_card(), "skills": [{**skill, "id": "closed", "securityRequirements": clean_card()["securityRequirements"]},
                                       {**skill, "id": "open"}]}
    del card["securityRequirements"]
    address = "https://agent.example.com/"
    Wire(monkeypatch, card_routes(body=card_bytes(card)))
    policy = policy_of(policy_agent(card_url=address, endpoint=ENDPOINT, skills=["closed", "open"]))
    remote = {CONFIG: settings_of(address), POLICY: policy}
    own = {CONFIG: settings_of(), POLICY: policy, WELL_KNOWN: card_bytes(card)}
    for name, files, value in (("remote", remote, "allowed"), ("own", own, "governed")):
        code, report, _ = scan_repository(run_cli, make_repo, tmp_path / name, files, "--probe", env=on_push(tmp_path))
        assert [(row["rule_id"], row["severity"], row["evidence"]) for row in report["findings"]
                if row["severity"] in ("high", "critical")] == [
            ("SW-A2A-022", "high", "/skills/1: accepts a caller without authentication")], name
        assert code == 1 and report["errors"] == [] and report["agents"][0]["delegation"] == value, name
        assert "SW-A2A-007" not in [row["rule_id"] for row in report["findings"]], name


def test_a_sixth_signature_does_not_turn_the_check_of_the_key_off(run_cli, make_repo, tmp_path, monkeypatch):
    """The scanner reads five signatures of a card. The remote agent chooses how many it sends, and those five decide."""
    address = "https://agent.example.com/"
    card = json.loads(signed("es256-jku"))
    card["signatures"] *= CAPS["signatures"] + 1
    Wire(monkeypatch, {**card_routes(body=card_bytes(card)), **JWKS})
    for key, expected in ((OTHER_KEY, ["signatures: not signed by the named key (other_key)"]), (ES256_KEY, [])):
        files = {CONFIG: settings_of(address), POLICY: policy_of(policy_agent(card_url=address, signing_key=key))}
        code, report, _ = scan_repository(run_cli, make_repo, tmp_path / key, files, "--probe", env=on_push(tmp_path))
        assert [(row["rule_id"], row["severity"], row["evidence"]) for row in report["findings"]] == [
            ("SW-A2A-023", "high", evidence) for evidence in expected]
        assert code == len(expected) and report["errors"] == []
        assert report["agents"][0]["delegation"] == "allowed_unchecked"  # the sixth was not read


def test_a_missing_key_file_is_a_card_the_named_key_did_not_sign(tmp_path, monkeypatch):
    """The key file is the repository's own: one that is not there never makes the check pass."""
    Wire(monkeypatch, card_routes("billing.example.com", body=signed("es256")))
    report = judge_here(tmp_path, BILLING, policy=policy_of(policy_agent(signing_key=ES256_KEY)), probe=True, keys="keys.json")
    assert delegations(report) == [("SW-A2A-023", "signatures: not signed by the named key (not_verified)")]
    assert "a2a_keys_missing" in codes(report) and report.exit_code() == 1


def test_a_key_file_that_is_no_key_set_stays_the_error_it_is(tmp_path, monkeypatch):
    Wire(monkeypatch, card_routes("billing.example.com", body=signed("es256")))
    report = judge_here(tmp_path, BILLING, policy=policy_of(policy_agent(signing_key=ES256_KEY)), probe=True,
                        keys="keys.json", keys_bytes=b"[]")
    assert delegations(report) == [] and agent(report).delegation == "not_judged" and report.exit_code() == 2
    assert [(error.code, error.path) for error in report.errors] == [("settings_invalid", "keys.json")]


def test_a_signature_this_machine_cannot_check_is_not_judged_and_the_scan_is_incomplete(tmp_path, monkeypatch):
    def refuse(*_args):
        raise jws.CheckUnavailable("ImportError: no cryptography")

    monkeypatch.setattr(jws, "usable", refuse)
    monkeypatch.setattr(agents, "_UNAVAILABLE", [])
    Wire(monkeypatch, {**card_routes("billing.example.com", body=signed("es256-jku")), **JWKS})
    report = judge_here(tmp_path, BILLING, policy=policy_of(policy_agent(signing_key=ES256_KEY)), probe=True)
    assert delegations(report) == [] and agent(report).delegation == "not_judged"
    assert [error.code for error in report.errors] == ["signature_check_unavailable"] and report.exit_code() == 2


@pytest.mark.parametrize(("card", "routes", "code", "words"), [
    ("es256-jku", {"https://agent.example.com/.well-known/jwks.json": (500, {}, b"")}, "a2a_keys_unavailable",
     "could not be used (http_status); the signature was not verified"),
    ("es256", {}, "a2a_signature_unverified", "this card is signed but its signature was not verified"),
])
def test_a_key_set_that_was_not_read_is_not_judged_and_every_output_says_so(run_cli, make_repo, tmp_path, monkeypatch, card, routes,
                                                                            code, words):
    """A key set is content of the agent's side: its outage never fails the build and never reads as a pass."""
    address = "https://agent.example.com/"
    Wire(monkeypatch, {**card_routes(body=signed(card)), **routes})
    files = {CONFIG: settings_of(address), POLICY: policy_of(policy_agent(card_url=address, signing_key=ES256_KEY))}
    exit_code, report, _ = scan_repository(run_cli, make_repo, tmp_path, files, "--probe", env=on_push(tmp_path))
    assert exit_code == 0 and report["findings"] == [] and report["agents"][0]["delegation"] == "not_judged"
    assert [entry["path"] for entry in report["notices"] if entry["code"] == code] == [f"a2a-agent:{address}"]
    for name, text in outputs_of(run_cli, tmp_path / "repo", "--probe", env=on_push(tmp_path)).items():
        assert words in text, name
    (tmp_path / "repo" / CONFIG).write_text(settings_of(address, policy=None), encoding="utf-8")
    without = outputs_of(run_cli, tmp_path / "repo", "--probe", env=on_push(tmp_path))
    assert words in without["json"] and words not in without["markdown"]  # without a policy that report lists what it listed


def test_a_remote_card_that_was_cut_is_never_allowed_and_the_cut_changes_no_exit_code(tmp_path, monkeypatch):
    def card_with(count: int) -> bytes:
        skill = clean_card()["skills"][0]
        return card_bytes({**clean_card(), "skills": [{**skill, "id": f"s{number}"} for number in range(count)]})

    wire = Wire(monkeypatch, card_routes("billing.example.com", body=card_with(CAPS["skills"])))
    policy = policy_of(policy_agent())
    whole = judge_here(tmp_path, BILLING, policy=policy, probe=True)
    assert agent(whole).delegation == "allowed" and "findings_truncated" not in codes(whole)
    wire.routes.update(card_routes("billing.example.com", body=card_with(CAPS["skills"] + 1)))
    cut = judge_here(tmp_path, BILLING, policy=policy, probe=True)
    assert agent(cut).delegation == "allowed_unchecked" and "findings_truncated" in codes(cut)
    assert (whole.exit_code(), cut.exit_code()) == (0, 0) and cut.errors == ()


def test_an_agent_whose_card_was_not_fetched_is_still_known_by_its_address(tmp_path, monkeypatch):
    """However the fetch ended, the call is judged, and nothing says that the card was checked."""
    allowed, other = policy_of(policy_agent()), policy_of(policy_agent("archive"))
    wire = Wire(monkeypatch)  # every address answers 404
    fork = replace(FORK, repository_identity=REPOSITORY)
    for name, status, reason, options in (("probe_off", "skipped", "probe_off", {}),
                                          ("fork", "skipped", "fork", {"probe": True, "context": fork}),
                                          ("failed", "failed", None, {"probe": True}),
                                          ("budget", "skipped", "budget", {"probe": True})):
        if name == "budget":
            monkeypatch.setattr(probing, "BUDGET_SECONDS", 0.0)
        entry = agent(judge_here(tmp_path / name, BILLING, policy=allowed, **options))
        assert (entry.status, entry.skip_reason, entry.delegation) == (status, reason, "allowed_unchecked"), name
        refused = judge_here(tmp_path / name, BILLING, policy=other, **options)
        assert agent(refused).delegation == "not_allowed" and delegations(refused) == [a_call(BILLING, NOT_LISTED)], name
    assert {call["host"] for call in wire.calls} == {"billing.example.com"}


# --- a run that does not know its repository --------------------------------------------------------------------------

def test_a_local_run_says_that_it_cannot_judge_a_call_that_depends_on_the_repository(run_cli, make_repo, tmp_path):
    address = "https://billing.example.com/card.json"
    files = {CONFIG: settings_of(f"{address}?tenant=a"),
             POLICY: policy_of(policy_agent(card_url=f"{address}?tenant=a", callers=[f"repo:{REPOSITORY}"]))}
    code, report, _ = scan_repository(run_cli, make_repo, tmp_path, files)
    assert code == 0 and report["findings"] == [] and report["agents"][0]["delegation"] == "not_judged"
    [notice] = [entry for entry in report["notices"] if entry["code"] == "a2a_caller_unknown"]
    assert notice["path"] == f"a2a-agent:{address}"
    assert notice["message"] == (
        f"Could not check the call to {address}: whether the policy allows it depends on the repository, and this run does not know "
        "the repository. Run in CI, where the repository is known, to check this call.")
    for name, output in outputs_of(run_cli, tmp_path / "repo").items():
        assert notice["message"] in output, name


def test_a_local_run_does_not_call_an_agent_allowed_that_the_ci_run_refuses(run_cli, make_repo, tmp_path, monkeypatch):
    """Any caller may call `billing`, and the policy says which repository builds `orders`. That may be this one, which `*` does not
    cover, so the run that does not know its repository says so instead of allowing the call."""
    Wire(monkeypatch, BILLING_CARD)
    policy = policy_of(policy_agent(), policy_agent("orders", repository=REPOSITORY, endpoint=None))
    files = {CONFIG: settings_of(BILLING), POLICY: policy}
    for probe in ((), ("--probe",)):
        code, report, _ = scan_repository(run_cli, make_repo, tmp_path, files, *probe)
        assert code == 0 and of_the_policy(report) == [] and report["agents"][0]["delegation"] == "not_judged"
        assert [entry["path"] for entry in report["notices"] if entry["code"] == "a2a_caller_unknown"] == [f"a2a-agent:{BILLING}"]
        code, report = scan_again(run_cli, tmp_path / "repo", on_push(tmp_path), *probe)
        assert code == 1 and [row["evidence"] for row in of_the_policy(report)] == [f"a2a.agents: {BILLING}: {NOT_NAMED}"]
        assert "a2a_caller_unknown" not in [entry["code"] for entry in report["notices"]]


def test_a_local_run_judges_what_does_not_depend_on_the_repository(tmp_path):
    report = judge_here(tmp_path, BILLING, "https://other.example.com/", policy=policy_of(policy_agent()), context=LOCAL)
    assert {entry.item: entry.delegation for entry in report.agents} == {
        f"a2a-agent:{BILLING}": "allowed_unchecked", "a2a-agent:https://other.example.com/": "not_allowed"}
    assert "a2a_caller_unknown" not in codes(report) and report.exit_code() == 1


# --- the cards of the repository --------------------------------------------------------------------------------------

def test_a_card_that_declares_a_policy_agents_endpoint_gives_no_caller_name(tmp_path):
    """A card is the repository's own text, so committing one never makes the repository the agent it describes: only the policy
    says which repository builds an agent."""
    calls_billing = {"files": {WELL_KNOWN: card_bytes(clean_card())}}
    orders = policy_agent("orders", endpoint=ENDPOINT, callers=["*"])
    report = judge_here(tmp_path, BILLING, policy=policy_of(policy_agent(**ORDERS), orders), **calls_billing)
    assert delegations(report) == [a_call(BILLING, NOT_NAMED)] and report.exit_code() == 1
    assert agent(report, "a2a-card:").delegation == "governed"  # it is the card of an agent of the policy, and no more than that
    bound = policy_of(policy_agent(**ORDERS), {**orders, "repository": REPOSITORY})
    report = judge_here(tmp_path, BILLING, policy=bound, **calls_billing)
    assert delegations(report) == [] and agent(report, "a2a-agent:").delegation == "allowed_unchecked"


def test_a_card_of_the_repository_is_judged_as_the_agent_whose_endpoint_it_declares(run_cli, make_repo, tmp_path):
    content = card_bytes(clean_card())
    files = {WELL_KNOWN: content, "other/.well-known/agent-card.json": card_bytes({**clean_card(), "supportedInterfaces": [
        {"url": "https://other.example.com/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}]}),
        CONFIG: settings_of(), POLICY: policy_of(policy_agent("invoices", endpoint=ENDPOINT, skills=["pay"]))}
    code, report, _ = scan_repository(run_cli, make_repo, tmp_path, files, env=on_push(tmp_path))
    assert {entry["item"]: entry["delegation"] for entry in report["agents"]} == {
        f"a2a-card:{WELL_KNOWN}": "governed", "a2a-card:other/.well-known/agent-card.json": "not_governed"}
    [finding] = of_the_policy(report)
    line = content.decode().splitlines().index('      "id": "summarise",')  # the line of the skill's opening brace, from 1
    assert (finding["rule_id"], finding["severity"], finding["item"]) == ("SW-A2A-021", "medium", f"a2a-card:{WELL_KNOWN}")
    assert (finding["location"]["path"], finding["location"]["line"]) == (WELL_KNOWN, line)
    assert code == 0  # medium, under the default threshold
    assert scan_again(run_cli, tmp_path / "repo", on_push(tmp_path), "--fail-on", "medium")[0] == 1
    code, report = scan_again(run_cli, tmp_path / "repo", on_push(tmp_path), "--preset", "strict")  # a preset sees the finding too
    assert code == 1 and [row["severity"] for row in of_the_policy(report)] == ["high"]


def test_a_finding_on_a_card_in_tests_is_marked_as_one(tmp_path):
    report = judge_here(tmp_path, policy=policy_of(policy_agent("invoices", endpoint=ENDPOINT, skills=["pay"])),
                        files={"tests/agents/.well-known/agent-card.json": card_bytes(clean_card())})
    assert [row.in_tests for row in report.findings if row.finding.rule_id == "SW-A2A-021"] == [True]


def test_findings_past_the_limit_are_counted_in_a_notice(tmp_path):
    skill = clean_card()["skills"][0]
    card = {**clean_card(), "skills": [{**skill, "id": f"s{number}"} for number in range(25)]}
    report = judge_here(tmp_path, policy=policy_of(policy_agent("invoices", endpoint=ENDPOINT, skills=["pay"])),
                        files={WELL_KNOWN: card_bytes(card)})
    assert len(delegations(report)) == 20
    assert said(report, "findings_truncated") == [(f"a2a-card:{WELL_KNOWN}", "5 more findings were not kept")]


def test_a_card_that_cannot_be_read_is_not_judged(tmp_path):
    """It may be the card of an agent of the policy, so it is never shown as outside the policy."""
    report = judge_here(tmp_path, policy=policy_of(policy_agent("invoices", endpoint=ENDPOINT)), files={WELL_KNOWN: b'{"name": '})
    assert agent(report).delegation == "not_judged" and report.exit_code() == 1
    assert [row.finding.rule_id for row in report.findings] == ["SW-A2A-018"]


TWO_HOSTS = ("an address of this agent card has a backslash before its path. URL readers disagree about the host of such an address, so it was "
             "not compared with the delegation policy. Write the address with slashes only.")


def test_a_card_whose_address_names_no_one_host_is_said_in_every_output(run_cli, make_repo, tmp_path):
    card = clean_card()
    card["supportedInterfaces"][0]["url"] = ENDPOINT.replace("https://", "https://elsewhere.example.com\\@")
    files = {CONFIG: settings_of(), WELL_KNOWN: card_bytes(card),
             POLICY: policy_of(policy_agent("invoices", endpoint=ENDPOINT, skills=["pay"]))}
    code, report, _ = scan_repository(run_cli, make_repo, tmp_path, files, env=on_push(tmp_path))
    assert code == 0 and of_the_policy(report) == [] and report["agents"][0]["delegation"] == "not_judged"
    [notice] = [entry for entry in report["notices"] if entry["code"] == "a2a_card_not_checked"]
    assert (notice["path"], notice["message"]) == (f"a2a-card:{WELL_KNOWN}", TWO_HOSTS)
    for name, output in outputs_of(run_cli, tmp_path / "repo", env=on_push(tmp_path)).items():
        assert TWO_HOSTS in output, name
    # a statement about the card says that a part of the item was not judged, and blames no other party for it
    assert _notice_class(Notice("a2a_card_not_checked", f"a2a-card:{WELL_KNOWN}", TWO_HOSTS)) == "content"
    assert _notice_class(Notice("a2a_card_not_checked", f"a2a-agent:{BILLING}", "")) == "remote"


def test_the_agent_this_repository_builds_without_a_card_here_is_named_in_every_output(run_cli, make_repo, tmp_path):
    files = {CONFIG: settings_of(), "README.md": "agents\n",
             POLICY: policy_of(policy_agent(name="Billing helper", endpoint="https://billing.example.com/a2a", repository=REPOSITORY))}
    code, report, _ = scan_repository(run_cli, make_repo, tmp_path, files, env=on_push(tmp_path))
    text = ("The delegation policy says this repository builds Billing helper, but no agent card here declares its endpoint "
            "https://billing.example.com/a2a, so its skills and sign-in were not checked in this run.")
    [notice] = [entry for entry in report["notices"] if entry["code"] == "a2a_policy_agent_card_missing"]
    assert code == 0 and report["findings"] == [] and (notice["path"], notice["message"]) == ("", text)
    for name, output in outputs_of(run_cli, tmp_path / "repo", env=on_push(tmp_path)).items():
        assert text in output, name


@pytest.mark.parametrize(("changes", "context", "names"), [
    ({"repository": REPOSITORY}, HERE, ["Agent billing", "Agent stock"]),
    ({"repository": "github:github.com/Acme/Agents"}, HERE, ["Agent billing", "Agent stock"]),
    ({"repository": "github:github.com/acme/other"}, HERE, []),
    ({"repository": None}, HERE, []),
    ({"repository": REPOSITORY}, PUSH, []),  # a run that does not know its repository
    ({"repository": REPOSITORY, "endpoint": None}, HERE, []),  # nothing a card could declare
])
def test_which_agents_are_missing_a_card(tmp_path, changes, context, names):
    """The repository holds the card of `invoices` alone, in another spelling of its endpoint."""
    built = [policy_agent(name, **{"endpoint": f"https://{name}.example.com/a2a", **changes}) for name in ("billing", "stock")]
    policy = policy_of(*built,
                       policy_agent("zinvoices", repository=REPOSITORY, endpoint="https://agent.example.com:443/a2a"))
    report = judge_here(tmp_path, policy=policy, context=context, files={WELL_KNOWN: card_bytes(clean_card())})
    messages = [message for _path, message in said(report, "a2a_policy_agent_card_missing")]
    assert [message.split(" builds ")[1].split(",")[0] for message in messages] == names
    assert agent(report).delegation == "governed"


def test_the_markdown_report_lists_at_most_25_and_shows_the_policys_text_as_text(tmp_path):
    name = "[Pay](https://pay.example.com) <b>now</b>"
    own = [policy_agent(f"a{number:02}", name=name, endpoint=f"https://a{number:02}.example.com/a2a", repository=REPOSITORY)
           for number in range(27)]
    report = judge_here(tmp_path, policy=policy_of(*own))
    assert len(said(report, "a2a_policy_agent_card_missing")) == 27
    text = FORMATS["markdown"](report)
    section = text.split("**Not checked against the delegation policy:**\n\n")[1].split("\n\n")[0].split("\n")
    assert len(section) == 26 and section[-1] == "- and 2 more in the JSON report"
    assert all(line.startswith("- a2a_policy_agent_card_missing: The delegation policy says") for line in section[:-1])
    assert r"\[Pay\](https://pay.example.com)" in text and "[Pay](" not in text and "<b>" not in text


def test_a_card_fetched_from_the_agent_is_no_card_here(tmp_path, monkeypatch):
    """The repository lists the agent it builds, and the card served for it declares the endpoint: the repository still holds none."""
    address = "https://agent.example.com/"
    Wire(monkeypatch, card_routes())
    own = policy_agent(card_url=address, endpoint=ENDPOINT, repository=REPOSITORY, callers=[f"repo:{REPOSITORY}"])
    report = judge_here(tmp_path, address, policy=policy_of(own), probe=True)
    assert agent(report).delegation == "allowed" and "a2a_policy_agent_card_missing" in codes(report)


# --- the policy file --------------------------------------------------------------------------------------------------

def test_a_policy_file_that_is_not_there_is_a_notice_and_no_rule_runs(run_cli, make_repo, tmp_path):
    files = {CONFIG: settings_of(BILLING, policy="deploy/policy.json")}
    code, report, _ = scan_repository(run_cli, make_repo, tmp_path, files, env=on_push(tmp_path))
    assert code == 0 and report["findings"] == [] and report["errors"] == [] and "delegation" not in report["agents"][0]
    assert [(entry["path"], entry["message"]) for entry in report["notices"] if entry["code"] == "a2a_policy_missing"] == [
        ("deploy/policy.json", "a2a.policy names deploy/policy.json, which is not in the revision read, so no delegation rule ran.")]


MCP = json.dumps({"mcpServers": {"plain": {"url": "http://mcp.example.com/mcp"}}})  # SW-CFG-001, high
CHAIN = policy_of(policy_agent("a", callers=["*"]), policy_agent("b", callers=["agent:a"]), max_chain=1)


@pytest.mark.parametrize(("content", "message"), [
    (b"\xff\xfe{}", "a2a.policy: policy.json: refused (not_utf8)"),
    (b"\xef\xbb\xbf{}", "a2a.policy: policy.json: refused (bom)"),
    (b"", "a2a.policy: policy.json: refused (not_json)"),
    (b'{"max_chain": null,}', "a2a.policy: policy.json: refused (not_json)"),
    (b'{"max_chain": null, "max_chain": 1}', "a2a.policy: policy.json: refused (duplicate_key)"),
    (b'{"max_chain": ' + b"9" * 5000 + b"}", "a2a.policy: policy.json: refused (not_json)"),
    (b"[" * 5000, "a2a.policy: policy.json: refused (too_deep)"),
    (b" " * (A2A_POLICY_MAX + 1), "a2a.policy: policy.json is over 262144 bytes"),
    (b"[]", "a2a.policy: policy.json: The delegation block is an object with exactly the keys"),
    (policy_of(policy_agent(), kinds=("password",)).encode(), "a2a.policy: policy.json: The accepted identities are"),
    (CHAIN.encode(), "a2a.policy: policy.json: The agents this pack allows can form a chain of 2 calls (outside, a, b), longer "
                     "than the limit of 1."),
])
def test_a_policy_file_that_cannot_be_read_never_becomes_no_policy(run_cli, make_repo, tmp_path, content, message):
    files = {CONFIG: settings_of(BILLING), POLICY: content, ".mcp.json": MCP}
    code, report, _ = scan_repository(run_cli, make_repo, tmp_path, files, env=on_push(tmp_path))
    assert code == 2 and [(error["code"], error["path"]) for error in report["errors"]] == [("settings_invalid", POLICY)]
    assert report["errors"][0]["message"].startswith(message)
    assert [row["rule_id"] for row in report["findings"]] == ["SW-CFG-001"]  # the rest of the scan still ran
    assert "delegation" not in report["agents"][0] and "a2a_policy_missing" not in [n["code"] for n in report["notices"]]


def test_a_policy_file_behind_a_link_out_of_the_repository_is_an_error(run_cli, make_repo, tmp_path):
    repo = make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING)})
    (tmp_path / "outside.json").write_text(policy_of(policy_agent()), encoding="utf-8")
    (repo / POLICY).symlink_to(tmp_path / "outside.json")
    code, report = scan_again(run_cli, repo, on_push(tmp_path))
    assert code == 2 and [(error["code"], error["path"]) for error in report["errors"]] == [("settings_invalid", POLICY)]
    assert report["errors"][0]["message"].startswith("a2a.policy: policy.json cannot be read")


# --- a repository without a policy ------------------------------------------------------------------------------------

def test_a_repository_without_a_policy_reports_what_it_reported(run_cli, make_repo, tmp_path):
    code, out, _ = run_cli(["scan", str(A2A_REPOSITORY), "--format", "json", "--no-telemetry"], env=on_push(tmp_path))
    report = json.loads(out)
    assert code == 0 and len(report["agents"]) == 2 and report["agents"][1]["signature_status"] == "verified"
    assert "delegation" not in out and "key_thumbprint" not in out
    files = {WELL_KNOWN: card_bytes(clean_card()), POLICY: policy_of(policy_agent("invoices", endpoint=ENDPOINT, skills=["pay"])),
             ".mcp.json": MCP}
    never = scan_repository(run_cli, make_repo, tmp_path / "never", {**files, CONFIG: settings_of(BILLING, policy=None)})
    judged = scan_repository(run_cli, make_repo, tmp_path / "removed", {**files, CONFIG: settings_of(BILLING)})
    assert {"SW-A2A-020", "SW-A2A-021"} <= {row["rule_id"] for row in judged[1]["findings"]}
    removed = scan_repository(run_cli, make_repo, tmp_path / "removed", {CONFIG: settings_of(BILLING, policy=None)})
    assert removed[:2] == never[:2] and never[0] == 1 and never[1]["findings"]


def test_no_report_keeps_a_parsed_card(tmp_path, monkeypatch):
    """A parsed card is some seven times its text, so it is held from the reading to the end of the pass, and only for a policy."""
    Wire(monkeypatch, BILLING_CARD)
    files = {path.relative_to(A2A_REPOSITORY).as_posix(): path.read_bytes() for path in A2A_REPOSITORY.rglob("*") if path.is_file()}
    runs = {"local": {"probe": False}, "probe": {"probe": True}}
    for name, options in runs.items():
        without = scan_here(tmp_path / name, a2a=A2a(agents=(BILLING,)), context=HERE, files=files, **options)
        assert len(without.agents) == 3
        assert [(entry.url, entry.document, entry.origin, entry.delegation) for entry in without.agents] == [(None,) * 4] * 3
        judged = judge_here(tmp_path / name, BILLING, policy=policy_of(policy_agent()), files=files, **options)
        assert [entry.document for entry in judged.agents] == [None] * 3
        assert [entry.delegation for entry in judged.agents] == [
            "allowed" if options["probe"] else "allowed_unchecked", "not_governed", "not_governed"]


def test_the_parsed_cards_are_let_go_when_the_pass_is_over(tmp_path, monkeypatch):
    """Not only the finished reports: nothing of the scan holds a card while the rest of it runs."""
    parsed, alive = [], []

    def parse(path, content):
        document = parse_agent_card(path, content)
        parsed.append(weakref.ref(document))
        return document

    def baseline_step(*args, **options):
        gc.collect()
        alive.extend(card for card in parsed if card() is not None)
        return apply_baseline(*args, **options)

    apply_baseline = run.apply_baseline
    monkeypatch.setattr(agents, "parse_agent_card", parse)
    monkeypatch.setattr(a2a_probe, "parse_agent_card", parse)
    monkeypatch.setattr(run, "apply_baseline", baseline_step)
    Wire(monkeypatch, BILLING_CARD)
    report = judge_here(tmp_path, BILLING, policy=policy_of(policy_agent()), probe=True, files={WELL_KNOWN: card_bytes(clean_card())})
    assert {entry.delegation for entry in report.agents} == {"allowed", "not_governed"}  # both cards were read and judged
    assert len(parsed) >= 2 and alive == []


# --- which policy and which repository --------------------------------------------------------------------------------

def connected(document: str | None = None, session_run: dict | None = None) -> SimpleNamespace:
    """What the two functions read of a connected run: the served document and the server's reading of the run."""
    path = FIXTURES / "packs" / "valid" / f"{document or 'with-delegation'}.json"
    return SimpleNamespace(document=validate_pack(json.loads(path.read_text(encoding="utf-8"))), session=SimpleNamespace(run=session_run))


def in_force(a2a: A2a, state=None) -> tuple[DelegationPolicy | None, list[Notice], list[Notice]]:
    notices: list[Notice] = []
    errors: list[Notice] = []
    return delegation.policy_in_force(a2a, state, notices, errors), notices, errors


OWN_FILE = policy_of(policy_agent("own"))


@pytest.mark.parametrize("a2a", [A2a(policy=POLICY, policy_bytes=OWN_FILE.encode()), A2a(policy=POLICY, policy_bytes=b"not json"),
                                 A2a(policy=POLICY, policy_problem="a2a.policy: policy.json is over 262144 bytes"), A2a(policy=POLICY)])
def test_the_served_policy_is_the_one_in_force(a2a):
    ignored = Notice("a2a_policy_ignored", "", "The organisation's pack sets the delegation policy; a2a.policy is not used.")
    served = connected()
    assert served.document.delegation is not None
    assert in_force(A2a(), served) == (served.document.delegation, [], [])
    assert in_force(a2a, served) == (served.document.delegation, [ignored], [])
    # a pack without a delegation policy: what holds without a connection holds here too
    assert in_force(A2a(), connected("baseline")) == (None, [], [])
    assert in_force(a2a, connected("baseline")) == in_force(a2a)
    assert [delegation.of_the_organisation(state) for state in (served, connected("baseline"), None)] == [True, False, False]


def test_without_a_state_the_file_is_the_policy():
    policy, notices, errors = in_force(A2a(policy=POLICY, policy_bytes=OWN_FILE.encode()))
    assert policy == validate_delegation(json.loads(OWN_FILE)) and notices == [] and errors == []
    assert in_force(A2a()) == (None, [], [])
    policy, notices, errors = in_force(A2a(policy=POLICY))
    assert policy is None and [entry.code for entry in notices] == ["a2a_policy_missing"] and errors == []
    policy, notices, errors = in_force(A2a(policy=POLICY, policy_problem="a2a.policy: policy.json is over 262144 bytes"))
    assert policy is None and notices == []
    assert errors == [Notice("settings_invalid", POLICY, "a2a.policy: policy.json is over 262144 bytes")]


def test_the_identity_is_the_servers_reading_of_the_run():
    served = connected(session_run={"identity": "gitlab:gitlab.com/Acme/Tools"})
    assert delegation.repository_identity(served, HERE) == "gitlab:gitlab.com/acme/tools"
    for session_run in ({"event": "push"}, {"identity": ""}, {"identity": None}, {}, None):
        assert delegation.repository_identity(connected(session_run=session_run), HERE) == REPOSITORY
        assert delegation.repository_identity(connected(session_run=session_run), PUSH) is None
    assert delegation.repository_identity(None, replace(PUSH, repository_identity="github:github.com/Acme/Agents")) == REPOSITORY
    assert delegation.repository_identity(None, LOCAL) is None


def test_the_names_of_a_caller():
    policy = validate_delegation(json.loads(policy_of(
        policy_agent("a", repository="github:github.com/Acme/Agents"), policy_agent("b", repository="github:github.com/acme/other"),
        policy_agent("c"), policy_agent("d", repository=REPOSITORY))))
    assert delegation.caller_names(policy, REPOSITORY) == {f"repo:{REPOSITORY}", "agent:a", "agent:d"}
    assert delegation.caller_names(policy, "github:github.com/ACME/agents") == {f"repo:{REPOSITORY}", "agent:a", "agent:d"}
    assert delegation.caller_names(policy, "github:github.com/acme/third") == {"repo:github:github.com/acme/third"}
    assert delegation.caller_names(policy, None) is None
