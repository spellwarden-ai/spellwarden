"""1.47.0: the pass over a delegation policy, `evaluate_delegation` (SW-A2A-020 to SW-A2A-023). It judges the agents a scan has
already read: the calls a repository declares in `a2a.agents`, and the cards of the policy's agents, fetched or in the repository.

What each test guards against is one of two faults: a call or a card the policy forbids that is shown as allowed, and a finding
about something that was not read. The engine never verifies a signature, so the outcomes are built by hand."""
from __future__ import annotations

import json
import os
import time
from dataclasses import replace
from pathlib import Path

import pytest
from a2a_cards import card_bytes, clean_card
from a2a_rule_cases import outcome, signed_card
from conftest import credential

from spellwarden_cli import agents as command
from spellwarden_scan import scan as engine_scan
from spellwarden_scan.a2a import CAPS, parse_agent_card, requirement_identity
from spellwarden_scan.evidence import EVIDENCE_MAX, fingerprint
from spellwarden_scan.model import CardOrigin
from spellwarden_scan.packs import IDENTITY_KINDS, DelegationPolicy, validate_delegation
from spellwarden_scan.rules import a2a as rules
from spellwarden_scan.rules import fix_problem
from spellwarden_scan.rules.a2a import (
    DELEGATION_RULE_IDS, DELEGATION_VALUES, DelegationAgent, DelegationVerdict, evaluate_delegation,
)

# Wall-clock budgets scale with SPELLWARDEN_SPEED_FACTOR when it is set (CI sets 3), as in tests/test_codeservers_projects.py
SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
VECTORS = Path(__file__).resolve().parent / "vectors"
SETTINGS = ".spellwarden/config.yml"
CARD = "billing/.well-known/agent-card.json"
ADDRESS = "https://billing.example.com/"
ENDPOINT = "https://billing.example.com/a2a/v1"
KEY = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
OTHER_KEY = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbW"
SHOP = "repo:github:github.com/example/shop"
HERE = frozenset({SHOP})  # the caller names of a repository that builds none of the policy's agents
UNREAD_KEYS = ("network", "timeout", "http_status", "not_json", "limit", "budget", "no_key_source")


# --- builders ---------------------------------------------------------------------------------------------------------

def policy_agent(agent_id: str = "billing", **changes) -> dict:
    return {"id": agent_id, "name": f"Agent {agent_id}", "card_url": f"https://{agent_id}.example.com/", "endpoint": None,
            "signing_key": None, "callers": ["*"], "skills": ["*"], "runtime_service": None, "repository": None, **changes}


def policy_of(*agents: dict, kinds: tuple[str, ...] = ("oauth2", "openid_connect", "mtls")) -> DelegationPolicy:
    return validate_delegation({"max_chain": None, "accept_identities": list(kinds), "agents": list(agents)})


def listed(url: str = ADDRESS, card=None, *signatures) -> DelegationAgent:
    """An entry of `a2a.agents`, with the card fetched for it when there is one."""
    if card is None:
        return DelegationAgent("remote", url, SETTINGS, None, None)
    content = card if isinstance(card, bytes) else card_bytes(card)
    origin = CardOrigin("remote", "well_known", ADDRESS + ".well-known/agent-card.json", ADDRESS + ".well-known/agent-card.json")
    return DelegationAgent("remote", url, SETTINGS, parse_agent_card("a2a-agent:x", content), origin, tuple(signatures))


def in_repository(card, *signatures, path: str = CARD) -> DelegationAgent:
    content = card if isinstance(card, bytes) else card_bytes(card)
    return DelegationAgent("repository", None, path, parse_agent_card(path, content), CardOrigin("repository", "well_known"),
                           tuple(signatures))


def at(*urls: str, **changes) -> dict:
    """The clean card, signed, with these interface addresses and top-level members."""
    card = signed_card(**changes)
    card["supportedInterfaces"] = [{"url": url, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"} for url in urls]
    return card


def judged(agent: DelegationAgent, policy: DelegationPolicy, callers: frozenset[str] | None = HERE) -> DelegationVerdict:
    [verdict] = evaluate_delegation([agent], policy, callers)
    assert verdict.delegation in DELEGATION_VALUES
    assert all(finding.rule_id in DELEGATION_RULE_IDS for finding in verdict.findings)
    return verdict


def shown(verdict: DelegationVerdict, rule_id: str | None = None) -> list[str]:
    """The evidence of a verdict's findings, or of those of one rule."""
    return [finding.evidence for finding in verdict.findings if rule_id in (None, finding.rule_id)]


def ids(verdict: DelegationVerdict) -> list[str]:
    return [finding.rule_id for finding in verdict.findings]


NOT_LISTED = "not in the delegation policy"
NOT_HTTPS = "the policy names agents by https address only"
NOT_NAMED = "the policy does not name this repository among its callers"


def a_call(address: str, reason: str) -> list[str]:
    return [f"a2a.agents: {address}: {reason}"]


# --- names ------------------------------------------------------------------------------------------------------------

def test_the_four_rules_have_their_title_severity_and_fix_sentence():
    assert DELEGATION_RULE_IDS == ("SW-A2A-020", "SW-A2A-021", "SW-A2A-022", "SW-A2A-023")
    assert [(rules.SEVERITY[rule_id], rules.TITLES[rule_id]) for rule_id in DELEGATION_RULE_IDS] == [
        ("high", "Repository calls an agent the delegation policy does not allow"),
        ("medium", "Agent offers skills the delegation policy does not allow to be delegated to it"),
        ("high", "Agent accepts a caller identity the delegation policy does not accept"),
        ("high", "Agent card not signed by the key the delegation policy names"),
    ]
    assert [rules.FIXES[rule_id] for rule_id in DELEGATION_RULE_IDS] == [
        "Remove the agent from a2a.agents, or ask the owner of the delegation policy to add the agent or this caller to it.",
        "Remove the skill from the agent's card, or add its id to the skills the delegation policy allows for that agent.",
        "Change the card so that every way to sign in uses a kind the delegation policy accepts, or accept that kind in the "
        "policy.",
        "Sign the agent's card with the key the delegation policy names, or update the key's thumbprint in the policy after "
        "checking the new key.",
    ]
    assert [fix_problem(rules.FIXES[rule_id]) for rule_id in DELEGATION_RULE_IDS] == [None] * 4


def test_the_values_the_kinds_and_the_limit_are_those_of_their_other_homes():
    """The module cannot import the policy's module or `scan` (both import the rules), so it writes three things again."""
    assert DELEGATION_VALUES == ("allowed", "allowed_unchecked", "not_allowed", "not_judged", "governed", "not_governed")
    assert rules.DELEGATION_MAX_PER_RULE == engine_scan.A2A_MAX_PER_RULE == 20
    assert rules.IDENTITY_KIND_ORDER == IDENTITY_KINDS


def test_a_policy_without_agents_governs_nothing():
    unreadable = in_repository(b"{")
    agents = [listed(), listed("http://a.example.com/"), listed("https://b.example.com/", at(ENDPOINT)),
              in_repository(at(ENDPOINT)), unreadable]
    for callers in (None, HERE):
        assert evaluate_delegation(agents, policy_of(), callers) == (DelegationVerdict("not_governed"),) * 5
    assert evaluate_delegation([], policy_of(policy_agent()), HERE) == ()


# --- SW-A2A-020: the call ---------------------------------------------------------------------------------------------

def test_an_agent_outside_the_policy_is_not_listed():
    verdict = judged(listed("https://archive.example.com/agents/card.json?tenant=a"), policy_of(policy_agent()))
    assert (verdict.delegation, verdict.agents, verdict.truncated, verdict.caller_unknown) == ("not_allowed", (), 0, False)
    [finding] = verdict.findings
    assert (finding.rule_id, finding.severity, finding.title) == ("SW-A2A-020", "high", rules.TITLES["SW-A2A-020"])
    assert (finding.location.path, finding.location.line) == (SETTINGS, None)
    assert finding.evidence == f"a2a.agents: https://archive.example.com/agents/card.json: {NOT_LISTED}"


@pytest.mark.parametrize("url", ["http://billing.example.com/", "HTTP://billing.example.com/", "http://127.0.0.1:9000/",
                                 "http://[x]/"])
def test_a_plain_http_address_can_name_no_agent_of_the_policy(url):
    verdict = judged(listed(url), policy_of(policy_agent()))
    assert verdict.delegation == "not_allowed" and verdict.agents == ()
    assert ids(verdict) == ["SW-A2A-020"] and verdict.findings[0].evidence.endswith(f": {NOT_HTTPS}")


@pytest.mark.parametrize("url", ["https://billing.example.com:99999/", "https://[billing]/", "billing", "", "https://${HOST}/"])
def test_an_address_without_an_identity_is_not_listed(url):
    verdict = judged(listed(url), policy_of(policy_agent()))
    assert verdict.delegation == "not_allowed" and verdict.findings[0].evidence.endswith(f": {NOT_LISTED}")


BUILDS_ORDERS = HERE | {"agent:orders"}


@pytest.mark.parametrize("callers, names, expected", [
    (["*"], HERE, "allowed"),
    (["*"], None, "allowed"),  # any caller is allowed and no agent has a repository, so nobody has to know who this one is
    (["*"], frozenset(), "allowed"),
    (["*"], BUILDS_ORDERS, "not_allowed"),  # an agent of the policy must be named
    (["agent:orders"], BUILDS_ORDERS, "allowed"),
    (["agent:orders"], HERE, "not_allowed"),
    (["agent:orders"], frozenset(), "not_allowed"),
    (["agent:orders"], None, "not_judged"),
    ([SHOP], HERE, "allowed"),
    ([SHOP], BUILDS_ORDERS, "allowed"),
    (["repo:github:github.com/Example/Shop"], HERE, "allowed"),
    (["repo:github:github.com/example/shop-2", "agent:orders"], HERE, "not_allowed"),
    (["repo:gitlab:github.com/example/shop"], HERE, "not_allowed"),
    ([SHOP], None, "not_judged"),
])
def test_who_may_call_an_agent(callers, names, expected):
    policy = policy_of(policy_agent(callers=callers), policy_agent("orders"))
    verdict = judged(listed(ADDRESS), policy, names)
    assert verdict.agents == ("billing",)
    assert verdict.delegation == {"allowed": "allowed_unchecked"}.get(expected, expected)  # no card was read here
    assert verdict.caller_unknown is (expected == "not_judged")
    assert shown(verdict) == (a_call(ADDRESS, NOT_NAMED) if expected == "not_allowed" else [])


BUILT_HERE = {"repository": SHOP.removeprefix("repo:")}


@pytest.mark.parametrize("own, other, names, expected", [
    ({}, BUILT_HERE, None, "not_judged"),  # this repository may be the one that builds `orders`, which `*` does not cover
    (BUILT_HERE, {}, None, "not_judged"),  # or the one that builds the agent it calls
    ({}, {}, None, "allowed"),
    ({}, BUILT_HERE, HERE | {"agent:orders"}, "not_allowed"),
    ({}, BUILT_HERE, frozenset({SHOP + "-2"}), "allowed"),
])
def test_any_caller_is_not_known_to_cover_a_repository_that_may_build_an_agent(own, other, names, expected):
    policy = policy_of(policy_agent(**own), policy_agent("orders", callers=["agent:billing"], **other))
    for card, allowed in ((None, "allowed_unchecked"), (FULL, "allowed")):
        verdict = judged(listed(ADDRESS, card), policy, names)
        assert verdict.delegation == (allowed if expected == "allowed" else expected)
        assert verdict.caller_unknown is (expected == "not_judged")
        assert shown(verdict) == (a_call(ADDRESS, NOT_NAMED) if expected == "not_allowed" else [])
    # what does not depend on the repository is judged all the same
    for url in ("https://archive.example.com/", "http://billing.example.com/"):
        assert judged(listed(url), policy, names).delegation == "not_allowed"


def test_a_repositorys_own_agent_is_judged_like_any_other_caller():
    """The policy says this repository builds `billing`, and the repository lists `billing` in its own `a2a.agents`. It is then
    the caller `agent:billing`, which that agent's callers can never hold: only the repository's own entry among them allows the
    call."""
    own = "repo:github:github.com/example/billing-service"
    names = frozenset({own, "agent:billing"})
    for callers, reason in ((["*"], NOT_NAMED), (["agent:orders"], NOT_NAMED), (["agent:orders", own], None), ([own], None)):
        policy = policy_of(policy_agent(callers=callers, repository=own.removeprefix("repo:")), policy_agent("orders"))
        verdict = judged(listed(ADDRESS), policy, names)
        assert shown(verdict) == ([] if reason is None else a_call(ADDRESS, reason)), callers
        assert verdict.delegation == ("allowed_unchecked" if reason is None else "not_allowed"), callers
    both = names | {"agent:orders"}  # a repository that builds both agents may make the call one of them may make
    policy = policy_of(policy_agent(callers=["agent:orders"]), policy_agent("orders"))
    assert judged(listed(ADDRESS), policy, both).findings == ()


def test_every_spelling_of_an_address_has_a_verdict():
    spellings = json.loads((VECTORS / "card_address.json").read_text(encoding="utf-8"))["spellings"]
    assert {spelling["same"] for spelling in spellings} == {True, False}
    for spelling in spellings:
        verdict = judged(listed(spelling["listed"]), policy_of(policy_agent(card_url=spelling["policy"])))
        if spelling["same"]:
            assert (verdict.delegation, verdict.findings, verdict.agents) == ("allowed_unchecked", (), ("billing",)), spelling
        else:
            assert verdict.delegation == "not_allowed" and verdict.agents == (), spelling
            assert shown(verdict)[0].endswith(f": {NOT_LISTED}"), spelling


def test_two_addresses_that_differ_in_their_query_have_two_fingerprints():
    urls = ["https://agents.example.com/card.json?tenant=a", "https://agents.example.com/card.json?tenant=b"]
    first, second = evaluate_delegation([listed(url) for url in urls], policy_of(policy_agent()), HERE)
    assert shown(first) == shown(second) == a_call("https://agents.example.com/card.json", NOT_LISTED)
    assert [verdict.findings[0].fingerprint for verdict in (first, second)] == [
        fingerprint("SW-A2A-020", SETTINGS, f"agent:{url}\x00delegation\x00not_listed\x00{url}") for url in urls]


def test_the_fingerprint_of_a_call_holds_its_reason():
    allowed_to_no_one = policy_of(policy_agent(callers=["agent:orders"]), policy_agent("orders"))
    for url, reason in ((ADDRESS, "caller_not_named"), ("http://billing.example.com/", "not_https")):
        [finding] = judged(listed(url), allowed_to_no_one).findings
        assert finding.fingerprint == fingerprint("SW-A2A-020", SETTINGS, f"agent:{url}\x00delegation\x00{reason}\x00{url}")


def test_a_long_address_never_hides_the_reason():
    url = "https://agents.example.com/" + "a/" * 482 + "card.json"
    assert len(url) == 1000
    for address, reason in ((url, NOT_LISTED), ("http" + url[5:], NOT_HTTPS)):
        [evidence] = shown(judged(listed(address), policy_of(policy_agent())))
        assert len(evidence) == EVIDENCE_MAX and evidence.endswith(f"...: {reason}"), evidence
        assert evidence.startswith("a2a.agents: " + address[:60])
    only_orders = policy_of(policy_agent(card_url=url, callers=["agent:orders"]), policy_agent("orders"))
    [evidence] = shown(judged(listed(url), only_orders))
    assert len(evidence) == EVIDENCE_MAX and evidence.endswith(f"...: {NOT_NAMED}")


def test_a_call_shows_no_query_and_no_token_of_its_address():
    token = credential("github")
    [evidence] = shown(judged(listed(f"https://agents.example.com/{token}/card.json?key={token}"), policy_of(policy_agent())))
    assert token not in evidence and "key=" not in evidence
    assert evidence == f"a2a.agents: https://agents.example.com/{token[:4]}***/card.json: {NOT_LISTED}"


# --- SW-A2A-021: the skills -------------------------------------------------------------------------------------------

def skills_of(*skill_ids) -> list[dict]:
    """Skills with these ids; None leaves the id out."""
    return [{**({} if skill_id is None else {"id": skill_id}), "name": "n", "description": "d", "tags": ["t"]}
            for skill_id in skill_ids]


def test_each_skill_outside_the_agents_list_is_one_finding():
    card = signed_card(skills=skills_of("create-invoice", "delete-invoice", "pay"))
    verdict = judged(listed(ADDRESS, card), policy_of(policy_agent(skills=["create-invoice", "refund"])))
    assert ids(verdict) == ["SW-A2A-021"] * 2 and {finding.severity for finding in verdict.findings} == {"medium"}
    assert shown(verdict) == ["skills[delete-invoice]: not among the skills the policy allows",
                              "skills[pay]: not among the skills the policy allows"]
    assert verdict.delegation == "allowed"  # the call itself is allowed, and its card was read in full
    assert judged(listed(ADDRESS, card), policy_of(policy_agent())).findings == ()  # every skill may be handed over


def test_a_skill_without_a_usable_id_cannot_be_among_the_allowed_ones():
    card = signed_card(skills=[*skills_of(None, 7, "", "  "), "pay", *skills_of("Pay", "pay ", "pay", "pay")])
    verdict = judged(listed(ADDRESS, card), policy_of(policy_agent(skills=["pay"])))
    said = "not among the skills the policy allows"
    assert shown(verdict) == [f"skills[{name}]: {said}" for name in ("#0", "#1", "#2", "#3", "#4", "Pay", "pay")]
    assert judged(listed(ADDRESS, card), policy_of(policy_agent())).findings == ()


def test_twenty_findings_of_a_rule_are_kept_and_the_rest_counted():
    card = signed_card(skills=skills_of(*(f"skill-{n:02d}" for n in range(25)), "pay"))
    verdict = judged(listed(ADDRESS, card), policy_of(policy_agent(skills=["pay"])))
    assert ids(verdict) == ["SW-A2A-021"] * 20 and verdict.truncated == 5
    assert shown(verdict)[-1].startswith("skills[skill-19]")
    # the limit is of a rule, not of the pass: the sign-in of the same card has its own twenty
    card["securityRequirements"] = [{}] * 23
    verdict = judged(listed(ADDRESS, card), policy_of(policy_agent(skills=["pay"])))
    assert ids(verdict) == ["SW-A2A-021"] * 20 + ["SW-A2A-022"] * 20 and verdict.truncated == 5 + 3


def test_a_long_skill_id_never_hides_the_sentence():
    agent = listed(ADDRESS, signed_card(skills=skills_of("pay " * 300)))
    [evidence] = shown(judged(agent, policy_of(policy_agent(skills=["pay"]))))
    assert len(evidence) == EVIDENCE_MAX and evidence.startswith("skills[pay pay ")
    assert evidence.endswith("...]: not among the skills the policy allows")


def test_card_text_in_evidence_is_masked():
    token = credential("github")
    slashed = "Ab1/" * 10  # the parts between its slashes are too short to look like a token, the whole is not
    names = [f"{token}", f"x/{token}/y", slashed, "token", "Bearer", "token="]
    agent = listed(ADDRESS, signed_card(skills=skills_of(*names)))
    evidence = shown(judged(agent, policy_of(policy_agent(skills=["pay"]))))
    assert token not in " ".join(evidence) and slashed not in " ".join(evidence)
    assert [text.partition("]: ")[2] for text in evidence] == ["not among the skills the policy allows"] * len(names)
    assert evidence[0] == f"skills[{token[:4]}***]: not among the skills the policy allows"
    assert evidence[3].startswith("skills[token]")


# --- SW-A2A-022: how a caller signs in --------------------------------------------------------------------------------

SCHEMES = {
    "key": {"apiKeySecurityScheme": {"location": "header", "name": "X-Key"}},
    "bearer": {"httpAuthSecurityScheme": {"scheme": "BeaRer"}},
    "basic": {"httpAuthSecurityScheme": {"scheme": "basic"}},
    "unnamed": {"httpAuthSecurityScheme": {}},
    "oauth": clean_card()["securitySchemes"]["oauth"],
    "oidc": {"openIdConnectSecurityScheme": {"openIdConnectUrl": "https://id.example.com/.well-known/openid-configuration"}},
    "cert": {"mtlsSecurityScheme": {}},
    "old-key": {"type": "apiKey", "in": "header", "name": "X-Key"},
    "old-bearer": {"type": "http", "scheme": "Bearer"},
    "old-cert": {"type": "mutualTLS"},
    "strange": {"quantumSecurityScheme": {}},
    "empty": None,
}


def way(*names: str) -> dict:
    """One alternative of a 1.0 card: a caller signs in with all of these schemes."""
    return {"schemes": {name: {"list": []} for name in names}}


def signing_in(requirements, member: str = "securityRequirements", schemes=None, **changes) -> dict:
    card = signed_card(securitySchemes=SCHEMES if schemes is None else schemes, **changes)
    del card["securityRequirements"]
    card[member] = requirements
    return card


OPEN = "accepts a caller without authentication"
TOP = "/securityRequirements"


@pytest.mark.parametrize("kinds, requirements, expected", [
    # an API key alone, where the policy accepts it and where it does not
    (("oauth2",), [way("key")], [f"{TOP}/0: accepts api_key only"]),
    (("api_key",), [way("key")], []),
    # one accepted scheme among those of an alternative is enough
    (("oauth2",), [way("key", "oauth")], []),
    # each alternative is a way in by itself
    (("oauth2",), [way("oauth"), way("key")], [f"{TOP}/1: accepts api_key only"]),
    (("oauth2",), [way("key"), way("oauth"), way("basic")],
     [f"{TOP}/0: accepts api_key only", f"{TOP}/2: accepts http_other only"]),
    # every kind, each accepted by its own name alone
    (("http_bearer",), [way("bearer")], []),
    (("http_other",), [way("bearer")], [f"{TOP}/0: accepts http_bearer only"]),
    (("http_other",), [way("basic")], []),
    (("http_bearer",), [way("basic")], [f"{TOP}/0: accepts http_other only"]),
    (("http_bearer",), [way("unnamed")], [f"{TOP}/0: accepts http_other only"]),
    (("mtls",), [way("oauth")], [f"{TOP}/0: accepts oauth2 only"]),
    (("mtls",), [way("oidc")], [f"{TOP}/0: accepts openid_connect only"]),
    (("openid_connect",), [way("oidc")], []),
    (("mtls",), [way("cert")], []),
    (("oauth2",), [way("cert")], [f"{TOP}/0: accepts mtls only"]),
    # the forms of a scheme before 1.0
    (("oauth2",), [way("old-key"), way("old-bearer"), way("old-cert")],
     [f"{TOP}/0: accepts api_key only", f"{TOP}/1: accepts http_bearer only", f"{TOP}/2: accepts mtls only"]),
    # several kinds: each once, in the order of the policy
    (("oauth2",), [way("cert", "basic", "old-key", "key")], [f"{TOP}/0: accepts api_key, http_other, mtls only"]),
    # an alternative that names no scheme lets anyone in, whatever stands beside it
    (("oauth2",), [way("oauth"), {}, way(), {"schemes": None}],
     [f"{TOP}/1: {OPEN}", f"{TOP}/2: {OPEN}", f"{TOP}/3: {OPEN}"]),
    # a scheme the card does not declare, or declares without a kind a client knows
    (("oauth2",), [way("nowhere")], [f"{TOP}/0: accepts an undeclared scheme only"]),
    (("oauth2",), [way("nowhere", "key")], [f"{TOP}/0: accepts api_key, an undeclared scheme only"]),
    (("oauth2",), [way("nowhere", "oauth")], []),
    (("oauth2",), [way("strange"), way("empty")], [f"{TOP}/{n}: accepts a scheme of an unknown kind only" for n in (0, 1)]),
    # an entry that is no object is passed over, and the ones after it keep the card's own index
    (("oauth2",), ["x", None, way("key")], [f"{TOP}/2: accepts api_key only"]),
])
def test_the_ways_to_sign_in_that_the_policy_does_not_accept(kinds, requirements, expected):
    verdict = judged(listed(ADDRESS, signing_in(requirements)), policy_of(policy_agent(), kinds=kinds))
    assert shown(verdict) == expected
    assert {(finding.rule_id, finding.severity) for finding in verdict.findings} <= {("SW-A2A-022", "high")}
    assert verdict.delegation == "allowed"


def test_a_scheme_named_schemes_does_not_hide_an_open_alternative():
    """`{"schemes": null}` is an alternative without a scheme for a reader of 1.0, never the scheme of that name."""
    card = signing_in([{"schemes": None}], schemes={**SCHEMES, "schemes": SCHEMES["oauth"]})
    assert shown(judged(listed(ADDRESS, card), policy_of(policy_agent()))) == [f"{TOP}/0: {OPEN}"]


def test_the_ways_to_sign_in_of_an_older_card():
    card = signing_in([{"oauth": []}, {"key": []}, {}, {"basic": [], "cert": []}, {"nowhere": []}], "security")
    assert shown(judged(listed(ADDRESS, card), policy_of(policy_agent(), kinds=("oauth2",)))) == [
        "/security/1: accepts api_key only", f"/security/2: {OPEN}", "/security/3: accepts http_other, mtls only",
        "/security/4: accepts an undeclared scheme only"]
    card["securityRequirements"] = [way("oauth")]  # the older member counts only where the newer one is absent
    assert shown(judged(listed(ADDRESS, card), policy_of(policy_agent(), kinds=("oauth2",)))) == []


def test_only_the_skills_that_may_be_handed_over_are_read_for_their_sign_in():
    skills = skills_of("pay", "refund", None, "old")
    for skill in skills[:3]:
        skill["securityRequirements"] = [way("oauth"), way("key")]
    skills[3]["security"] = [{"key": []}]
    agent = listed(ADDRESS, signing_in([way("oauth")], skills=skills))
    one = judged(agent, policy_of(policy_agent(skills=["pay"])))
    assert shown(one, "SW-A2A-022") == ["/skills/0/securityRequirements/1: accepts api_key only"]
    assert shown(judged(agent, policy_of(policy_agent(skills=["old", "refund"]))), "SW-A2A-022") == [
        "/skills/1/securityRequirements/1: accepts api_key only", "/skills/3/security/0: accepts api_key only"]
    assert shown(judged(agent, policy_of(policy_agent()))) == [
        *(f"/skills/{n}/securityRequirements/1: accepts api_key only" for n in range(3)),
        "/skills/3/security/0: accepts api_key only"]


def by_skill(member: str = "securityRequirements", card: dict | None = None, **own) -> dict:
    """A card that leaves its sign-in to its skills: each skill with its own requirements, None for a skill that has none."""
    skills = skills_of(*own)
    for skill, requirements in zip(skills, own.values(), strict=True):
        if requirements is not None:
            skill[member] = requirements
    made = signing_in([], skills=skills)
    del made["securityRequirements"]
    return {**made, **(card or {})}


def test_an_allowed_skill_that_asks_for_nothing_beside_one_that_asks():
    """SW-A2A-007 is silent as soon as one skill has a requirement, so the open one would be in no report."""
    card = by_skill(closed=[way("oauth")], open=None, empty=[])
    for source in (listed(ADDRESS, card), in_repository(card)):
        subject = rules.CardSubject(source.document, source.origin, (), source.location_path)
        assert list(rules._a2a_007(subject)) == []
    for allowed, expected in ((["*"], [f"/skills/1: {OPEN}", f"/skills/2: {OPEN}"]),
                              (["open"], [f"/skills/1: {OPEN}"]),  # the skill that asks need not be an allowed one
                              (["closed", "empty"], [f"/skills/2: {OPEN}"]),
                              (["closed"], [])):
        verdict = judged(listed(ADDRESS, card), policy_of(policy_agent(skills=allowed)))
        assert shown(verdict, "SW-A2A-022") == expected, allowed
        assert {finding.severity for finding in verdict.findings if finding.rule_id == "SW-A2A-022"} <= {"high"}
        assert verdict.delegation == "allowed"
    # beside a way in that is not accepted: each is a finding of its own
    both = by_skill(closed=[way("oauth"), way("key")], open=None)
    assert shown(judged(listed(ADDRESS, both), policy_of(policy_agent()))) == [
        "/skills/0/securityRequirements/1: accepts api_key only", f"/skills/1: {OPEN}"]


def test_a_skill_that_asks_for_nothing_takes_the_requirement_of_its_card():
    for card in ({"securityRequirements": [way("oauth")]}, {"security": [{"oauth": []}]}):
        own = by_skill(closed=[way("oauth")], open=None, card=card)
        assert judged(listed(ADDRESS, own), policy_of(policy_agent())).findings == ()
    # a requirement of the card that is not accepted is one finding, not one for each skill under it
    own = by_skill(closed=[way("oauth")], open=None, card={"securityRequirements": [way("key")]})
    assert shown(judged(listed(ADDRESS, own), policy_of(policy_agent()))) == [f"{TOP}/0: accepts api_key only"]
    # an empty list of the card asks for nothing
    own = by_skill(closed=[way("oauth")], open=None, card={"securityRequirements": []})
    assert shown(judged(listed(ADDRESS, own), policy_of(policy_agent()))) == [f"/skills/1: {OPEN}"]


def test_the_older_requirement_of_a_skill_is_one_of_its_own():
    old = by_skill("security", closed=[{"oauth": []}], open=None)
    assert shown(judged(listed(ADDRESS, old), policy_of(policy_agent()))) == [f"/skills/1: {OPEN}"]
    # the newer member comes first where a skill has both, and an entry that is no object asks for nothing
    old["skills"][0]["securityRequirements"] = []
    old["skills"][1]["securityRequirements"] = ["x"]
    old["skills"].append({**skills_of("last")[0], "security": [{"oauth": []}]})
    assert shown(judged(listed(ADDRESS, old), policy_of(policy_agent()))) == [f"/skills/0: {OPEN}", f"/skills/1: {OPEN}"]
    # an entry of `skills` that is no object is no skill, and the ones after it keep the card's own index
    old["skills"].insert(0, "pay")
    assert shown(judged(listed(ADDRESS, old), policy_of(policy_agent()))) == [f"/skills/1: {OPEN}", f"/skills/2: {OPEN}"]


def test_the_finding_on_an_open_skill_has_the_place_and_the_identity_of_the_skill():
    card = by_skill(closed=[way("oauth")], open=None)
    card["supportedInterfaces"] = at(ENDPOINT)["supportedInterfaces"]
    policy = policy_of(policy_agent(endpoint=ENDPOINT))
    [finding] = judged(in_repository(card), policy).findings
    lines = card_bytes(card).decode("utf-8").splitlines()
    assert finding.location.path == CARD and lines[finding.location.line] == '      "id": "open",'
    assert finding.fingerprint == fingerprint("SW-A2A-022", CARD, "billing/skill:open\x00securityRequirements\x00not_accepted")
    card["skills"].reverse()
    [moved] = judged(in_repository(card), policy).findings
    assert moved.fingerprint == finding.fingerprint and moved.evidence == f"/skills/0: {OPEN}"


def test_the_open_skills_of_a_card_share_the_limit_of_the_rule():
    card = by_skill(closed=[way("oauth")], **{f"open-{n:02d}": None for n in range(23)})
    verdict = judged(listed(ADDRESS, card), policy_of(policy_agent()))
    assert ids(verdict) == ["SW-A2A-022"] * 20 and verdict.truncated == 3


def test_an_alternative_that_names_a_scheme_beyond_those_the_other_rules_read_is_judged():
    """A remote agent chooses how many schemes its card declares, so the 51st must not hide a way in."""
    schemes = {f"key-{n}": SCHEMES["key"] for n in range(CAPS["schemes"])} | {"late": SCHEMES["key"], "good": SCHEMES["oauth"]}
    verdict = judged(listed(ADDRESS, signing_in([way("late"), way("key-0", "good"), way("key-0")], schemes=schemes)),
                     policy_of(policy_agent()))
    assert shown(verdict) == [f"{TOP}/0: accepts api_key only", f"{TOP}/2: accepts api_key only"]
    assert verdict.delegation == "allowed_unchecked"


def test_every_older_requirement_of_a_skill_is_read():
    """The mark that a card was cut does not count this list, so a cut of it would be shown nowhere."""
    [skill] = skills_of("pay")
    skill["security"] = [{"oauth": []}] * CAPS["requirements"] + [{"key": []}]
    agent = listed(ADDRESS, signing_in([way("oauth")], skills=[skill]))
    assert agent.document.truncated is False
    assert shown(judged(agent, policy_of(policy_agent()))) == ["/skills/0/security/50: accepts api_key only"]


# --- SW-A2A-023: the signing key --------------------------------------------------------------------------------------

def verified(index: int = 0, key: str | None = OTHER_KEY):
    return outcome("verified", index, key_source="jku", payload_form="as_served", key_thumbprint=key)


def unread(detail: str = "network", index: int = 0):
    return outcome("key_unavailable", index, detail=detail)


def with_signatures(count: int, **changes) -> dict:
    return signed_card(signatures=signed_card()["signatures"] * count, **changes)


def key_judgement(*signatures, agent=None) -> str | None:
    """The reason of the SW-A2A-023 finding, `not_judged`, or None when the named key signed the card."""
    agent = agent or listed(ADDRESS, with_signatures(len(signatures)), *signatures)
    verdict = judged(agent, policy_of(policy_agent(signing_key=KEY, endpoint=ENDPOINT)))
    if verdict.delegation == "not_judged":
        assert verdict.findings == () and not verdict.caller_unknown
        return "not_judged"
    read = "allowed_unchecked" if agent.document.truncated else "allowed"
    assert verdict.delegation == (read if agent.source == "remote" else "governed")
    if not verdict.findings:
        return None
    [finding] = verdict.findings
    assert (finding.rule_id, finding.severity) == ("SW-A2A-023", "high")
    head, _, reason = finding.evidence.removesuffix(")").partition(" (")
    assert head == "signatures: not signed by the named key"
    return reason


@pytest.mark.parametrize("signatures, expected", [
    ((verified(key=KEY),), None),
    ((verified(),), "other_key"),
    ((verified(key=None),), "other_key"),
    ((), "unsigned"),
    *(((outcome(kind),), "not_verified") for kind in ("bad_signature", "untrusted_key", "no_key", "malformed", "refused_alg",
                                                      "unverifiable_alg", "unsigned_legacy", "embedded_key_only")),
    ((unread("keys_file_missing"),), "not_verified"),
    ((unread(None),), "not_verified"),
    *(((unread(detail),), "not_judged") for detail in UNREAD_KEYS),
    ((unread("signature_check_unavailable"),), "not_judged"),
    ((unread("keys_file_invalid"),), "not_judged"),
    # several signatures: one by the named key is enough, whatever became of the others
    ((outcome("bad_signature"), verified(1), verified(2, KEY)), None),
    ((unread(), verified(1, KEY)), None),
    ((unread("signature_check_unavailable"), verified(1, KEY)), None),
    # a key set that was not read may hold the named key ...
    ((verified(), unread(index=1)), "not_judged"),
    ((unread("no_key_source"), unread("timeout", 1)), "not_judged"),
    ((outcome("bad_signature"), unread("signature_check_unavailable", 1)), "not_judged"),
    # ... and never takes back what the check of a signature that was read has shown
    ((outcome("bad_signature"), unread(index=1)), "not_verified"),
    ((unread(), outcome("no_key", 1)), "not_verified"),
    ((verified(), outcome("bad_signature", 1), unread(index=2)), "other_key"),
    ((outcome("bad_signature"), verified(1)), "other_key"),
])
def test_the_key_that_signed_the_card(signatures, expected):
    assert key_judgement(*signatures) == expected


def test_the_details_of_an_unread_key_set_are_those_the_command_writes():
    assert set(UNREAD_KEYS) == rules._KEY_SET_UNREAD and command.NO_KEY_SOURCE in rules._KEY_SET_UNREAD
    assert command.UNAVAILABLE_DETAIL in rules._CHECK_NOT_MADE
    named = outcome("key_unavailable", detail=UNREAD_KEYS[0])
    for detail in rules._KEY_SET_UNREAD - {command.NO_KEY_SOURCE}:  # each of these is a key set the notices call unusable
        assert [notice.code for notice in command.key_notices("x", (replace(named, detail=detail),))] == ["a2a_keys_unavailable"]


def test_a_signed_card_whose_signatures_have_no_outcome_is_not_taken_for_checked():
    assert key_judgement(agent=listed(ADDRESS, signed_card())) == "not_verified"


def test_the_signatures_read_decide_however_many_a_card_carries():
    """The reader keeps five. The agent chooses how many signatures it sends, so more of them never turn the finding into a card
    that was not judged, on a remote card as on one of the repository."""
    five = [verified(n) for n in range(5)]
    assert key_judgement(*five) == "other_key"
    remote, here = with_signatures(6), with_signatures(6)
    here["supportedInterfaces"][0]["url"] = ENDPOINT
    for signatures, expected in ((five, "other_key"),
                                 ([outcome("bad_signature", n) for n in range(5)], "not_verified"),
                                 ([*(outcome("no_key", n) for n in range(4)), verified(4)], "other_key"),
                                 ([*five[:4], verified(4, KEY)], None),
                                 ([unread(index=n) for n in range(5)], "not_judged"),  # no key set was read: still open
                                 ([*five[:4], unread(index=4)], "not_judged")):
        assert key_judgement(agent=listed(ADDRESS, remote, *signatures)) == expected
        assert key_judgement(agent=in_repository(here, *signatures)) == expected


def test_without_a_named_key_nothing_is_left_unjudged():
    for signatures in ((unread(),), (unread("signature_check_unavailable"),), (outcome("bad_signature"),), ()):
        card = with_signatures(len(signatures))
        verdict = judged(listed(ADDRESS, card, *signatures), policy_of(policy_agent()))
        assert verdict == DelegationVerdict("allowed", agents=("billing",))


# --- the value of an agent --------------------------------------------------------------------------------------------

CUT = signed_card(skills=skills_of(*(f"skill-{n}" for n in range(CAPS["skills"] + 1))))
FULL = signed_card()
NAMED = policy_agent(callers=[SHOP], signing_key=KEY)
NOT_NAMED_HERE = policy_agent(callers=["repo:github:github.com/example/other"], signing_key=KEY)


@pytest.mark.parametrize("agent, entry, names, expected", [
    (listed(ADDRESS, FULL, verified(key=KEY)), NAMED, HERE, "allowed"),
    (listed(ADDRESS), NAMED, HERE, "allowed_unchecked"),
    (listed(ADDRESS, CUT, verified(key=KEY)), NAMED, HERE, "allowed_unchecked"),
    (listed(ADDRESS, b"{", verified(key=KEY)), NAMED, HERE, "allowed_unchecked"),
    (listed(ADDRESS, {"name": "not a card"}), NAMED, HERE, "allowed_unchecked"),
    # what forbids the call comes before what was not judged, and that before what was not read
    (listed(ADDRESS), NOT_NAMED_HERE, HERE, "not_allowed"),
    (listed(ADDRESS, CUT, unread()), NOT_NAMED_HERE, HERE, "not_allowed"),
    (listed(ADDRESS, FULL, unread()), NAMED, HERE, "not_judged"),
    (listed(ADDRESS, CUT, unread()), NAMED, HERE, "not_judged"),
    (listed(ADDRESS), NAMED, None, "not_judged"),
    (listed(ADDRESS, FULL, verified(key=KEY)), NAMED, None, "not_judged"),
])
def test_the_value_of_a_remote_agent(agent, entry, names, expected):
    verdict = judged(agent, policy_of(entry), names)
    assert verdict.delegation == expected
    assert verdict.caller_unknown is (names is None)
    assert ids(verdict) == (["SW-A2A-020"] if expected == "not_allowed" else [])


def test_a_card_with_an_error_or_without_an_origin_was_not_read():
    """A card file that could not be read in full keeps its error, whatever could be parsed of it."""
    whole = listed(ADDRESS, FULL, verified(key=KEY))
    for part in (replace(whole, document=replace(whole.document, error="unreadable")), replace(whole, origin=None)):
        assert judged(part, policy_of(NAMED)) == DelegationVerdict("allowed_unchecked", agents=("billing",))
        own = replace(part, source="repository", url=None, location_path=CARD)
        assert judged(own, policy_of(policy_agent(endpoint="https://agent.example.com/a2a"))) == DelegationVerdict("not_judged")


def test_the_card_is_judged_whatever_becomes_of_the_call():
    """A call that is not allowed, and one whose caller is not known, still show what the card breaks."""
    card = signing_in([way("key")], skills=skills_of("pay", "refund"))
    entry = policy_agent(callers=[SHOP], skills=["pay"], signing_key=KEY)
    of_the_card = ["SW-A2A-021", "SW-A2A-022", "SW-A2A-023"]
    for names, value, call in ((HERE, "allowed", []), (None, "not_judged", []),
                               (frozenset({SHOP + "-2"}), "not_allowed", ["SW-A2A-020"])):
        verdict = judged(listed(ADDRESS, card, verified()), policy_of(entry), names)
        assert (verdict.delegation, ids(verdict)) == (value, call + of_the_card)
    outside = judged(listed("https://other.example.com/", card, verified()), policy_of(entry))
    assert ids(outside) == ["SW-A2A-020"]  # the policy says nothing about the card of an agent it does not name


def test_what_was_read_of_a_cut_card_is_judged():
    verdict = judged(listed(ADDRESS, CUT), policy_of(policy_agent(skills=[f"skill-{n}" for n in range(100)])))
    assert verdict.delegation == "allowed_unchecked" and ids(verdict) == ["SW-A2A-021"] * 20
    assert verdict.truncated == CAPS["skills"] - 100 - 20


# --- the cards of the repository --------------------------------------------------------------------------------------

@pytest.mark.parametrize("urls, matched", [
    ([ENDPOINT], True),
    (["https://BILLING.example.com:443/a2a/v1"], True),
    (["HTTPS://billing.example.com/a2a/v1/"], True),
    (["https://elsewhere.example.com/a2a", ENDPOINT], True),
    (["https://billing.example.com/a2a/v2"], False),
    (["https://billing.example.com/a2a/v1?tenant=a"], False),
    (["http://billing.example.com/a2a/v1"], False),
    (["billing.example.com:443"], False),
    (["https://[billing]/a2a/v1", "", "x"], False),
    ([], False),
])
def test_a_card_of_the_repository_belongs_to_the_agent_whose_endpoint_it_declares(urls, matched):
    policy = policy_of(policy_agent(endpoint=ENDPOINT, skills=["pay"]), policy_agent("orders"))
    verdict = judged(in_repository(at(*urls)), policy)
    assert verdict.agents == (("billing",) if matched else ())
    assert verdict.delegation == ("governed" if matched else "not_governed")
    assert shown(verdict) == (["skills[summarise]: not among the skills the policy allows"] if matched else [])


def test_an_older_card_is_matched_by_its_own_address_and_the_additional_ones():
    policy = policy_of(policy_agent(endpoint=ENDPOINT))
    old = {"name": "Billing", "url": "https://a.example.com/", "skills": [],
           "additionalInterfaces": [{"url": ENDPOINT, "transport": "GRPC"}]}
    assert judged(in_repository(old), policy).agents == ("billing",)
    assert judged(in_repository({**old, "url": ENDPOINT, "additionalInterfaces": []}), policy).agents == ("billing",)
    assert judged(in_repository({**old, "additionalInterfaces": []}), policy).agents == ()


@pytest.mark.parametrize("url", ["https://elsewhere.example.com\\@billing.example.com/a2a/v1", "https://billing.example.com\\x/a2a/v1",
                                 "https:/elsewhere.example.com\\@billing.example.com/a2a/v1", "https:\\\\billing.example.com/a2a/v1",
                                 "https:/\t/elsewhere.example.com\\@billing.example.com/a2a/v1", "ht\ntps://billing.example.com\\x/a2a/v1"])
def test_a_card_whose_address_names_no_one_host_belongs_to_no_agent_and_is_not_called_outside_the_policy(url):
    """A backslash before the path ends the host for some readers of the address and not for others, so whose card it is cannot be told."""
    policy = policy_of(policy_agent(endpoint=ENDPOINT, skills=["pay"]))
    assert judged(in_repository(at(url)), policy) == DelegationVerdict("not_judged", address_unread=True)
    old = {"name": "Billing", "url": url, "skills": []}
    assert judged(in_repository(old), policy) == DelegationVerdict("not_judged", address_unread=True)
    # beside an address of an agent the card is judged as that agent's, and the other address is still said
    beside = judged(in_repository(at(url, ENDPOINT)), policy)
    assert (beside.delegation, beside.agents, beside.address_unread, ids(beside)) == ("governed", ("billing",), True, ["SW-A2A-021"])
    # without an endpoint in the policy there is nothing to compare an address with
    assert judged(in_repository(at(url)), policy_of(policy_agent())) == DelegationVerdict("not_governed")
    # as an entry of `a2a.agents` it is an agent the policy does not name
    assert judged(listed(url), policy).delegation == "not_allowed"


def test_an_agent_without_an_endpoint_is_no_card_of_the_repository():
    card = at("https://billing.example.com/", ADDRESS + ".well-known/agent-card.json")
    assert judged(in_repository(card), policy_of(policy_agent())) == DelegationVerdict("not_governed")


def test_a_card_is_judged_for_every_agent_that_shares_its_endpoint():
    policy = policy_of(policy_agent("alpha", endpoint=ENDPOINT, skills=["pay"]),
                       policy_agent("beta", endpoint="https://BILLING.example.com/a2a/v1", skills=["pay", "summarise"],
                                    signing_key=KEY),
                       policy_agent("gamma", endpoint="https://gamma.example.com/", skills=["pay"]))
    verdict = judged(in_repository(at(ENDPOINT), verified()), policy)
    assert (verdict.delegation, verdict.agents) == ("governed", ("alpha", "beta"))
    assert shown(verdict) == ["skills[summarise]: not among the skills the policy allows",
                              "signatures: not signed by the named key (other_key)"]
    unjudged = judged(in_repository(at(ENDPOINT), unread()), policy)
    assert unjudged.delegation == "not_judged" and ids(unjudged) == ["SW-A2A-021"]
    # several addresses of one card: the agents in id order, each once
    several = judged(in_repository(at("https://gamma.example.com", ENDPOINT, ENDPOINT + "/")), policy)
    assert several.agents == ("alpha", "beta", "gamma")


def test_the_limit_of_a_rule_holds_for_a_card_with_several_agents():
    policy = policy_of(*(policy_agent(name, endpoint=ENDPOINT, skills=["pay"]) for name in ("alpha", "beta")))
    verdict = judged(in_repository(at(ENDPOINT, skills=skills_of(*(f"skill-{n}" for n in range(15))))), policy)
    assert len(verdict.findings) == 20 and verdict.truncated == 10
    judged_as = [("alpha", n) for n in range(15)] + [("beta", n) for n in range(5)]  # the agents in id order
    assert [finding.fingerprint for finding in verdict.findings] == [
        fingerprint("SW-A2A-021", CARD, f"{name}/skill:skill-{n}\x00skills\x00not_allowed") for name, n in judged_as]


def test_a_card_that_could_not_be_read_is_not_called_outside_the_policy():
    policy = policy_of(policy_agent(endpoint=ENDPOINT))
    not_a_card = {"supportedInterfaces": [{"url": ENDPOINT}]}  # it has no name
    for card in (b"{", b"[]", not_a_card, {}):
        assert judged(in_repository(card), policy) == DelegationVerdict("not_judged")
    # the address that decides may be among those the reader left out
    many = [f"https://elsewhere.example.com/{n}" for n in range(CAPS["interfaces"])]
    assert judged(in_repository(at(*many)), policy) == DelegationVerdict("not_governed")
    assert judged(in_repository(at(*many, ENDPOINT)), policy) == DelegationVerdict("not_judged")
    old = {"name": "Billing", "url": "https://a.example.com/",
           "additionalInterfaces": [{"url": url} for url in (*many, ENDPOINT)]}
    assert judged(in_repository(old), policy) == DelegationVerdict("not_judged")
    # a cut elsewhere leaves nothing open about the addresses
    skills = skills_of(*(str(n) for n in range(CAPS["skills"] + 1)))
    assert judged(in_repository(at(many[0], skills=skills)), policy) == DelegationVerdict("not_governed")


def test_a_card_of_the_repository_takes_no_part_in_who_may_call():
    """Its verdict does not depend on the caller names, and it never says that the caller is not known."""
    policy = policy_of(policy_agent(endpoint=ENDPOINT, callers=["agent:orders"]), policy_agent("orders"))
    for names in (None, frozenset(), HERE, BUILDS_ORDERS):
        assert judged(in_repository(at(ENDPOINT)), policy, names) == DelegationVerdict("governed", agents=("billing",))


# --- where a finding sits, and what identifies it ---------------------------------------------------------------------

def broken(**changes) -> dict:
    """A card of `billing` that breaks each of the three rules over a card."""
    skills = skills_of("pay", "refund")
    skills[0]["securityRequirements"] = [way("key")]
    interfaces = at(ENDPOINT)["supportedInterfaces"]
    return signing_in([way("oauth"), way("basic")], skills=skills, supportedInterfaces=interfaces, **changes)


BROKEN_POLICY = policy_of(policy_agent(endpoint=ENDPOINT, skills=["pay"], signing_key=KEY))


def test_a_finding_on_a_card_sits_at_its_member_and_one_on_a_remote_card_at_the_settings():
    lines = card_bytes(broken()).decode("utf-8").splitlines()
    verdict = judged(in_repository(broken(), verified()), BROKEN_POLICY)
    assert ids(verdict) == ["SW-A2A-021", "SW-A2A-022", "SW-A2A-022", "SW-A2A-023"]
    assert {finding.location.path for finding in verdict.findings} == {CARD}
    skill, top, own, signatures = (finding.location.line for finding in verdict.findings)
    assert lines[skill - 1] == "    {" and lines[skill] == '      "id": "refund",'
    assert shown(verdict)[1].startswith(f"{TOP}/1: ") and lines[top - 1] == "    {" and '"basic"' in lines[top + 1]
    assert shown(verdict)[2].startswith("/skills/0/securityRequirements/0: ") and '"key"' in lines[own + 1]
    assert lines[signatures - 1] == '  "signatures": ['
    unsigned = broken()
    del unsigned["signatures"]
    assert judged(in_repository(unsigned), BROKEN_POLICY).findings[-1].location.line == 1
    remote = judged(listed(ADDRESS, broken(), verified()), BROKEN_POLICY)
    assert shown(remote) == shown(verdict)
    assert {(finding.location.path, finding.location.line) for finding in remote.findings} == {(SETTINGS, None)}


def test_a_finding_is_identified_by_the_agent_the_member_and_the_reason():
    requirement = [requirement_identity(owner, item, 0) for owner, item in (("card", way("basic")), ("skill:pay", way("key")))]
    matched = [("SW-A2A-021", "billing/skill:refund", "skills", "not_allowed"),
               ("SW-A2A-022", f"billing/{requirement[0]}", "securityRequirements", "not_accepted"),
               ("SW-A2A-022", f"billing/{requirement[1]}", "securityRequirements", "not_accepted"),
               ("SW-A2A-023", "billing/card", "signatures", "other_key")]
    here = judged(in_repository(broken(), verified()), BROKEN_POLICY)
    assert [finding.fingerprint for finding in here.findings] == [
        fingerprint(rule_id, CARD, "\x00".join(parts)) for rule_id, *parts in matched]
    remote = judged(listed(ADDRESS, broken(), verified()), BROKEN_POLICY)
    assert [finding.fingerprint for finding in remote.findings] == [
        fingerprint(rule_id, SETTINGS, "\x00".join((*parts, ADDRESS + ".well-known/agent-card.json")))
        for rule_id, *parts in matched]


def test_a_fingerprint_does_not_move_with_the_place_of_a_member():
    before = judged(in_repository(broken(), verified()), BROKEN_POLICY)
    moved = broken()
    moved["skills"] = [*skills_of("new"), *reversed(moved["skills"])]
    moved["securityRequirements"].reverse()
    with_the_new_one = policy_of(policy_agent(endpoint=ENDPOINT, skills=["new", "pay"], signing_key=KEY))
    after = judged(in_repository(moved, verified()), with_the_new_one)
    assert {finding.fingerprint for finding in after.findings} == {finding.fingerprint for finding in before.findings}
    assert [finding.location.line for finding in after.findings] != [finding.location.line for finding in before.findings]


def test_an_alias_of_a_member_is_read_as_the_member():
    """A protobuf reader takes `security_requirements` for `securityRequirements`, and of two spellings the later one."""
    card = signing_in([way("oauth")])
    card["security_requirements"] = [way("key")]
    assert shown(judged(listed(ADDRESS, card), policy_of(policy_agent()))) == [f"{TOP}/0: accepts api_key only"]


# --- the whole pass ---------------------------------------------------------------------------------------------------

def test_one_verdict_for_each_agent_in_their_order():
    policy = policy_of(policy_agent(endpoint=ENDPOINT, callers=[SHOP]), policy_agent("orders", callers=["agent:billing"]))
    agents = [in_repository(at(ENDPOINT)), listed("https://orders.example.com/"), listed(ADDRESS, FULL),
              listed("http://a.example.com/"), in_repository(at("https://a.example.com/")), listed(ADDRESS)]
    verdicts = evaluate_delegation(agents, policy, HERE)
    assert isinstance(verdicts, tuple)
    assert [verdict.delegation for verdict in verdicts] == [
        "governed", "not_allowed", "allowed", "not_allowed", "not_governed", "allowed_unchecked"]
    assert [verdict.agents for verdict in verdicts] == [("billing",), ("orders",), ("billing",), (), (), ("billing",)]
    assert evaluate_delegation(agents, policy, HERE) == verdicts


def test_the_pass_is_fast_at_the_limits():
    """300 cards of the repository with 50 addresses each, 20 remote agents and 100 agents in the policy: an address is compared
    with the policy by a look-up, never with each of its agents in turn (3,000,000 comparisons, about 13 seconds)."""
    policy = policy_of(*(policy_agent(f"agent-{n:03d}", endpoint=f"https://agent-{n:03d}.example.com/a2a") for n in range(100)))
    cards = [in_repository(at(*(f"https://service-{n}.example.com/{i}" for i in range(CAPS["interfaces"]))),
                           path=f"{n}/agent-card.json") for n in range(300)]
    remote = [listed(f"https://agent-{n:03d}.example.com/") for n in range(20)]
    started = time.perf_counter()
    verdicts = evaluate_delegation([*cards, *remote], policy, HERE)
    elapsed = time.perf_counter() - started
    assert {verdict.delegation for verdict in verdicts[:300]} == {"not_governed"}
    assert {verdict.delegation for verdict in verdicts[300:]} == {"allowed_unchecked"}
    assert elapsed < 1.0 * SPEED_FACTOR, elapsed


def test_a_card_full_of_ways_to_sign_in_is_judged_in_one_pass_over_it():
    """The reader takes 500 skills with 50 alternatives each. Only the findings that are kept are built; the rest are counted."""
    skills = skills_of(*(f"skill-{n}" for n in range(CAPS["skills"])))
    for skill in skills:
        skill["securityRequirements"] = [{}] * CAPS["requirements"]
    agent = listed(ADDRESS, signing_in([way("oauth")], skills=skills))
    started = time.perf_counter()
    verdict = judged(agent, policy_of(policy_agent()))
    elapsed = time.perf_counter() - started
    assert len(verdict.findings) == 20 and verdict.truncated == CAPS["skills"] * CAPS["requirements"] - 20
    assert elapsed < 0.5 * SPEED_FACTOR, elapsed
