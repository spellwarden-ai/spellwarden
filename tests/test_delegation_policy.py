"""1.47.0: the delegation policy, the `delegation` member of a pack document of schema 2: which agents an organisation's agents may
call, who may call each, which skills may be handed over, how callers sign in and how long a chain of calls may grow.

Each field rule is checked here with its refusals and its message, against `validate_delegation` and against the JSON schema: a
refusal the schema can state is refused by both, and one it cannot state is marked with `only_code`, so that the list of those in the
schema's description stays true. After the field rules, the chain check and the limits."""
from __future__ import annotations

import copy
import itertools
import json
import os
import random
import time
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from spellwarden_scan.packs import (
    ENFORCEMENT_IDS, IDENTITY_KINDS, MAX_DOCUMENT_BYTES, REPO_IDENTITY_RE, ChainResult, DelegationPolicy, PackError, PolicyAgent,
    canonical_json, delegation_chain, make_pack_document, validate_delegation, validate_pack,
)

# Wall-clock budgets scale with SPELLWARDEN_SPEED_FACTOR when it is set (CI sets 3), as in tests/test_codeservers_projects.py
SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "pack.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
PID = "3b1e8c2a9d7f4e605a1b2c3d4e5f6071"
KEY = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

BILLING = {
    "id": "billing", "name": "Billing agent", "card_url": "https://billing.example.com/",
    "endpoint": "https://billing.example.com/a2a/v1", "signing_key": KEY,
    "callers": ["agent:orders", "repo:github:github.com/example/storefront"], "skills": ["create-invoice", "get-invoice"],
    "runtime_service": "billing-agent", "repository": "github:github.com/example/billing-service",
}
ORDERS = {
    "id": "orders", "name": "Orders agent", "card_url": "https://orders.example.com/", "endpoint": None, "signing_key": None,
    "callers": ["*"], "skills": ["*"], "runtime_service": None, "repository": None,
}
VALID = {"max_chain": 3, "accept_identities": ["oauth2", "mtls"], "agents": [BILLING, ORDERS]}


def policy(**changes) -> dict:
    return {**copy.deepcopy(VALID), **changes}


def with_billing(**changes) -> dict:
    """The valid policy with fields of its first agent changed."""
    return policy(agents=[{**copy.deepcopy(BILLING), **changes}, copy.deepcopy(ORDERS)])


def document(member: object, **pack) -> dict:
    return make_pack_document(pack_id=PID, name=pack.get("name", "Platform team"), version="1.0",
                              description=pack.get("description", ""), rules=dict.fromkeys(ENFORCEMENT_IDS, True), org_rules=[],
                              delegation=member)


def accepted(member: dict) -> DelegationPolicy:
    """The policy as read, after checking that the document that holds it is accepted by the code and by the schema."""
    found = validate_delegation(member)
    assert found.to_dict() == member
    assert validate_pack(document(member)).delegation == found
    VALIDATOR.validate(document(member))
    return found


def refused(member: object, message: str, *, only_code: bool = False) -> None:
    with pytest.raises(PackError) as caught:
        validate_delegation(member)
    assert (caught.value.code, caught.value.message) == ("bad_delegation", message)
    doc = document(VALID)
    doc["delegation"] = member
    with pytest.raises(PackError) as caught:
        validate_pack(doc)
    assert (caught.value.code, caught.value.message) == ("bad_delegation", message)
    assert VALIDATOR.is_valid(doc) is only_code


# --- the member ---------------------------------------------------------------------------------------------------

def test_a_valid_policy_is_read_into_its_own_types():
    found = accepted(VALID)
    assert (found.max_chain, found.accept_identities) == (3, ("oauth2", "mtls"))
    assert found.agents[0] == PolicyAgent(
        id="billing", name="Billing agent", card_url="https://billing.example.com/", endpoint="https://billing.example.com/a2a/v1",
        signing_key=KEY, callers=("agent:orders", "repo:github:github.com/example/storefront"),
        skills=("create-invoice", "get-invoice"), runtime_service="billing-agent",
        repository="github:github.com/example/billing-service")
    assert [agent.id for agent in found.agents] == ["billing", "orders"]
    assert list(found.to_dict()) == ["max_chain", "accept_identities", "agents"]
    assert list(found.to_dict()["agents"][0]) == list(BILLING)


def test_a_policy_is_a_copy_of_what_it_was_read_from():
    member = policy()
    found = validate_delegation(member)
    member["agents"][0]["callers"].append("agent:archive")
    found.to_dict()["agents"][0]["skills"].append("delete-invoice")
    assert found == validate_delegation(VALID)


@pytest.mark.parametrize("member", [
    None, [], "x", {}, {**VALID, "note": "x"}, {key: value for key, value in VALID.items() if key != "max_chain"},
    {key: value for key, value in VALID.items() if key != "agents"},
], ids=["null", "list", "text", "empty", "another key", "no max_chain", "no agents"])
def test_the_member_is_an_object_with_three_keys(member):
    refused(member, "The delegation block is an object with exactly the keys max_chain, accept_identities and agents.")


@pytest.mark.parametrize("value", [0, 6, -1, 2.5, "3", True, False, [3]])
def test_the_chain_limit_is_null_or_one_to_five(value):
    refused(policy(max_chain=value), "The chain limit is null or a whole number from 1 to 5.")


@pytest.mark.parametrize("value", [None, 1, 2, 3, 4, 5])
def test_every_chain_limit_from_one_to_five_and_none_are_accepted(value):
    assert accepted(policy(max_chain=value, agents=[ORDERS])).max_chain == value


IDENTITIES = ("The accepted identities are one or more of api_key, http_bearer, http_other, oauth2, openid_connect and mtls, each once, "
              "in that order.")


@pytest.mark.parametrize("value", [None, "oauth2", [], {}, ["oauth2", "passkey"], ["OAuth2"], ["oauth2", "oauth2"], [None], [["oauth2"]],
                                   ["oauth2\n"]])
def test_the_accepted_identities_are_known_kinds_each_once(value):
    refused(policy(accept_identities=value), IDENTITIES)


def test_the_accepted_identities_keep_the_order_of_the_kinds():
    assert IDENTITY_KINDS == ("api_key", "http_bearer", "http_other", "oauth2", "openid_connect", "mtls")
    refused(policy(accept_identities=["mtls", "oauth2"]), IDENTITIES, only_code=True)
    for size in range(1, len(IDENTITY_KINDS) + 1):
        for kinds in itertools.combinations(IDENTITY_KINDS, size):
            assert validate_delegation(policy(accept_identities=list(kinds))).accept_identities == kinds
    accepted(policy(accept_identities=list(IDENTITY_KINDS)))


# --- the agents ---------------------------------------------------------------------------------------------------

def numbered(count: int) -> list[dict]:
    return [{**ORDERS, "id": f"a{n:03d}", "card_url": f"https://a{n:03d}.example.com/"} for n in range(count)]


def test_a_policy_names_at_most_100_agents_and_may_name_none():
    message = "The delegation block names at most 100 agents, as a list."
    for value in (None, {}, "billing", numbered(101)):
        refused(policy(agents=value), message)
    assert len(accepted(policy(agents=numbered(100))).agents) == 100
    assert accepted(policy(agents=[])).agents == ()


AGENT_KEYS = ("an agent is an object with exactly the keys id, name, card_url, endpoint, signing_key, callers, skills, runtime_service "
              "and repository.")


@pytest.mark.parametrize("key", list(BILLING))
def test_every_key_of_an_agent_is_required(key):
    short = {name: value for name, value in BILLING.items() if name != key}
    refused(policy(agents=[short, ORDERS]), f"Agent {'number 1' if key == 'id' else 'billing'}: {AGENT_KEYS}")


def test_an_agent_is_an_object_without_other_keys():
    refused(with_billing(url="https://billing.example.com/"), f"Agent billing: {AGENT_KEYS}")
    refused(policy(agents=[BILLING, "orders"]), f"Agent number 2: {AGENT_KEYS}")
    refused(policy(agents=[None]), f"Agent number 1: {AGENT_KEYS}")


@pytest.mark.parametrize("value", [None, 7, "", "Billing", "-billing", "bill_ing", "bill.ing", "bill ing", "bílling", "a" * 41, ["billing"],
                                   "billing\n# yaml: 1", "agent:billing"])
def test_the_id_of_an_agent(value):
    """A refused id is not repeated in the message: the agent is named by its place in the list."""
    refused(policy(agents=[{**BILLING, "id": value}, ORDERS]),
            "Agent number 1: the id is 1 to 40 lower-case letters, digits or hyphens and starts with a letter or a digit.")


@pytest.mark.parametrize("value", ["a", "0", "a" * 40, "0-9", "a--", "ab-1"])
def test_ids_at_the_edges_of_the_rule_are_accepted(value):
    accepted(policy(agents=[{**ORDERS, "id": value}]))


def test_the_agents_have_distinct_ids_in_id_order():
    refused(policy(agents=[ORDERS, BILLING]), "Agent billing: agents have distinct ids, in id order.", only_code=True)
    twice = {**ORDERS, "card_url": "https://other.example.com/"}
    refused(policy(agents=[ORDERS, twice]), "Agent orders: agents have distinct ids, in id order.", only_code=True)
    # the order of the characters: a hyphen comes before a digit, a digit before a letter
    ids = ["a", "a-b", "a0", "aa", "b"]
    assert ids == sorted(ids)
    accepted(policy(agents=[{**agent, "id": name} for name, agent in zip(ids, numbered(5), strict=True)]))


@pytest.mark.parametrize("value", [None, 7, "", "   ", "n" * 81, "Billing\nagent", "Billing\u2028agent", "Billing\u202eagent",
                                   "Billing\u200dagent", "Billing\x00", "Billing\n"])
def test_the_name_of_an_agent(value):
    refused(with_billing(name=value),
            "Agent billing: the name is 1 to 80 characters on one line, without control or format characters.")


@pytest.mark.parametrize("value", ["B", "n" * 80, 'The "billing" agent: # - | `x`', "Équipe facturation", "請求エージェント"])
def test_names_that_are_accepted(value):
    accepted(with_billing(name=value))


# --- the two addresses --------------------------------------------------------------------------------------------

CARD_URL = "Agent billing: the card address is an https:// address of at most 1000 characters without a user name, a fragment or ${."
ENDPOINT = ("Agent billing: the endpoint is null or an https:// address of at most 1000 characters without a user name, a query, a fragment "
            "or ${.")
NO_ADDRESS = [
    7, "", "billing.example.com", "/card.json", "http://billing.example.com/", "HTTPS://billing.example.com/", "https:billing.example.com",
    "https://", "https:///card.json", "https://:8443/", "https://@billing.example.com/", "https://user@billing.example.com/",
    "https://user:word@billing.example.com/", "https://good.example.com\\@billing.example.com/", "https://billing.example.com/#card",
    "https://billing.example.com/#", "https://${TENANT}.example.com/", "https://billing.example.com/${TENANT}", "https://billing.example.com/a b",
    " https://billing.example.com/", "https://billing.example.com/ ", "https://billing.example.com/\n", "https://billing.example.com/\u00a0",
    "https://billing\u200b.example.com/", "https://billing.example.com/\u202e", "https://billing.example.com/" + "a" * 973,
    # no wildcard, and no character that is in no host: such an address would be stored and match no agent, ever
    "https://*.example.com/", "https://billing.example.com]/", "https://[billing.example.com]/", "https://[::1/",
    "https://billing%2eexample.com/", "https://other.example.com\\.billing.example.com/", 'https://billing".example.com/',
    "https://billing.example.com:8443x/", "https://billing.example.com:123456/",
]
# What the schema's pattern cannot tell: whether the numbers of a port or of an IPv6 address are ones that exist.
UNREADABLE_ADDRESS = ["https://[abc:]/", "https://[1:2:3]/", "https://billing.example.com:99999/", "https://billing.example.com:0/",
                      "https://billing.example.com:000/"]


@pytest.mark.parametrize("value", [None, *NO_ADDRESS])
def test_the_card_address_of_an_agent(value):
    refused(with_billing(card_url=value), CARD_URL)


@pytest.mark.parametrize("value", [*NO_ADDRESS, "https://billing.example.com/a2a?tenant=1", "https://billing.example.com?",
                                   "https://billing.example.com/a2a?"])
def test_the_endpoint_of_an_agent(value):
    refused(with_billing(endpoint=value), ENDPOINT)


@pytest.mark.parametrize("value", UNREADABLE_ADDRESS)
def test_an_address_without_a_usable_host_or_port_is_refused(value):
    refused(with_billing(card_url=value), CARD_URL, only_code=True)
    refused(with_billing(endpoint=value), ENDPOINT, only_code=True)


@pytest.mark.parametrize("value", [
    "https://billing.example.com", "https://Billing.Example.com:8443/a2a/v1", "https://10.0.0.7/a2a", "https://[::1]:8443/a2a",
    "https://billing_agent.internal/a2a", "https://bücher.example.com/a2a", "https://billing.example.com:/a2a", "https://billing.example.com/@team/a2a", "https://billing.example.com/" + "a" * 972,
])
def test_addresses_both_fields_accept(value):
    assert accepted(with_billing(card_url=value)).agents[0].card_url == value
    assert accepted(with_billing(endpoint=value)).agents[0].endpoint == value


@pytest.mark.parametrize("value", ["https://billing.example.com/card.json?tenant=1&format=1.0", "https://billing.example.com?tenant=a@b",
                                   "https://billing.example.com/?next=https://other.example.com/"])
def test_a_card_address_may_have_a_query(value):
    accepted(with_billing(card_url=value))


def test_two_spellings_of_one_card_address_are_refused():
    """The addresses are compared as the scanner compares them everywhere: the address the card is read at, normalised, with its query
    sorted."""
    message = "Agents billing and orders have the same card address."
    base = "https://billing.example.com/"
    for other in (base, "https://billing.example.com", "https://BILLING.example.com/", "https://billing.example.com:443/", base + "?x=1",
                  base + ".well-known/agent-card.json"):
        refused(policy(agents=[{**BILLING, "card_url": base}, {**ORDERS, "card_url": other}]), message, only_code=True)
    refused(policy(agents=[{**BILLING, "card_url": base + "card.json?b=2&a=1"}, {**ORDERS, "card_url": base + "card.json?a=1&b=2"}]),
            message, only_code=True)
    for other in (base + "card.json", base + "orders/", "https://billing.example.com:8443/", "https://billing.example.com./"):
        accepted(policy(agents=[{**BILLING, "card_url": base}, {**ORDERS, "card_url": other}]))
    accepted(policy(agents=[{**BILLING, "card_url": base + "card.json?a=1"}, {**ORDERS, "card_url": base + "card.json?a=2"}]))


def test_two_agents_may_share_an_endpoint():
    accepted(policy(agents=[BILLING, {**ORDERS, "endpoint": BILLING["endpoint"]}]))


# --- keys, callers, skills, the name in runtime traces, the repository --------------------------------------------

@pytest.mark.parametrize("value", [7, "", KEY[:-1], KEY + "A", KEY[:-1] + "=", KEY[:-1] + "+", KEY + "\n", [KEY]])
def test_the_signing_key_of_an_agent(value):
    refused(with_billing(signing_key=value),
            "Agent billing: the signing key is null or an RFC 7638 SHA-256 thumbprint of 43 characters.")


CALLERS = ("Agent billing: the callers are * alone, or 1 to 50 distinct entries of the form agent:<id> or repo:<repository identity>.")


def repos(count: int) -> list[str]:
    return [f"repo:github:github.com/example/r{n}" for n in range(count)]


@pytest.mark.parametrize("value", [
    None, "*", [], {}, ["*", "agent:orders"], ["agent:orders", "*"], ["*", "*"], ["agent:orders", "agent:orders"], [None], [["*"]], [""],
    ["orders"], ["agent:"], ["agent:Orders"], ["agent:orders\n"], ["agent:*"], ["Agent:orders"], ["repo:"], ["repo:*"],
    ["repo:github.com/example/storefront"], ["github:github.com/example/storefront"], ["repo:github:github.com/example/storefront\n"],
    repos(51),
])
def test_the_callers_of_an_agent(value):
    refused(with_billing(callers=value), CALLERS)


def test_callers_keep_the_order_they_are_written_in():
    written = ["repo:github:github.com/example/storefront", "agent:orders", "repo:github:github.com/example/Storefront"]
    assert accepted(with_billing(callers=written)).agents[0].callers == tuple(written)
    assert accepted(with_billing(callers=["*"])).agents[0].callers == ("*",)
    assert len(accepted(with_billing(callers=repos(50))).agents[0].callers) == 50


def test_a_caller_names_another_agent_of_the_policy():
    refused(with_billing(callers=["agent:orders", "agent:ledger"]),
            "Agent billing: the caller agent:ledger names no other agent of this pack.", only_code=True)
    refused(with_billing(callers=["agent:billing"]),
            "Agent billing: the caller agent:billing names no other agent of this pack.", only_code=True)


@pytest.mark.parametrize("value", [None, "*", [], {}, ["*", "get-invoice"], ["get-invoice", "*"], ["get-invoice", "get-invoice"], [None], [7],
                                   [""], ["  "], ["s" * 129], [" " * 100 + "s" * 100], ["get\ninvoice"], ["get-invoice\n"],
                                   ["get\u200binvoice"], [["*"]], [f"s{n}" for n in range(101)]])
def test_the_skills_of_an_agent(value):
    refused(with_billing(skills=value),
            "Agent billing: the skills are * alone, or 1 to 100 distinct skill ids of 1 to 128 characters.")


def test_skill_ids_are_kept_as_written():
    written = ["s" * 128, "Get Invoice", "get-invoice", "rechnung/öffnen", "**"]
    assert accepted(with_billing(skills=written)).agents[0].skills == tuple(written)
    assert accepted(with_billing(skills=["*"])).agents[0].skills == ("*",)
    assert len(accepted(with_billing(skills=[f"s{n}" for n in range(100)])).agents[0].skills) == 100


@pytest.mark.parametrize("value", [7, "", "  ", "s" * 129, "billing\nagent", "billing\u2028agent", "billing-agent\n", ["billing"]])
def test_the_name_in_runtime_traces(value):
    refused(with_billing(runtime_service=value), "Agent billing: the name in runtime traces is null or 1 to 128 characters on one line.")


def test_names_in_runtime_traces_that_are_accepted():
    for value in (None, "s", "s" * 128, "billing agent (eu)"):
        accepted(with_billing(runtime_service=value))


REPOSITORY = ("Agent billing: the repository is null or a repository identity such as github:github.com/example/billing-service.")
VECTORS = json.loads((ROOT / "tests" / "vectors" / "repo_identity.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("vector", VECTORS, ids=[f"{n}-{'valid' if v['valid'] else 'refused'}" for n, v in enumerate(VECTORS)])
def test_the_repository_identity_vectors(vector):
    """One pattern for the repository an agent is built from and for a caller `repo:<identity>`."""
    identity = vector["identity"]
    assert (REPO_IDENTITY_RE.fullmatch(identity) is not None) is vector["valid"]
    if vector["valid"]:
        accepted(with_billing(repository=identity, callers=[f"repo:{identity}"]))
    else:
        refused(with_billing(repository=identity), REPOSITORY)
        refused(with_billing(callers=[f"repo:{identity}"]), CALLERS)


def test_the_vectors_hold_both_answers_and_a_repository_is_text():
    assert {vector["valid"] for vector in VECTORS} == {True, False}
    refused(with_billing(repository=7), REPOSITORY)
    refused(with_billing(repository=["github:github.com/example/billing-service"]), REPOSITORY)


def test_a_trailing_line_break_is_refused_in_every_pattern_field():
    """`$` in a pattern accepts one line break at the end of the text, and an address or an id with one would start a line of its own in
    a file made from the policy."""
    for field in ("card_url", "endpoint", "signing_key", "repository", "name", "runtime_service"):
        accepted(with_billing(**{field: BILLING[field]}))
        with pytest.raises(PackError):
            validate_delegation(with_billing(**{field: BILLING[field] + "\n"}))
    with pytest.raises(PackError):
        validate_delegation(policy(agents=[{**BILLING, "id": "billing\n"}, ORDERS]))
    for field in ("callers", "skills"):
        for entry in BILLING[field]:
            with pytest.raises(PackError):
                validate_delegation(with_billing(**{field: [entry + "\n"]}))
    with pytest.raises(PackError):
        validate_delegation(policy(accept_identities=["oauth2\n"]))


def test_the_schema_and_the_code_hold_one_pattern_for_a_repository():
    stated = SCHEMA["$defs"]["repositoryIdentity"]["pattern"]
    assert stated == REPO_IDENTITY_RE.pattern.removesuffix("$") + "(?![\\s\\S])"
    assert SCHEMA["$defs"]["delegation"]["properties"]["accept_identities"]["items"]["enum"] == list(IDENTITY_KINDS)


# --- the chain check ----------------------------------------------------------------------------------------------

def graph(callers: dict[str, list[str]], max_chain: int | None = None) -> dict:
    """A policy whose agents are the keys, in id order, with the callers given."""
    return policy(max_chain=max_chain, agents=[
        {**ORDERS, "id": name, "card_url": f"https://{name}.example.com/", "callers": callers[name]} for name in sorted(callers)])


def chain(callers: dict[str, list[str]]) -> ChainResult:
    return delegation_chain(validate_delegation(graph(callers)))


REPO = "repo:github:github.com/example/storefront"


@pytest.mark.parametrize(("callers", "expected"), [
    ({}, ChainResult(0, (), ())),
    ({"a": ["*"], "b": [REPO], "c": ["*"]}, ChainResult(1, ("outside", "a"), ())),
    ({"orders": ["*"], "billing": ["agent:orders"], "ledger": ["agent:billing"]},
     ChainResult(3, ("outside", "orders", "billing", "ledger"), ())),
    # `*` is any caller outside the pack, never another agent of it
    ({"a": ["*"], "b": ["*"]}, ChainResult(1, ("outside", "a"), ())),
    ({"billing": ["agent:ledger", REPO], "ledger": ["agent:billing"]}, ChainResult(None, (), ("billing", "ledger"))),
    ({"a": ["*"], "x": ["agent:y"], "y": ["agent:x"]}, ChainResult(1, ("outside", "a"), ())),
    ({"x": ["agent:y"], "y": ["agent:x"]}, ChainResult(0, (), ())),
    # what a loop nobody outside reaches calls is reached by nobody through it
    ({"a": ["*"], "b": ["agent:a", "agent:y"], "x": ["agent:y"], "y": ["agent:x"]}, ChainResult(2, ("outside", "a", "b"), ())),
    # of two longest paths, the one whose ids come first
    ({"a": ["*"], "b": ["*"], "c": ["agent:b"], "d": ["agent:a", "agent:c"], "e": ["agent:a"], "f": ["agent:e"]},
     ChainResult(3, ("outside", "a", "e", "f"), ())),
    # an agent called `outside` is an agent
    ({"outside": ["*"], "a": ["agent:outside"]}, ChainResult(2, ("outside", "outside", "a"), ())),
    ({"outside": ["agent:a"], "a": ["agent:outside"]}, ChainResult(0, (), ())),
], ids=["no agents", "a star", "three steps", "two agents anyone calls", "a loop", "a loop nobody outside reaches", "only such a loop",
        "an edge out of such a loop", "a tie", "an agent called outside", "a loop through an agent called outside"])
def test_the_longest_chain_of_a_policy(callers, expected):
    assert chain(callers) == expected


@pytest.mark.parametrize(("callers", "loop"), [
    # entered at c, written from its smallest id, in the order of the calls
    ({"c": [REPO, "agent:b"], "a": ["agent:c"], "b": ["agent:a"]}, ("a", "b", "c")),
    # the loop with the smallest id, not the one that is found first or is shorter
    ({"m": [REPO, "agent:n"], "n": ["agent:m"], "b": ["agent:m", "agent:d"], "c": ["agent:b"], "d": ["agent:c"]}, ("b", "c", "d")),
    # of the loops through the smallest id, the shortest, although the longer one comes first in id order
    ({"a": [REPO, "agent:d", "agent:c"], "b": ["agent:a"], "c": ["agent:b"], "d": ["agent:a"]}, ("a", "d")),
    # of its shortest loops, the first in id order
    ({"a": [REPO, "agent:c", "agent:d"], "b": ["agent:a"], "c": ["agent:b"], "d": ["agent:b"]}, ("a", "b", "c")),
    # an agent between two loops is on none of them
    ({"y": [REPO, "agent:z"], "z": ["agent:y"], "a": ["agent:y"], "k": ["agent:a", "agent:l"], "l": ["agent:k"]}, ("k", "l")),
], ids=["from the smallest id", "the smallest id", "the shortest", "the first of two", "between two loops"])
def test_the_loop_that_is_named(callers, loop):
    assert chain(callers) == ChainResult(None, (), loop)


def by_hand(callers: dict[str, list[str]]) -> ChainResult:
    """The same answer from every path of the graph, one by one."""
    paths, loops = [()], []
    pending = [(name,) for name in callers if any(c == "*" or c.startswith("repo:") for c in callers[name])]
    while pending:
        path = pending.pop()
        paths.append(path)
        for name in callers:
            if f"agent:{path[-1]}" not in callers[name]:
                continue
            if name in path:
                loop = path[path.index(name):]
                start = loop.index(min(loop))
                loops.append(loop[start:] + loop[:start])
            else:
                pending.append((*path, name))
    if loops:
        smallest = min(loop[0] for loop in loops)
        return ChainResult(None, (), min((loop for loop in loops if loop[0] == smallest), key=lambda loop: (len(loop), loop)))
    longest = max(len(path) for path in paths)
    return ChainResult(longest, ("outside", *min(path for path in paths if len(path) == longest)) if longest else (), ())


def test_the_chain_is_the_one_found_by_walking_every_path():
    draw = random.Random(20261224)
    seen = {"loop": 0, "chain": 0}
    for _ in range(600):
        names = "abcdef"[:draw.randint(1, 6)]
        share = draw.choice((0.15, 0.3, 0.5))
        callers = {name: [f"agent:{other}" for other in names if other != name and draw.random() < share] for name in names}
        for name in names:
            if not callers[name] or draw.random() < 0.15:
                callers[name].append(REPO)
        found = chain(callers)
        assert found == by_hand(callers), callers
        seen["loop" if found.loop else "chain"] += 1
    assert min(seen.values()) > 100


def test_the_chain_does_not_depend_on_the_order_of_a_policy_built_by_hand():
    """`delegation_chain` takes any `DelegationPolicy`, also one that `validate_delegation` has not read."""
    found = validate_delegation(graph({"a": ["*"], "b": ["*"], "c": ["agent:b", "agent:a"], "d": ["agent:a"]}))
    turned = DelegationPolicy(found.max_chain, found.accept_identities, tuple(reversed(found.agents)))
    assert delegation_chain(turned) == delegation_chain(found) == ChainResult(2, ("outside", "a", "c"), ())


LONG = {"orders": ["*"], "billing": ["agent:orders"], "ledger": ["agent:billing"], "archive": ["agent:ledger"]}
LOOP = {"billing": ["agent:ledger", REPO], "ledger": ["agent:billing"]}


def test_a_repository_that_builds_an_agent_still_calls_from_outside_when_it_is_named_as_a_repository():
    """An edge from the agent would make a loop of two agents one repository builds and lets call each other by its name."""
    repository = "github:github.com/acme/x"
    first, second = ({**ORDERS, "id": name, "card_url": f"https://{name}.example.com/", "callers": [f"repo:{repository}"],
                      "repository": repository} for name in ("a", "b"))
    assert accepted(policy(agents=[first, second], max_chain=1)).max_chain == 1


def test_a_chain_longer_than_the_limit_is_refused():
    refused(graph(LONG, 3), "The agents this pack allows can form a chain of 4 calls (outside, orders, billing, ledger, archive), longer than "
                            "the limit of 3. Remove a caller or raise the limit.", only_code=True)
    refused(graph(LONG, 1), "The agents this pack allows can form a chain of 4 calls (outside, orders, billing, ledger, archive), longer than "
                            "the limit of 1. Remove a caller or raise the limit.", only_code=True)
    for limit in (4, 5, None):
        accepted(graph(LONG, limit))


def test_a_loop_that_can_be_reached_is_refused_at_any_limit():
    for limit in (1, 5):
        refused(graph(LOOP, limit), "The agents this pack allows can call each other in a loop: billing, ledger, billing. Remove a caller to "
                                    "break it.", only_code=True)
    accepted(graph(LOOP, None))


def test_two_agents_that_anyone_calls_stay_within_every_limit():
    for limit in (1, 3):
        accepted(graph({"a": ["*"], "b": ["*"]}, limit))
    accepted(graph({"a": ["*"], "x": ["agent:y"], "y": ["agent:x"]}, 1))  # a loop nobody outside reaches


# --- the limits ---------------------------------------------------------------------------------------------------

def dense(count: int, *, loop: bool = False) -> dict:
    """`count` agents, each called by the 49 agents before it (all of them, for the first 49) and by a repository: the number of paths
    doubles with every agent. With `loop`, the first agent is also called by the last."""
    names = [f"a{n:03d}" for n in range(count)]
    callers = {name: [REPO, *(f"agent:{other}" for other in names[max(0, n - 49):n])] for n, name in enumerate(names)}
    if loop:
        callers[names[0]].append(f"agent:{names[-1]}")
    return graph(callers)


def test_the_chain_check_is_fast_on_the_densest_policy():
    members = [dense(100), dense(100, loop=True)]
    assert max(len(agent["callers"]) for agent in members[0]["agents"]) == 50
    started = time.perf_counter()
    straight, looped = [delegation_chain(validate_delegation(member)) for member in members]
    assert time.perf_counter() - started < 1.0 * SPEED_FACTOR
    assert straight == ChainResult(100, ("outside", *(f"a{n:03d}" for n in range(100))), ())
    # 99 steps to the last agent in jumps of 49: 1, 50, 99, and back
    assert looped == ChainResult(None, (), ("a000", "a001", "a050", "a099"))


def largest(**lists) -> dict:
    """A policy of 100 agents with every text at its longest. A repository identity has no length of its own; 512 characters is more than
    any forge gives."""
    agents = []
    for n in range(100):
        host = f"https://a{n:03d}.example.com/"
        agents.append({
            "id": f"a{n:03d}" + "x" * 36, "name": "N" * 80, "card_url": host + "c" * (1000 - len(host)),
            "endpoint": host + "e" * (1000 - len(host)), "signing_key": KEY, "callers": ["*"], "skills": ["*"],
            "runtime_service": "s" * 128, "repository": "github:github.com/" + "r" * (512 - 18), **lists})
    return {"max_chain": 5, "accept_identities": list(IDENTITY_KINDS), "agents": agents}


def test_the_largest_policy_stays_under_the_document_size():
    doc = document(largest(), name="N" * 80, description="D" * 500)
    pack = validate_pack(doc)
    assert len(pack.delegation.agents) == 100
    assert 290_000 < len(canonical_json(pack)) < MAX_DOCUMENT_BYTES
    VALIDATOR.validate(doc)


def test_a_policy_whose_lists_pass_the_document_size_is_refused():
    """The lists of every agent at their longest do not fit one document; the message says what to shorten."""
    for lists in ({"skills": [f"{n:03d}" + "s" * 125 for n in range(100)]}, {"callers": repos(50)}):
        doc = document(largest(**lists), name="N" * 80, description="D" * 500)
        with pytest.raises(PackError) as caught:
            validate_pack(doc)
        assert (caught.value.code, caught.value.message) == (
            "too_many_org_rules", "The pack is larger than 300 000 bytes. Include fewer org rules or agents, or shorten their text, caller "
                                  "and skill lists.")
