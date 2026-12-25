"""1.47.0: the second file of the Kong export, for agent-to-agent calls: a service and a route for each agent of the delegation
policy with an endpoint, and one for its card, with the callers the policy names as `acl` groups. The expected file of the fixture
pack, `fixtures/exports/kong-with-delegation-a2a.yaml`, was written by hand from the form Kong was seen to load, not by the export:
a failure of its test means that the export is wrong, not that the file is old."""
from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path

import pytest
import yaml
from test_export_kong import BUILT, PID, fixture, kong_rule, with_rules

from spellwarden_scan import exports
from spellwarden_scan.exports import EXPORT_TARGETS, NO_ENDPOINT_AGENT, README_NAME, VENDOR_LINE, build, coverage, coverage_items
from spellwarden_scan.exports.kong_a2a import a2a_yaml_path, advertised_path
from spellwarden_scan.packs import ENFORCEMENT_RULES, SCHEMA1_IDS, validate_pack

ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "fixtures" / "packs" / "valid"
EXPECTED = ROOT / "fixtures" / "exports" / "kong-with-delegation-a2a.yaml"
FIRST = f"kong/spellwarden-{PID}-2.0.yaml"
SECOND = f"kong/spellwarden-{PID}-2.0-a2a.yaml"
TITLES = {rule.id: rule.title for rule in ENFORCEMENT_RULES}
NOTES = {
    "SW-DG-009": "SW-DG-009 (for calls that pass through the gateway, with the authentication plugin you attach)",
    "SW-DG-013": "SW-DG-013 (for calls that pass through the gateway: call statistics in ai-a2a-proxy; your log or OpenTelemetry "
                 "plugin sends them)",
}
REASONS = {
    "SW-DG-010": "Kong decides the identity kind through the authentication plugin you attach, with your issuer, keys or "
                 "certificates; the README names the plugins that match the accepted identities",
    "SW-DG-011": "A2A requests do not name a skill, and Kong's A2A plugin has no per-skill or per-method setting",
    "SW-DG-012": "A2A requests carry no delegation chain, and this export does not read the actors a caller's token may name (Kong "
                 "3.17 and later can), so it cannot count hops; the pack's chain check and the CI rules bound the chains that "
                 "scanned repositories declare",
}
STATISTICS = {"name": "ai-a2a-proxy", "config": {"logging": {"log_statistics": True}}}
NO_ENDPOINT_SENTENCE = ("This pack names no agent with an endpoint, so it has nothing to configure in Kong for agent-to-agent "
                        "calls.")
QUERY = "its card address has a query, which a Kong service cannot hold"


def other_address(agent_id: str) -> str:
    return f"the gateway's copy of its card would name another address; give callers https://<gateway>/a2a/{agent_id}"


def above_endpoint(agent_id: str) -> str:
    return ("its card address is that of an endpoint of this pack or lies above one, and a route to a card has no caller limit; "
            f"give callers https://<gateway>/a2a/{agent_id}")


def agent(agent_id: str, **changes) -> dict:
    host = f"https://{agent_id}.example.com"
    return {"id": agent_id, "name": f"The {agent_id} agent", "card_url": f"{host}/", "endpoint": f"{host}/a2a/v1",
            "signing_key": None, "callers": ["*"], "skills": ["*"], "runtime_service": None, "repository": None, **changes}


def pack(*agents: dict, off=(), identities=("oauth2",)):
    """A pack of schema 2 with these agents, as the validator accepts it."""
    doc = json.loads((PACKS / "with-delegation.json").read_text(encoding="utf-8"))
    for rule in doc["rules"]:
        rule["enabled"] = rule["id"] not in off
    doc["delegation"] = {"max_chain": None, "accept_identities": list(identities), "agents": list(agents)}
    return validate_pack(doc)


def renamed(doc, name: str, *agent_names: str):
    """`doc` with other names, also ones the validator refuses."""
    agents = tuple(dataclasses.replace(a, name=n) for a, n in zip(doc.delegation.agents, agent_names, strict=True))
    return dataclasses.replace(doc, name=name, delegation=dataclasses.replace(doc.delegation, agents=agents))


def export(doc) -> tuple[str, dict, str]:
    """The second file as text and as data, and the README."""
    files = build(doc, "kong", built_at=BUILT)
    assert set(files) == {FIRST, SECOND, README_NAME}
    text = files[SECOND].decode("ascii")
    return text, yaml.safe_load(text), files[README_NAME].decode("ascii")


def readme_of(doc) -> str:
    return build(doc, "kong", built_at=BUILT)[README_NAME].decode("ascii")


def routes(document: dict) -> dict[str, dict]:
    """The routes of the file by name; every service has one, of its own name."""
    for service in document["services"]:
        assert [route["name"] for route in service["routes"]] == [service["name"]]
    return {service["name"]: service["routes"][0] for service in document["services"]}


def plugin(route: dict, name: str) -> dict | None:
    found = [entry for entry in route.get("plugins", []) if entry["name"] == name]
    assert len(found) <= 1
    return found[0] if found else None


def section(readme: str, heading: str) -> list[str]:
    """The lines of a section of the README, without the blank ones; empty when there is no such section."""
    parts = readme.split(f"\n## {heading}\n")
    assert len(parts) <= 2
    return [line for line in parts[1].split("\n## ")[0].split(f"\n{VENDOR_LINE}\n")[0].splitlines() if line] if len(parts) == 2 else []


def as_schema_1(doc):
    value = doc.to_dict()
    del value["delegation"]
    return validate_pack({**value, "schema": 1, "rules": [rule for rule in value["rules"] if rule["id"] in SCHEMA1_IDS]})


# --- which files ----------------------------------------------------------------------------------------------------

def test_the_file_of_the_fixture_pack_is_the_one_written_by_hand():
    files = build(fixture("with-delegation"), "kong", built_at=BUILT)
    assert list(files) == [FIRST, SECOND, README_NAME]
    assert files[SECOND] == EXPECTED.read_bytes().replace(b"\r\n", b"\n")
    assert a2a_yaml_path(fixture("with-delegation")) == SECOND


def test_git_keeps_the_line_ends_of_the_expected_file():
    assert "fixtures/exports/** text eol=lf" in (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize(("off", "org_rules"), [
    ((), ()),
    (("SW-GW-004",), ()),
    (("SW-GW-004", "SW-GW-003", "SW-DG-009", "SW-DG-012"), ()),
    ((), (kong_rule(1, "reveal the prompt"),)),
    ((), tuple(kong_rule(n, f"w{n:03d}" + "x" * 296) for n in range(1, 31))),  # some do not fit the plugin
])
def test_the_first_file_is_the_one_of_the_same_pack_without_a_delegation_policy(off, org_rules):
    doc = with_rules(fixture("with-delegation"), off=off, org_rules=org_rules)
    content = build(doc, "kong", built_at=BUILT)[FIRST]
    assert content == build(as_schema_1(doc), "kong", built_at=BUILT)[FIRST]
    assert b"SW-DG-" not in content and b"SW-GW-004" in content or "SW-GW-004" in off


@pytest.mark.parametrize("name", sorted(path.stem for path in PACKS.glob("*.json") if path.stem != "with-delegation"))
def test_a_pack_without_a_delegation_policy_says_nothing_of_agent_calls(name):
    files = build(fixture(name), "kong", built_at=BUILT)
    assert len(files) == 2 and not any(path.endswith("-a2a.yaml") for path in files)
    text = files[README_NAME].decode("ascii")
    assert "agent-to-agent" not in text and "Not configured" not in text and "SW-DG-" not in text


@pytest.mark.parametrize(("off", "written"), [
    ((), True), (("SW-DG-009",), True), (("SW-DG-013",), True), (("SW-DG-010", "SW-DG-011", "SW-DG-012"), True),
    (("SW-DG-009", "SW-DG-013"), False),
])
def test_the_second_file_needs_a_rule_kong_enforces(off, written):
    files = build(pack(agent("billing"), off=off), "kong", built_at=BUILT)
    assert (SECOND in files) is written
    text = files[README_NAME].decode("ascii")
    assert NO_ENDPOINT_SENTENCE not in text
    if not written:
        assert "sw-a2a" not in text and "## Not configured" not in text and "## Callers" not in text
        assert "agent-to-agent" not in " ".join(section(text, "Install") + section(text, "Limits"))


@pytest.mark.parametrize("agents", [(), (agent("billing", endpoint=None), agent("orders", endpoint=None))])
def test_a_pack_without_an_endpoint_has_no_second_file_and_says_so(agents):
    doc = pack(*agents)
    files = build(doc, "kong", built_at=BUILT)
    assert set(files) == {FIRST, README_NAME}
    text = files[README_NAME].decode("ascii")
    assert f"- {NO_ENDPOINT_SENTENCE}" in section(text, "Limits")
    assert section(text, "Not configured") == [
        f"- Agent {entry['id']} ({entry['name']}): no endpoint in the pack" for entry in agents]
    assert "a2a" not in " ".join(section(text, "Install"))
    both_off = readme_of(pack(*agents, off=("SW-DG-009", "SW-DG-013")))
    assert NO_ENDPOINT_SENTENCE not in both_off and "## Not configured" not in both_off


def test_a_pack_without_an_endpoint_agent_is_not_called_enforced():
    """Without an agent to configure there is no second file, so neither rule is enforced, and every reader of the coverage says the
    same: the data, the labels and the README."""
    assert NO_ENDPOINT_AGENT == "this pack names no agent with an endpoint" and "NO_ENDPOINT_AGENT" in exports.__all__
    without = pack(agent("billing", endpoint=None), agent("orders", endpoint=None))
    items = coverage_items(without, "kong")
    assert [entry for entry in items.not_enforced if entry[0] in ("SW-DG-009", "SW-DG-013")] == [
        ("SW-DG-009", NO_ENDPOINT_AGENT), ("SW-DG-013", NO_ENDPOINT_AGENT)]
    assert [rule_id for rule_id, _ in items.not_enforced if rule_id.startswith("SW-DG-")] == [
        "SW-DG-009", "SW-DG-010", "SW-DG-011", "SW-DG-012", "SW-DG-013"]
    assert items.enforced == (("SW-GW-004", "prompts only"),)
    enforced, cannot, _ = coverage(without, "kong")
    assert ("SW-DG-009", NO_ENDPOINT_AGENT) in cannot and ("SW-DG-013", NO_ENDPOINT_AGENT) in cannot
    assert not any(label.startswith("SW-DG-") for label in enforced)
    text = readme_of(without)
    for rule_id in ("SW-DG-009", "SW-DG-013"):
        assert f"- {rule_id}: {TITLES[rule_id]}. Not enforced here: {NO_ENDPOINT_AGENT}." in section(
            text, "Enabled but not enforced by this target")
    assert not any("SW-DG-" in line for line in section(text, "Enforced by this export"))

    one = pack(agent("billing"), agent("orders", endpoint=None))
    assert [entry for entry in coverage_items(one, "kong").enforced if entry[0].startswith("SW-DG-")] == [
        (rule_id, NOTES[rule_id][len(rule_id) + 2:-1]) for rule_id in ("SW-DG-009", "SW-DG-013")]
    text = readme_of(one)
    for rule_id in ("SW-DG-009", "SW-DG-013"):
        assert f"- {NOTES[rule_id]}: {TITLES[rule_id]}" in section(text, "Enforced by this export")
    assert NO_ENDPOINT_AGENT not in text


def test_the_reason_for_a_pack_without_an_endpoint_is_for_kong_and_for_enabled_rules_only():
    without = pack(agent("billing", endpoint=None), off=("SW-DG-009",))
    items = coverage_items(without, "kong")
    assert "SW-DG-009" in items.not_included and "SW-DG-009" not in dict(items.not_enforced)
    one = pack(agent("billing"), off=("SW-DG-009",))
    for target in EXPORT_TARGETS:
        if target != "kong":
            assert coverage_items(without, target) == coverage_items(one, target)
            assert NO_ENDPOINT_AGENT not in dict(coverage_items(without, target).not_enforced).values()


def test_a_first_file_without_a_plugin_says_nothing_false_beside_the_second_file():
    nothing = "This export holds no plugin, so there is nothing to install."
    empty = "This pack enforces nothing in Kong: the plugins list is empty."
    doc = with_rules(fixture("with-delegation"), off=("SW-GW-004",))
    assert yaml.safe_load(build(doc, "kong", built_at=BUILT)[FIRST])["plugins"] == []
    text = readme_of(doc)
    assert "nothing to install" not in text and "enforces nothing in Kong" not in text
    assert (f"- {FIRST} holds no plugin: this pack configures Kong for agent-to-agent calls only." in section(text, "Limits"))
    assert section(text, "Install")[0].startswith(f"1. Merge {SECOND} into your decK state")
    assert f"- {NOTES['SW-DG-009']}: {TITLES['SW-DG-009']}" in section(text, "Enforced by this export")
    text = readme_of(with_rules(doc, off=("SW-GW-004", "SW-DG-009", "SW-DG-013")))
    assert section(text, "Install") == [f"1. {nothing}"]
    assert section(text, "Limits") == [f"- {empty}"]
    text = readme_of(pack(agent("billing", endpoint=None), off=("SW-GW-004",)))
    assert section(text, "Install") == [f"1. {nothing}"]
    assert section(text, "Limits") == [f"- {empty}", f"- {NO_ENDPOINT_SENTENCE}"]
    assert "holds no plugin: this pack configures Kong" not in text


# --- services, routes, plugins and groups -----------------------------------------------------------------------------

def test_each_agent_with_an_endpoint_has_a_service_and_its_card_has_the_next():
    _, document, _ = export(pack(agent("archive", endpoint=None), agent("billing"), agent("orders")))
    assert list(document) == ["_format_version", "services"]
    assert [(service["name"], service["url"], service["routes"][0]["paths"]) for service in document["services"]] == [
        ("sw-a2a-billing", "https://billing.example.com/a2a/v1", ["/a2a/billing", "/a2a/billing/a2a/v1"]),
        ("sw-a2a-billing-card", "https://billing.example.com/.well-known/agent-card.json",
         ["/a2a/billing/.well-known/agent-card.json"]),
        ("sw-a2a-orders", "https://orders.example.com/a2a/v1", ["/a2a/orders", "/a2a/orders/a2a/v1"]),
        ("sw-a2a-orders-card", "https://orders.example.com/.well-known/agent-card.json",
         ["/a2a/orders/.well-known/agent-card.json"]),
    ]


CALLERS = ["agent:orders", "repo:github:github.com/example/storefront"]


@pytest.mark.parametrize(("off", "callers", "endpoint_plugins", "card_plugins"), [
    ((), CALLERS, ["ai-a2a-proxy", "acl"], ["ai-a2a-proxy"]),
    ((), ["*"], ["ai-a2a-proxy"], ["ai-a2a-proxy"]),
    (("SW-DG-009",), CALLERS, ["ai-a2a-proxy"], ["ai-a2a-proxy"]),
    (("SW-DG-013",), CALLERS, ["acl"], None),
    (("SW-DG-013",), ["*"], None, None),
])
def test_the_plugins_follow_the_rules_and_the_callers(off, callers, endpoint_plugins, card_plugins):
    """`acl` needs SW-DG-009 and named callers and is never on a card, `ai-a2a-proxy` needs SW-DG-013, and a route without a plugin
    has no list of them."""
    _, document, _ = export(pack(agent("billing", callers=callers), agent("orders"), off=off))
    found = routes(document)
    for name, expected in (("sw-a2a-billing", endpoint_plugins), ("sw-a2a-billing-card", card_plugins)):
        route = found[name]
        assert ([entry["name"] for entry in route["plugins"]] if "plugins" in route else None) == expected
        assert set(route) == {"name", "paths"} | ({"plugins"} if expected else set())
        if expected and "ai-a2a-proxy" in expected:
            assert plugin(route, "ai-a2a-proxy") == STATISTICS
    limit = plugin(found["sw-a2a-billing"], "acl")
    if endpoint_plugins and "acl" in endpoint_plugins:
        assert limit == {"name": "acl", "config": {"allow": ["sw-agent-orders", "sw-repo-d8df79775b25"],
                                                   "include_consumer_groups": True}}
        assert document["consumer_groups"] == [{"name": "sw-agent-orders"}, {"name": "sw-repo-d8df79775b25"}]
    else:
        assert "consumer_groups" not in document


def test_each_group_is_listed_once_in_the_order_of_its_first_use():
    _, document, readme = export(pack(
        agent("a", endpoint=None, callers=["agent:z"]),  # no route, so its caller needs no group
        agent("b", callers=["agent:d", "agent:c"]),
        agent("c", callers=["repo:gitlab:gitlab.example.com:8443/example/Shop", "agent:d"]),
        agent("d"), agent("z", callers=["agent:c"]),
    ))
    assert list(document) == ["_format_version", "consumer_groups", "services"]
    groups = [entry["name"] for entry in document["consumer_groups"]]
    assert all(set(entry) == {"name"} for entry in document["consumer_groups"])
    assert groups == ["sw-agent-d", "sw-agent-c", "sw-repo-94ff906c8e0f"]
    assert plugin(routes(document)["sw-a2a-c"], "acl")["config"]["allow"] == ["sw-repo-94ff906c8e0f", "sw-agent-d"]
    table = [line for line in section(readme, "Callers and groups") if line.startswith("|")]
    assert table == ["| Group | Caller |", "| --- | --- |", "| sw-agent-d | The d agent |", "| sw-agent-c | The c agent |",
                     "| sw-repo-94ff906c8e0f | gitlab:gitlab.example.com:8443/example/Shop |"]


def test_a_card_service_never_has_the_name_of_an_agent():
    """The card of `x` would have the name of the agent `x-card`, and Kong loads no file with two services of one name. An id holds no
    dot, so the other name is free."""
    _, document, _ = export(pack(agent("x"), agent("x-card"), agent("x-card-card", endpoint=None)))
    assert list(routes(document)) == ["sw-a2a-x", "sw-a2a-x.card", "sw-a2a-x-card", "sw-a2a-x-card-card"]
    assert routes(document)["sw-a2a-x.card"]["paths"] == ["/a2a/x/.well-known/agent-card.json"]
    assert routes(document)["sw-a2a-x-card"]["paths"] == ["/a2a/x-card", "/a2a/x-card/a2a/v1"]
    _, document, _ = export(pack(agent("x"), agent("x-card", endpoint=None)))
    assert list(routes(document)) == ["sw-a2a-x", "sw-a2a-x-card"]
    _, document, _ = export(pack(agent("x"), agent("x-card"), agent("x-card-card")))
    assert list(routes(document)) == ["sw-a2a-x", "sw-a2a-x.card", "sw-a2a-x-card", "sw-a2a-x-card.card", "sw-a2a-x-card-card",
                                      "sw-a2a-x-card-card-card"]


def test_no_value_is_written_as_an_anchor():
    text, _, _ = export(fixture("with-delegation"))
    body = [line for line in text.splitlines() if not line.startswith("#")]
    assert body and not any(re.search(r"[&*]id\d|[&*]", line) for line in body)


# --- the addresses ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("agent_id", "card_path", "endpoint_path", "expected"), [
    # what the gateway wrote into a card, as it was seen
    ("root", "/.well-known/agent-card.json", "/a2a/v1", "/a2a/root/a2a/v1"),
    ("billing", "/agents/billing/.well-known/agent-card.json", "/a2a/v1", "/a2a/billing"),
    ("billing", "/cards/agent-card.json", "/a2a/v1", "/a2a/billing"),
    ("v03", "/v03/.well-known/agent-card.json", "/a2a/v1", "/a2a/a2a/v1"),
    # the same rule elsewhere
    ("billing", "/.well-known/agent-card.json", "", "/a2a/billing"),
    ("billing", "/.well-known/agent-card.json", "/", "/a2a/billing/"),
    ("billing", "/agent-card.json", "/v1", "/a2a/billing/.well-known/v1"),
    ("billing", "/billing/.well-known/agent-card.json", "/billing/v1", "/a2a/billing/v1"),
    ("billing", "/a2a/billing/.well-known/agent-card.json", "/a2a/billing", "/a2a/billing"),
    ("billing", "/xbilling/.well-known/agent-card.json", "/v1", "/a2a/billing"),
    ("billing", "", "/a2a/v1", None),
    ("billing", ".well-known/agent-card.json", "/a2a/v1", None),
])
def test_the_address_the_card_will_name(agent_id, card_path, endpoint_path, expected):
    assert advertised_path(agent_id, card_path, endpoint_path) == expected


HOST = "https://x.example.com"
WELL_KNOWN = "/.well-known/agent-card.json"


@pytest.mark.parametrize(("card_url", "endpoint", "second"), [
    (f"{HOST}/", f"{HOST}/a2a/v1", "/a2a/x/a2a/v1"),
    (HOST, f"{HOST}/a2a/v1/", "/a2a/x/a2a/v1/"),
    (f"{HOST}/?tenant=1", f"{HOST}/a2a/v1", "/a2a/x/a2a/v1"),  # a base address loses its query
    (f"{HOST}/", HOST, None),
    (f"{HOST}/", f"{HOST}/", None),
    (f"{HOST}/", f"{HOST}/v1%2Fcalls/.../a", "/a2a/x/v1%2Fcalls/.../a"),
    (f"{HOST}/x/", f"{HOST}/x/v1", "/a2a/x/v1"),
    (f"{HOST}/x/", f"{HOST}/x", None),
    (f"{HOST}/agents/", f"{HOST}/agents/v1", None),
    (f"{HOST}/cards/card.json", f"{HOST}/a2a/v1", None),
    # the endpoint has the path of the card, on another host: that path is the card route's
    (f"{HOST}/", f"https://calls.example.com{WELL_KNOWN}", None),
    (f"{HOST}/", "https://calls.example.com/%2Ewell-known/agent%2dcard.json", None),
])
def test_the_paths_of_the_endpoint_route(card_url, endpoint, second):
    _, document, readme = export(pack(agent("x", card_url=card_url, endpoint=endpoint)))
    found = routes(document)
    assert found["sw-a2a-x"]["paths"] == ["/a2a/x", *([second] if second else [])]
    assert found["sw-a2a-x-card"]["paths"] == [f"/a2a/x{WELL_KNOWN}"]
    assert [service["url"] for service in document["services"]][0] == endpoint
    assert "## Not configured" not in readme


@pytest.mark.parametrize(("card_url", "endpoint"), [
    (f"{HOST}/x/", f"{HOST}/a2a/v1"),  # as the card of the agent v03 above
    (f"{HOST}/x/", f"{HOST}/y/v1"),  # the route of the agent y
    (f"{HOST}/x/", f"{HOST}/xy"),
    (f"{HOST}/x/", f"{HOST}/x/../y"),
    (f"{HOST}/x/", f"{HOST}/x/%2e%2E/y"),
    (f"{HOST}/a2a/x/", HOST),
    (f"{HOST}/", f"{HOST}//v1"),
    (f"{HOST}/", f"{HOST}/a//v1"),
    (f"{HOST}/", f"{HOST}/v1//"),
    (f"{HOST}/", f"{HOST}/./v1"),
    (f"{HOST}/", f"{HOST}/a/../v1"),
    (f"{HOST}/", f"{HOST}/v1/.."),
    (f"{HOST}/", f"{HOST}/a/%2e/v1"),
    (f"{HOST}/", f"{HOST}/a/.%2E/v1"),
])
def test_a_card_that_would_name_another_address_gets_no_route(card_url, endpoint):
    """The gateway reads `//`, `.` and `..` out of a path, also when a dot is written `%2e`: the address could be another agent's."""
    _, document, readme = export(pack(agent("x", card_url=card_url, endpoint=endpoint), agent("y")))
    assert list(routes(document)) == ["sw-a2a-x", "sw-a2a-y", "sw-a2a-y-card"]
    assert routes(document)["sw-a2a-x"]["paths"] == ["/a2a/x"]
    assert section(readme, "Not configured") == [f"- The card of agent x (The x agent): {other_address('x')}"]


@pytest.mark.parametrize(("card_url", "paths"), [
    (f"{HOST}{WELL_KNOWN}?v=1", ["/a2a/x", "/a2a/x/a2a/v1"]), (f"{HOST}/card.json?", ["/a2a/x"]), (f"{HOST}/x?a=1&b=/", ["/a2a/x"]),
])
def test_a_card_address_with_a_query_gets_no_route(card_url, paths):
    _, document, readme = export(pack(agent("x", card_url=card_url)))
    assert list(routes(document)) == ["sw-a2a-x"] and routes(document)["sw-a2a-x"]["paths"] == paths
    assert section(readme, "Not configured") == [f"- The card of agent x (The x agent): {QUERY}"]


@pytest.mark.parametrize(("card_url", "endpoint"), [
    (f"{HOST}/a2a/v1", f"{HOST}/a2a/v1"),  # one address for the card and the calls
    (f"{HOST}/a2a/v1", "https://x.example.com:443/a2a/v1/"),
    (f"{HOST}/a2a", f"{HOST}/a2a/v1"),
    (f"{HOST}/a2a", f"{HOST}/%612a/v1"),
    (f"{HOST}/a2a", f"{HOST}/v2/%2e./a2a//v1"),
    (f"{HOST}/v2/../a2a/.", f"{HOST}/a2a/v1"),
])
def test_a_card_route_never_leads_to_an_endpoint(card_url, endpoint):
    """A route takes every path below its own and has the rest appended to the service's address, and the route of a card has no
    caller limit: a card address at or above an endpoint would let every caller reach the agent."""
    limited = {"callers": ["agent:y"]}
    _, document, readme = export(pack(agent("x", card_url=card_url, endpoint=endpoint, **limited), agent("y")))
    assert list(routes(document)) == ["sw-a2a-x", "sw-a2a-y", "sw-a2a-y-card"]
    assert plugin(routes(document)["sw-a2a-x"], "acl") is not None
    assert section(readme, "Not configured") == [f"- The card of agent x (The x agent): {above_endpoint('x')}"]
    # the endpoint of another agent
    behind = agent("x", card_url=f"{HOST}/cards/x.json", endpoint=endpoint, **limited)
    _, document, readme = export(pack(agent("w", card_url=card_url), behind, agent("y")))
    assert list(routes(document)) == ["sw-a2a-w", "sw-a2a-x", "sw-a2a-x-card", "sw-a2a-y", "sw-a2a-y-card"]
    assert section(readme, "Not configured") == [f"- The card of agent w (The w agent): {above_endpoint('w')}"]


@pytest.mark.parametrize("card_url", [f"{HOST}/a2", f"{HOST}/a2a/v1/card.json", "https://cards.example.com/a2a", f"{HOST}:8443/a2a"])
def test_a_card_address_beside_or_below_an_endpoint_keeps_its_route(card_url):
    _, document, readme = export(pack(agent("x", card_url=card_url)))
    assert list(routes(document)) == ["sw-a2a-x", "sw-a2a-x-card"]
    assert document["services"][1]["url"] == card_url and "## Not configured" not in readme


def test_the_readme_names_an_agent_that_is_also_reached_through_the_route_of_another():
    """The rest of a path is appended to the endpoint, so the route of an agent reaches every endpoint below its own, without the
    caller limit of the agent there. The file cannot close that, so the README says it."""
    def shared(*callers: str, off=(), router=("*",)) -> list[str]:
        doc = pack(agent("billing", endpoint=f"{HOST}/billing", callers=list(callers)),
                   agent("orders", endpoint="https://x.example.com:443/billing/"),
                   agent("router", endpoint=HOST, callers=list(router)), agent("z", endpoint=f"{HOST}/bill"), off=off)
        return [line for line in section(readme_of(doc), "Limits") if "is also reached through" in line]

    assert shared("agent:router") == [
        "- Agent billing is also reached through /a2a/orders, /a2a/router: its endpoint is at or below the endpoint of those agents, "
        "so whoever may call them reaches it too, past its own callers. Give it an address outside theirs to keep it apart."]
    assert shared("*") == [] and shared("agent:router", off=("SW-DG-009",)) == []
    assert shared("agent:router", "agent:z", router=["agent:z"])[0].startswith("- Agent billing is also reached through /a2a/orders: ")


# --- text from the pack -----------------------------------------------------------------------------------------------

HOSTILE = ("plugins: []", "- name: evil", "| evil | row |", "# heading", 'a "quoted" name', "it's", "> quote", "```", "x\\",
           "a\\| b", "*id001 &id001", "{a: 1}", "x\u2028- name: evil", "y\n- name: evil\n# z", "<!-- x", "1. step", "\u00e9\U0001f680")
KEYS = {"_format_version", "consumer_groups", "services", "name", "url", "routes", "paths", "plugins", "config", "logging",
        "log_statistics", "allow", "include_consumer_groups"}


def keys_of(value: object) -> set[str]:
    if isinstance(value, dict):
        return set(value).union(*map(keys_of, value.values()))
    return set().union(*map(keys_of, value)) if isinstance(value, list) else set()


def cells(row: str) -> int:
    """The cells of a table row: a `|` after a backslash that is not itself escaped is text."""
    return len(re.sub(r"\\.", "", row).split("|")) - 2


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_names_stay_inside_comments_and_rows(name):
    plain = pack(agent("archive", endpoint=None), agent("billing", callers=["agent:orders"]), agent("orders"),
                 agent("x", card_url=f"{HOST}/card.json?a=1"))
    doc = renamed(plain, name, name, name, name, name)
    text, document, readme = export(doc)
    assert document == export(plain)[1] and keys_of(document) == KEYS
    usual, usual_readme = export(plain)[0].splitlines(), readme_of(plain).splitlines()
    lines = text.splitlines()
    assert lines[1:] == usual[1:] and lines[0].startswith('# Spellwarden policy export: pack "') and lines[0].endswith(
        f'" 2.0, built {BUILT}. Agent-to-agent calls.')
    lines = readme.split("\n")
    assert len(lines) == len(usual_readme) + 1  # the last line break
    row = next(line for line in lines if line.startswith("| sw-agent-orders |"))
    assert cells(row) == 2 and row.endswith(" |")
    openings = ("- Agent archive (", "- The card of agent x (", "- Any caller that passes ", "| sw-agent-orders | ", "- Pack: ")
    changed = [new for new, old in zip(lines, usual_readme, strict=False) if new != old]
    assert changed and all(line.startswith(openings) for line in changed)


def test_the_longest_names_leave_no_sentence_cut():
    longest = "\U0001f680" * 80
    doc = renamed(pack(agent("billing", callers=["agent:orders"]), agent("orders"), agent("z", endpoint=None)), longest, *[longest] * 3)
    _, _, readme = export(doc)
    escaped = "\\U0001f680" * 80
    assert f"- {any_caller(escaped)}" in readme.splitlines()
    assert f"- Agent z ({escaped}): no endpoint in the pack" in readme.splitlines()
    assert f"| sw-agent-orders | {escaped} |" in readme.splitlines()


def test_an_address_outside_ascii_is_read_back_as_it_was_written():
    path = "/" + "\U0001f680" * 400
    _, document, _ = export(pack(agent("x", card_url="https://b\u00fccher.example/", endpoint=f"https://b\u00fccher.example{path}")))
    assert document["services"][0]["url"] == f"https://b\u00fccher.example{path}"
    assert routes(document)["sw-a2a-x"]["paths"] == ["/a2a/x", f"/a2a/x{path}"]


# --- the header and the README ------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("off", "enforced", "missing"), [
    ((), ["SW-DG-009", "SW-DG-013"], ["SW-DG-010", "SW-DG-011", "SW-DG-012"]),
    (("SW-DG-009", "SW-DG-011"), ["SW-DG-013"], ["SW-DG-010", "SW-DG-012"]),
    (("SW-DG-013", "SW-DG-010", "SW-DG-011", "SW-DG-012"), ["SW-DG-009"], []),
])
def test_the_header_and_the_readme_name_what_is_enforced_and_what_is_not(off, enforced, missing):
    text, _, readme = export(pack(agent("billing", callers=["repo:github:github.com/example/shop"]), off=off))
    direct = "a caller can reach the agent without passing it" if "SW-DG-009" in off else "a caller this file refuses can call the agent directly"
    reasons = ", ".join(f"{rule_id} ({REASONS[rule_id]})" for rule_id in missing) or "none"
    assert text.splitlines()[:9] == [
        f'# Spellwarden policy export: pack "Platform team" 2.0, built {BUILT}. Agent-to-agent calls.',
        f"# Enforced here: {', '.join(NOTES[rule_id] for rule_id in enforced)}.",
        f"# Not enforced by this target: {reasons}.",
        "# Kong limits only the calls that pass through it. Close each agent's own address to everything but this gateway, or "
        f"{direct}.",
        "# Needs Kong Gateway 3.14 or later with the AI Gateway Enterprise offering for ai-a2a-proxy.",
        "# For A2A 1.0 agents use 3.14.0.16, 3.15.0.9, 3.16.0.1 or later; for agent cards read through the gateway use 3.16.0.5 or "
        "later.",
        "# Kong accepts HTTPS only on a route that names no protocols (since 3.14).",
        "# Validate field names against the vendor's current documentation before use.",
        "_format_version: '3.0'",
    ]
    assert [line for line in section(readme, "Enforced by this export") if "SW-DG-" in line] == [
        f"- {NOTES[rule_id]}: {TITLES[rule_id]}" for rule_id in enforced]
    assert [line for line in section(readme, "Enabled but not enforced by this target") if "SW-DG-" in line] == [
        f"- {rule_id}: {TITLES[rule_id]}. Not enforced here: {REASONS[rule_id]}." for rule_id in missing]
    assert [line for line in section(readme, "Limits") if line.startswith("- SW-DG-01")] == [
        f"- {rule_id}: {REASONS[rule_id]}." for rule_id in missing if rule_id != "SW-DG-013"] + (
        ["- SW-DG-013 is off in this pack, so this file holds no ai-a2a-proxy plugin and a card read through the gateway names the "
         "agent's own address: give clients https://<gateway>/a2a/<id> by hand."] if "SW-DG-013" in off else [])
    assert [line for line in section(readme, "Not included") if "SW-DG-" in line] == [
        f"- {rule_id}: {TITLES[rule_id]}" for rule_id in sorted(off)]


ACCEPTED = {
    "api_key": "key-auth",
    "http_bearer": "jwt or openid-connect",
    "http_other": "the plugin for your scheme, such as basic-auth or hmac-auth",
    "oauth2": "openid-connect",
    "openid_connect": "openid-connect",
    "mtls": "mtls-auth: Kong's plugin for client certificates; Spellwarden has not run it with this file",
}


@pytest.mark.parametrize("kinds", [("api_key",), ("http_bearer", "http_other"), ("oauth2", "mtls"), tuple(ACCEPTED)])
def test_the_install_steps_name_the_plugins_of_the_accepted_identities_and_no_other(kinds):
    _, _, readme = export(pack(agent("billing"), identities=kinds))
    step = next(line for line in section(readme, "Install") if "accepts these identities" in line)
    assert step == ("5. Attach an authentication plugin to each sw-a2a-* service or route that is not a card's. This pack accepts "
                    "these identities and no other, each with the plugin to use: "
                    + ", ".join(f"{kind} ({ACCEPTED[kind]})" for kind in kinds) + ".")
    named = {name for name in ("key-auth", "jwt", "openid-connect", "mtls-auth", "basic-auth", "hmac-auth")
             if name in " ".join(section(readme, "Install"))}
    assert named == {name for name in ("key-auth", "jwt", "openid-connect", "mtls-auth", "basic-auth", "hmac-auth")
                     if any(name in ACCEPTED[kind] for kind in kinds)}


def any_caller(name: str) -> str:
    return (f"Any caller that passes the authentication plugin you attach may reach {name}, and anyone if you attach none: its "
            "callers are not limited in this pack. Kong cannot tell the agents of this pack from other callers here; CI checks that "
            "no agent of this pack calls it unless the pack names that agent.")


def test_the_readme_of_the_fixture_pack():
    _, _, readme = export(fixture("with-delegation"))
    install = section(readme, "Install")
    assert install[:3] == section(readme_of(as_schema_1(fixture("with-delegation"))), "Install")
    assert install[3:] == [
        f"4. Merge {SECOND} into your decK state with deck file merge. Never sync this file alone: deck gateway sync removes every "
        "entity that is not in the files it is given.",
        "5. Attach an authentication plugin to each sw-a2a-* service or route that is not a card's. This pack accepts these "
        "identities and no other, each with the plugin to use: oauth2 (openid-connect), openid_connect (openid-connect), mtls "
        "(mtls-auth: Kong's plugin for client certificates; Spellwarden has not run it with this file).",
        "6. Put each caller's consumer in its group: write the name of the group as an ACL group on the consumer (decK: acls: "
        "[{group: sw-agent-orders}]). The table under Callers and groups names the caller of each group.",
        "7. Attach an authentication plugin to a card route (its path ends in /.well-known/agent-card.json) only if the card must "
        "stay private.",
        "8. Run deck gateway diff, check the changes, then run deck gateway sync. Attach the authentication plugins before you sync: "
        "until then a route without an acl plugin is open to anyone.",
    ]
    first = section(readme_of(as_schema_1(fixture("with-delegation"))), "Limits")
    assert first and section(readme, "Limits") == [
        "- Kong limits only the calls that pass through it. Each agent still answers at its own address: its agent card names that "
        "address, and so does this pack's card address, which is the one your repositories list and CI checks. Close the agent's own "
        "address to everything but the gateway (a network rule, or mutual TLS whose client certificate only the gateway holds), or a "
        "caller that the acl plugin refuses can call the agent directly.",
        *(f"- {rule_id}: {reason}." for rule_id, reason in REASONS.items()),
        "- Needs Kong Gateway 3.14 or later with the AI Gateway Enterprise offering for ai-a2a-proxy.",
        "- For A2A 1.0 agents use 3.14.0.16, 3.15.0.9, 3.16.0.1 or later; for agent cards read through the gateway use 3.16.0.5 or "
        "later.",
        "- Kong accepts HTTPS only on a route that names no protocols (since 3.14).",
        "- ai-a2a-proxy needs Kong Gateway 3.14 or later with the AI Gateway Enterprise offering. Consumer groups need a Kong licence "
        "as well. This file does not load into Kong's open-source gateway, which ends at 3.9: the image kong:3.9.5 refuses it.",
        "- On a gateway before 3.16.0.5 a card read through the gateway names an address without the route's prefix: give clients "
        "https://<gateway>/a2a/<id> by hand.",
        "- ai-a2a-proxy rewrites every interface of a card. The ones other than the endpoint in this pack are rewritten too, and "
        "this file does not serve them.",
        "- The path of a route is a prefix: /a2a/billing also takes /a2a/billingX, behind the same plugins. No agent the pack does "
        "not name becomes reachable, unless it answers below an endpoint of this pack.",
        "- A route with an acl plugin and no authentication plugin refuses every call with 401. A route without an acl plugin lets "
        "anyone in until you attach an authentication plugin.",
        "- The route of a card has no caller limit, because a caller reads the card before it signs in.",
        "- Spellwarden ran this configuration on Kong Gateway 3.16.0.5 and 3.17.0.0 with key-auth, ACL groups and consumer groups. It "
        "has not run it on a licensed production data plane.",
        "- The file also names the groups under consumer_groups, and the acl plugin lets in the members of such a group too. Use the "
        "ACL group on the consumer, or name the members.",
        "- For a gateway without a database, name the members under consumer_group_consumers, either at the top level of the file "
        "(consumer_group_consumers: [{consumer: orders, consumer_group: sw-agent-orders}]) or inside the group "
        "(consumer_group_consumers: [{consumer: orders}]). Never write groups inside a consumer, or consumers inside a group: such a "
        "gateway stops when it reads either.",
        "- The address in the card and a call to that address were checked one after the other, not with one A2A client that does "
        "both.",
        *first,
    ]
    assert section(readme, "Not configured") == [
        '- Agent archive (The "cold storage" archive): no endpoint in the pack',
        f"- The card of agent reports (Reports agent): {QUERY}",
    ]
    assert section(readme, "Callers and groups") == [
        "| Group | Caller |", "| --- | --- |", "| sw-agent-orders | Orders agent |",
        "| sw-repo-d8df79775b25 | github:github.com/example/storefront |", "| sw-agent-billing | Billing agent |",
        f"- {any_caller('Orders agent')}",
    ]
    order = ["## Limits", "## Not configured", "## Callers and groups", VENDOR_LINE]
    assert sorted(order, key=readme.index) == order


def test_an_agent_any_caller_may_reach_is_named_only_when_kong_serves_it():
    _, _, readme = export(pack(agent("archive", endpoint=None), agent("billing", callers=["agent:orders"]), agent("orders")))
    assert [line for line in section(readme, "Callers and groups") if line.startswith("- ")] == [f"- {any_caller('The orders agent')}"]
    _, _, readme = export(pack(agent("billing", callers=["agent:orders"]), agent("orders", endpoint=None)))
    assert not any(line.startswith("- ") for line in section(readme, "Callers and groups"))


def test_a_file_without_groups_does_not_speak_of_them():
    off = "- SW-DG-009 is off in this pack, so no route of this file limits its callers."
    for doc, said in ((pack(agent("billing")), False), (pack(agent("billing", callers=CALLERS), agent("orders"), off=("SW-DG-009",)), True)):
        _, document, readme = export(doc)
        assert "consumer_groups" not in document and (off in section(readme, "Limits")) is said
        assert "consumer_groups" not in readme and "ACL group on the consumer" not in readme and "| Group |" not in readme


@pytest.mark.parametrize("off", [(), ("SW-DG-013",), ("SW-DG-009",)])
def test_a_pack_open_to_any_caller_speaks_of_no_group_and_no_acl(off):
    """Every agent is open to any caller, or the rule that limits them is off: the file holds no group and no `acl` plugin, so no
    sentence of it or of its README says what one does."""
    text, document, readme = export(pack(agent("billing"), agent("orders"), off=off))
    assert "consumer_groups" not in document and not any(plugin(route, "acl") for route in routes(document).values())
    texts = "\n".join([*(line for line in text.splitlines() if line.startswith("#")), *section(readme, "Install"), *section(readme, "Limits"),
                       *section(readme, "Callers"), *(line for line in readme.splitlines() if line.startswith("#"))])
    assert not re.search(r"\bacls?\b|\bgroups?\b|refuses can call|consumer", texts, re.IGNORECASE), texts
    limits = section(readme, "Limits")
    assert limits[0].endswith("or a caller can reach the agent without passing it.")
    assert "- A route of this file lets anyone in until you attach an authentication plugin." in limits
    assert ("- Spellwarden ran a file of this kind on Kong Gateway 3.16.0.5 and 3.17.0.0 with key-auth. It has not run it on a licensed "
            "production data plane.") in limits
    assert section(readme, "Install")[-1].endswith("Attach the authentication plugins before you sync: until then each route is open to anyone.")
    # without either plugin the file holds only what the open-source gateway knows
    assert any("open-source gateway" in line for line in limits) is ("SW-DG-013" not in off)


def test_the_heading_of_the_callers_names_groups_only_when_the_file_holds_one():
    def headings(readme: str) -> list[str]:
        return [line for line in readme.splitlines() if line.startswith("## ")]

    _, _, limited = export(pack(agent("billing", callers=["agent:orders"]), agent("orders")))
    assert "## Callers and groups" in headings(limited) and "## Callers" not in headings(limited)
    _, _, readme = export(pack(agent("billing"), agent("orders")))
    assert "## Callers" in headings(readme) and not [line for line in headings(readme) if "group" in line.lower()]
    assert section(readme, "Callers") == [f"- {any_caller('The billing agent')}", f"- {any_caller('The orders agent')}"]


def test_the_forms_that_name_a_member_of_a_group_are_those_kong_loads():
    """Seen on Kong Gateway 3.16.0.5 and 3.17.0.0: both forms of `consumer_group_consumers` let a member in; `groups` inside a
    consumer and `consumers` inside a group stop the gateway."""
    _, _, readme = export(fixture("with-delegation"))
    (line,) = [line for line in section(readme, "Limits") if "without a database" in line]
    top, inside = (yaml.safe_load(found) for found in re.findall(r"\((consumer_group_consumers: \[.*?\])\)", line))
    assert top == {"consumer_group_consumers": [{"consumer": "orders", "consumer_group": "sw-agent-orders"}]}
    assert inside == {"consumer_group_consumers": [{"consumer": "orders"}]}
    assert "Never write groups inside a consumer, or consumers inside a group" in line


def test_no_export_asks_a_gateway_to_log_what_agents_say():
    for path in sorted(PACKS.glob("*.json")):
        for target in EXPORT_TARGETS:
            for content in build(fixture(path.stem), target, built_at=BUILT).values():
                assert b"log_payloads" not in content


def test_the_texts_are_plain_ascii_without_an_exclamation_mark():
    for name in ("with-delegation", "names-unicode"):
        for content in build(fixture(name), "kong", built_at=BUILT).values():
            content.decode("ascii")
    _, _, readme = export(fixture("with-delegation"))
    assert "!" not in readme


def test_the_export_is_deterministic_and_leaves_the_document_alone():
    doc = fixture("with-delegation")
    before = doc.to_dict()
    assert build(doc, "kong", built_at=BUILT) == build(doc, "kong", built_at=BUILT)
    assert doc.to_dict() == before


def test_every_agent_of_the_largest_policy_is_in_the_file():
    ids = [f"a{n:02d}" for n in range(100)]
    _, document, _ = export(pack(*(agent(i, callers=[f"agent:{other}" for other in ids if other != i][:50]) for i in ids)))
    assert list(routes(document)) == [name for i in ids for name in (f"sw-a2a-{i}", f"sw-a2a-{i}-card")]
    paths = [path for route in routes(document).values() for path in route["paths"]]
    assert len(set(paths)) == len(paths) == 300
