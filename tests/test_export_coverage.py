"""Engine 1.41.0 (AWS AgentCore Policy and Cloudflare sandbox egress exports): the coverage table of every target, as data.

`CANNOT_ENFORCE` names a reason for each pair of an enforcement rule and a target where the target is not in the rule's
`enforced_by`, for the eight targets the exports will have, and `coverage_items` gives the same table as data, with the one case
that depends on more than the pack: the Cloudflare export enforces SW-EG-005 only for an organisation with a private registry.

1.47.0: five rules on agent-to-agent calls joined the table, for packs that hold a delegation policy. The table of a pack follows the
rules its document lists, so a pack of the eight rules of before says nothing about the new ones."""
from __future__ import annotations

import dataclasses

import pytest

from spellwarden_scan.exports import (
    CANNOT_ENFORCE, ENFORCED_NOTES, EXPORT_TARGETS, NO_REGISTRY, PLANNED_TARGETS, README_NAME, Coverage, build, coverage,
    coverage_items,
)
from spellwarden_scan.packs import ENFORCEMENT_IDS, ENFORCEMENT_RULES, SCHEMA1_IDS, baseline_pack

TARGETS = ("claude-code-hooks", "kong", "zuplo", "toolhive", "docker-mcp-gateway", "agentgateway", "agentcore-policy",
           "cloudflare-egress")
SNAPSHOT = object()  # `coverage_items` only asks whether a snapshot was given
DELEGATION = ("SW-DG-009", "SW-DG-010", "SW-DG-011", "SW-DG-012", "SW-DG-013")
_NO_AGENT_CALLS = "this target does not carry agent-to-agent calls"
# The reason a target that is not Kong gives for each of the five rules.
DELEGATION_REASONS = {
    "claude-code-hooks": _NO_AGENT_CALLS, "zuplo": _NO_AGENT_CALLS, "toolhive": _NO_AGENT_CALLS, "docker-mcp-gateway": _NO_AGENT_CALLS,
    "agentgateway": "this export writes rules for MCP tools, not for agent-to-agent calls",
    "agentcore-policy": "this export does not write policy for agent-to-agent calls",
    "cloudflare-egress": "the egress proxy sees requests to hosts, not agent-to-agent calls",
}


def off(*rule_ids: str):
    pack = baseline_pack()
    return dataclasses.replace(pack, rules=tuple((i, i not in rule_ids) for i, _on in pack.rules))


def listing(*rules: tuple[str, bool]):
    """The baseline pack with `rules` in the place of its own list, as a document that lists other rules has it."""
    return dataclasses.replace(baseline_pack(), rules=rules)


def ids_of(items: Coverage) -> list[str]:
    return [rule_id for rule_id, _ in (*items.enforced, *items.not_enforced)] + list(items.not_included)


def test_every_pair_where_the_target_does_not_enforce_has_one_reason_and_no_other_pair_has():
    expected = {(rule.id, target) for rule in ENFORCEMENT_RULES for target in TARGETS if target not in rule.enforced_by}
    assert set(CANNOT_ENFORCE) == expected
    assert all(reason and not reason.endswith(".") for reason in CANNOT_ENFORCE.values())
    assert (*EXPORT_TARGETS, *PLANNED_TARGETS)[:6] == TARGETS[:6]
    assert set(TARGETS) == {*EXPORT_TARGETS, *PLANNED_TARGETS} | {"agentcore-policy", "cloudflare-egress"}


def test_the_table_covers_thirteen_rules_for_eight_targets():
    enforced = {(rule.id, target) for rule in ENFORCEMENT_RULES for target in rule.enforced_by if target in TARGETS}
    assert len(ENFORCEMENT_RULES) == 13 and len(TARGETS) == 8
    assert len(CANNOT_ENFORCE) + len(enforced) == 13 * 8 and not enforced & set(CANNOT_ENFORCE)
    assert set(ENFORCED_NOTES) <= enforced


@pytest.mark.parametrize("target", sorted(DELEGATION_REASONS))
def test_the_reason_of_each_target_that_carries_no_agent_to_agent_calls(target):
    assert {rule_id: CANNOT_ENFORCE[(rule_id, target)] for rule_id in DELEGATION} == dict.fromkeys(DELEGATION, DELEGATION_REASONS[target])


def test_what_kong_says_of_the_rules_on_agent_to_agent_calls():
    """The export limits the calls that pass through the gateway and no other, so the note of each rule it enforces opens with that."""
    assert {key[0]: note for key, note in ENFORCED_NOTES.items() if key[0] in DELEGATION} == {
        "SW-DG-009": "for calls that pass through the gateway, with the authentication plugin you attach",
        "SW-DG-013": "for calls that pass through the gateway: call statistics in ai-a2a-proxy; your log or OpenTelemetry plugin "
                     "sends them",
    }
    assert {key[0]: reason for key, reason in CANNOT_ENFORCE.items() if key[0] in DELEGATION and key[1] == "kong"} == {
        "SW-DG-010": "Kong decides the identity kind through the authentication plugin you attach, with your issuer, keys or "
                     "certificates; the README names the plugins that match the accepted identities",
        "SW-DG-011": "A2A requests do not name a skill, and Kong's A2A plugin has no per-skill or per-method setting",
        "SW-DG-012": "A2A requests carry no delegation chain, and this export does not read the actors a caller's token may name "
                     "(Kong 3.17 and later can), so it cannot count hops; the pack's chain check and the CI rules bound the chains "
                     "that scanned repositories declare",
    }


@pytest.mark.parametrize("target", TARGETS)
def test_coverage_names_the_rules_the_document_lists_and_no_other(target):
    """A pack of eight rules is silent about the five of 1.47.0; a document that lists thirteen has each of them in one place, on or
    off; and the order is the document's."""
    eight = coverage_items(baseline_pack(), target)
    assert sorted(ids_of(eight)) == sorted(SCHEMA1_IDS)
    on = coverage_items(listing(*((rule_id, True) for rule_id in ENFORCEMENT_IDS)), target)
    assert sorted(ids_of(on)) == sorted(ENFORCEMENT_IDS) and on.not_included == ()
    by_id = {rule.id: rule for rule in ENFORCEMENT_RULES}
    assert [i for i, _ in on.enforced if i in DELEGATION] == [i for i in DELEGATION if target in by_id[i].enforced_by]
    assert [i for i, _ in on.not_enforced if i in DELEGATION] == [i for i in DELEGATION if target not in by_id[i].enforced_by]
    assert on.enforced[:len(eight.enforced)] == eight.enforced and on.not_enforced[:len(eight.not_enforced)] == eight.not_enforced
    silent = coverage_items(listing(*((rule_id, rule_id in SCHEMA1_IDS) for rule_id in ENFORCEMENT_IDS)), target)
    assert silent == dataclasses.replace(eight, not_included=DELEGATION)
    backwards = coverage_items(listing(*((rule_id, True) for rule_id in reversed(ENFORCEMENT_IDS))), target)
    assert backwards.not_enforced == tuple(reversed(on.not_enforced)) and backwards.enforced == tuple(reversed(on.enforced))


@pytest.mark.parametrize("target", sorted(DELEGATION_REASONS))
def test_the_readme_of_an_export_lists_the_rules_the_document_lists(target):
    """The hooks export makes its own lists, so the README is read for each target and not only `coverage`."""
    titles = {rule.id: rule.title for rule in ENFORCEMENT_RULES}
    readme = build(listing(*((rule_id, rule_id != "SW-DG-013") for rule_id in ENFORCEMENT_IDS)), target,
                   built_at="2026-12-01T10:00:00Z")[README_NAME].decode("ascii")
    not_enforced = readme.split("## Enabled but not enforced by this target\n")[1].split("\n## ")[0]
    assert [line for line in not_enforced.splitlines() if "SW-DG-" in line] == [
        f"- {rule_id}: {titles[rule_id]}. Not enforced here: {DELEGATION_REASONS[target]}." for rule_id in DELEGATION[:-1]]
    assert f"- SW-DG-013: {titles['SW-DG-013']}\n" in readme.split("## Not included\n")[1].split("\n## ")[0]
    assert "SW-DG" not in build(baseline_pack(), target, built_at="2026-12-01T10:00:00Z")[README_NAME].decode("ascii")


@pytest.mark.parametrize("target", sorted(DELEGATION_REASONS))
def test_the_readme_of_an_export_keeps_the_order_of_the_document(target):
    backwards = listing(*((rule_id, True) for rule_id in reversed(ENFORCEMENT_IDS)))
    readme = build(backwards, target, built_at="2026-12-01T10:00:00Z")[README_NAME].decode("ascii")
    not_enforced = readme.split("## Enabled but not enforced by this target\n")[1].split("\n## ")[0]
    listed = [line[2:].split(":", 1)[0] for line in not_enforced.splitlines() if line.startswith("- ")]
    assert listed == [rule_id for rule_id, _ in coverage_items(backwards, target).not_enforced]
    assert listed == sorted(listed, key=ENFORCEMENT_IDS.index, reverse=True) and set(DELEGATION) <= set(listed)


def test_the_enforcement_table_of_the_new_targets():
    by_id = {rule.id: rule for rule in ENFORCEMENT_RULES}
    assert [i for i in ENFORCEMENT_IDS if "agentcore-policy" in by_id[i].enforced_by] == ["SW-GW-006"]
    assert [i for i in ENFORCEMENT_IDS if "cloudflare-egress" in by_id[i].enforced_by] == ["SW-EG-005"]
    assert ENFORCED_NOTES[("SW-GW-006", "agentcore-policy")] == "denied: the gateway cannot ask a person"
    assert ENFORCED_NOTES[("SW-EG-005", "cloudflare-egress")] == "hosts admitted when the export was built; HTTP and HTTPS only"


@pytest.mark.parametrize("target", TARGETS)
def test_coverage_is_coverage_items_written_as_labels(target):
    items = coverage_items(baseline_pack(), target, egress=SNAPSHOT)
    enforced, cannot, not_included = coverage(baseline_pack(), target)
    if target != "cloudflare-egress":
        assert coverage_items(baseline_pack(), target) == items
    labels = [f"{i} ({note})" if note else i for i, note in coverage_items(baseline_pack(), target).enforced]
    assert (enforced, cannot, not_included) == (labels, list(coverage_items(baseline_pack(), target).not_enforced),
                                               list(coverage_items(baseline_pack(), target).not_included))
    assert isinstance(items, Coverage)


def test_the_cloudflare_export_without_a_registry_does_not_enforce_sw_eg_005():
    without = coverage_items(baseline_pack(), "cloudflare-egress")
    assert without.enforced == () and dict(without.not_enforced)["SW-EG-005"] == NO_REGISTRY
    assert NO_REGISTRY == ("this organisation has no private registry, so no host is admitted; the proxy allows only the hosts "
                           "you add yourself")
    held = coverage_items(baseline_pack(), "cloudflare-egress", egress=SNAPSHOT)
    assert held.enforced == (("SW-EG-005", "hosts admitted when the export was built; HTTP and HTTPS only"),)
    assert "SW-EG-005" not in dict(held.not_enforced)


def test_a_rule_the_pack_turns_off_is_not_included_whatever_the_snapshot_is():
    for egress in (None, SNAPSHOT):
        items = coverage_items(off("SW-EG-005"), "cloudflare-egress", egress=egress)
        assert "SW-EG-005" in items.not_included and not items.enforced
        assert "SW-EG-005" not in dict(items.not_enforced)


def test_the_new_reasons_say_what_the_target_cannot_see():
    reasons = {key: reason for key, reason in CANNOT_ENFORCE.items() if key[1] in ("agentcore-policy", "cloudflare-egress")}
    assert len(reasons) == 24
    assert reasons[("SW-GW-004", "agentcore-policy")].startswith("AgentCore Policy decides on tool calls, not on what tools return")
    assert reasons[("SW-GW-006", "cloudflare-egress")] == "the egress proxy sees requests to hosts, not MCP tool calls"
    assert reasons[("SW-OB-008", "cloudflare-egress")] == (
        "the proxy writes one log line per request to Workers Logs, which is not a protected audit trail")
