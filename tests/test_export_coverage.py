"""Engine 1.41.0 (AWS AgentCore Policy and Cloudflare sandbox egress exports): the coverage table of every target, as data.

`CANNOT_ENFORCE` names a reason for each pair of an enforcement rule and a target where the target is not in the rule's
`enforced_by`, for the eight targets the exports will have, and `coverage_items` gives the same table as data, with the one case
that depends on more than the pack: the Cloudflare export enforces SW-EG-005 only for an organisation with a private registry."""
from __future__ import annotations

import dataclasses

import pytest

from spellwarden_scan.exports import (
    CANNOT_ENFORCE, ENFORCED_NOTES, EXPORT_TARGETS, NO_REGISTRY, PLANNED_TARGETS, Coverage, coverage, coverage_items,
)
from spellwarden_scan.packs import ENFORCEMENT_IDS, ENFORCEMENT_RULES, baseline_pack

TARGETS = ("claude-code-hooks", "kong", "zuplo", "toolhive", "docker-mcp-gateway", "agentgateway", "agentcore-policy",
           "cloudflare-egress")
SNAPSHOT = object()  # `coverage_items` only asks whether a snapshot was given


def off(*rule_ids: str):
    pack = baseline_pack()
    return dataclasses.replace(pack, rules=tuple((i, i not in rule_ids) for i, _on in pack.rules))


def test_every_pair_where_the_target_does_not_enforce_has_one_reason_and_no_other_pair_has():
    expected = {(rule.id, target) for rule in ENFORCEMENT_RULES for target in TARGETS if target not in rule.enforced_by}
    assert set(CANNOT_ENFORCE) == expected
    assert all(reason and not reason.endswith(".") for reason in CANNOT_ENFORCE.values())
    assert (*EXPORT_TARGETS, *PLANNED_TARGETS)[:6] == TARGETS[:6]
    assert set(TARGETS) == {*EXPORT_TARGETS, *PLANNED_TARGETS} | {"agentcore-policy", "cloudflare-egress"}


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
    assert len(reasons) == 14
    assert reasons[("SW-GW-004", "agentcore-policy")].startswith("AgentCore Policy decides on tool calls, not on what tools return")
    assert reasons[("SW-GW-006", "cloudflare-egress")] == "the egress proxy sees requests to hosts, not MCP tool calls"
    assert reasons[("SW-OB-008", "cloudflare-egress")] == (
        "the proxy writes one log line per request to Workers Logs, which is not a protected audit trail")
