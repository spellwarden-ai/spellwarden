"""Engine 1.41.0 (AWS AgentCore Policy and Cloudflare sandbox egress exports): `build_export` takes both targets, reads an egress
snapshot for the Cloudflare one only, and leaves every earlier call as it was."""
from __future__ import annotations

import dataclasses

import pytest

import spellwarden_scan
from spellwarden_scan import EgressSnapshot, build_export, coverage_items, egress_origin
from spellwarden_scan.exports import EXPORT_TARGETS, PLANNED_TARGETS, TARGET_NAMES, build
from spellwarden_scan.exports.agentcore import agentcore_files
from spellwarden_scan.exports.cloudflare import cloudflare_files
from spellwarden_scan.packs import baseline_pack

BUILT = "2026-12-20T10:00:00Z"
SNAPSHOT = EgressSnapshot((egress_origin("https://mcp.example.com/mcp"),), 4, "2026-12-20T09:00:00Z")


def test_the_lists_hold_eight_targets_and_none_is_planned():
    assert len(EXPORT_TARGETS) == 8 and EXPORT_TARGETS[-2:] == ("agentcore-policy", "cloudflare-egress") and PLANNED_TARGETS == ()
    assert all(target in TARGET_NAMES for target in EXPORT_TARGETS)
    assert build_export is build and spellwarden_scan.coverage_items is coverage_items


def test_build_gives_each_new_target_its_files_and_the_mode_is_ignored():
    assert build(baseline_pack(), "agentcore-policy", built_at=BUILT) == agentcore_files(baseline_pack(), built_at=BUILT)
    assert build(baseline_pack(), "agentcore-policy", built_at=BUILT, mode="managed") == agentcore_files(baseline_pack(), built_at=BUILT)
    assert build(baseline_pack(), "cloudflare-egress", built_at=BUILT, egress=SNAPSHOT) == cloudflare_files(
        baseline_pack(), built_at=BUILT, egress=SNAPSHOT)
    assert build(baseline_pack(), "cloudflare-egress", built_at=BUILT) == cloudflare_files(baseline_pack(), built_at=BUILT)


@pytest.mark.parametrize("target", ["registry", "", "KONG", "cloudflare"])
def test_build_still_refuses_a_target_outside_the_list(target):
    with pytest.raises(ValueError):
        build(baseline_pack(), target, built_at=BUILT)


@pytest.mark.parametrize("target", [t for t in EXPORT_TARGETS if t != "cloudflare-egress"])
def test_a_snapshot_given_to_any_other_target_raises(target):
    with pytest.raises(ValueError, match="does not use an egress snapshot"):
        build(baseline_pack(), target, built_at=BUILT, egress=SNAPSHOT)


def test_a_snapshot_given_for_a_pack_with_sw_eg_005_off_raises_and_none_builds_with_no_host():
    pack = baseline_pack()
    off = dataclasses.replace(pack, rules=tuple((i, i != "SW-EG-005" and on) for i, on in pack.rules))
    with pytest.raises(ValueError, match="SW-EG-005 is off"):
        build(off, "cloudflare-egress", built_at=BUILT, egress=SNAPSHOT)
    files = build(off, "cloudflare-egress", built_at=BUILT)
    assert b'"registry_version": null' in files["cloudflare/spellwarden-egress-policy.ts"]
    assert b"Nothing is enforced: SW-EG-005 is off in this pack." in files["SPELLWARDEN-README.md"]
    assert "SW-EG-005" in coverage_items(off, "cloudflare-egress", egress=SNAPSHOT).not_included


def test_every_enabled_rule_is_in_exactly_one_section_of_every_readme():
    for target in EXPORT_TARGETS:
        extra = {"egress": SNAPSHOT} if target == "cloudflare-egress" else {}
        text = build(baseline_pack(), target, built_at=BUILT, **extra)["SPELLWARDEN-README.md"].decode("ascii")
        sections = text.split("## Enforced by this export")[1].split("## Install")[0]
        for rule in ("SW-HK-001", "SW-HK-002", "SW-GW-003", "SW-GW-004", "SW-EG-005", "SW-GW-006", "SW-RG-007", "SW-OB-008"):
            assert sections.count(f"- {rule}") == 1, (target, rule)
        assert text.rstrip().endswith("utm_campaign=policy-export") or target in ("claude-code-hooks", "kong", "zuplo")
