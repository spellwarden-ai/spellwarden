"""1.47.0: the exports of a pack with a delegation policy, for every target but Kong. None of them carries agent-to-agent calls, so
each README lists the enabled rules on such calls with the reason, and every other file is the one the same pack gives without a
delegation policy."""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from spellwarden_scan.exports import EXPORT_TARGETS, README_NAME, build
from spellwarden_scan.packs import ENFORCEMENT_RULES, SCHEMA1_IDS, validate_pack

ROOT = Path(__file__).resolve().parents[1]
BUILT = "2026-12-01T10:00:00Z"
TITLES = {rule.id: rule.title for rule in ENFORCEMENT_RULES}
DELEGATION = ("SW-DG-009", "SW-DG-010", "SW-DG-011", "SW-DG-012", "SW-DG-013")
NO_AGENT_CALLS = "this target does not carry agent-to-agent calls"
REASONS = {
    "claude-code-hooks": NO_AGENT_CALLS, "zuplo": NO_AGENT_CALLS, "toolhive": NO_AGENT_CALLS, "docker-mcp-gateway": NO_AGENT_CALLS,
    "agentgateway": "this export writes rules for MCP tools, not for agent-to-agent calls",
    "agentcore-policy": "this export does not write policy for agent-to-agent calls",
    "cloudflare-egress": "the egress proxy sees requests to hosts, not agent-to-agent calls",
}
VARIANTS = [(target, "project") for target in REASONS] + [("claude-code-hooks", "managed")]


def document() -> dict:
    return json.loads((ROOT / "fixtures" / "packs" / "valid" / "with-delegation.json").read_text(encoding="utf-8"))


def without_delegation(doc: dict) -> dict:
    """The same pack as a document of schema 1."""
    shorter = {key: value for key, value in doc.items() if key != "delegation"}
    return {**shorter, "schema": 1, "rules": [rule for rule in doc["rules"] if rule["id"] in SCHEMA1_IDS]}


def section(readme: bytes, heading: str) -> list[str]:
    text = readme.decode("ascii").split(f"\n## {heading}\n")[1].split("\n## ")[0]
    return [line for line in text.splitlines() if line.startswith("- ")]


def test_every_target_but_kong_is_covered():
    assert set(REASONS) == set(EXPORT_TARGETS) - {"kong"}


@pytest.mark.parametrize(("target", "mode"), VARIANTS)
def test_the_readme_lists_the_rules_on_agent_calls_with_the_reason(target, mode):
    readme = build(validate_pack(document()), target, built_at=BUILT, mode=mode)[README_NAME]
    listed = [line for line in section(readme, "Enabled but not enforced by this target") if "SW-DG-" in line]
    assert listed == [f"- {rule_id}: {TITLES[rule_id]}. Not enforced here: {REASONS[target]}." for rule_id in DELEGATION]
    assert "SW-DG-" not in " ".join(section(readme, "Enforced by this export") + section(readme, "Not included"))


@pytest.mark.parametrize(("target", "mode"), VARIANTS)
def test_a_rule_on_agent_calls_that_is_off_is_listed_as_not_included(target, mode):
    doc = document()
    for rule in doc["rules"]:
        rule["enabled"] = rule["enabled"] and rule["id"] not in ("SW-DG-009", "SW-DG-012")
    readme = build(validate_pack(doc), target, built_at=BUILT, mode=mode)[README_NAME]
    assert [line for line in section(readme, "Not included") if "SW-DG-" in line] == [
        f"- {rule_id}: {TITLES[rule_id]}" for rule_id in ("SW-DG-009", "SW-DG-012")]
    assert [line[2:11] for line in section(readme, "Enabled but not enforced by this target") if "SW-DG-" in line] == [
        "SW-DG-010", "SW-DG-011", "SW-DG-013"]


@pytest.mark.parametrize(("target", "mode"), VARIANTS)
def test_every_other_file_is_the_one_of_the_same_pack_without_a_delegation_policy(target, mode):
    with_policy = build(validate_pack(document()), target, built_at=BUILT, mode=mode)
    without = build(validate_pack(without_delegation(document())), target, built_at=BUILT, mode=mode)
    assert set(with_policy) == set(without)
    differ = {path for path in with_policy if with_policy[path] != without[path]}
    assert differ - {"SHA256SUMS"} == {README_NAME}
    if "SHA256SUMS" in differ:  # the sums of these targets cover the README
        lines = [files["SHA256SUMS"].decode("ascii").splitlines() for files in (with_policy, without)]
        assert [line.split()[-1] for line in lines[0]] == [line.split()[-1] for line in lines[1]]
        assert {line.split()[-1] for line in set(lines[0]) ^ set(lines[1])} == {README_NAME}


@pytest.mark.parametrize(("target", "mode"), VARIANTS)
def test_no_file_holds_text_of_the_policy(target, mode):
    """The agents, their addresses and their callers are for the scanner and for Kong: no other target has a use for them."""
    pack = validate_pack(document())
    empty = dataclasses.replace(pack, delegation=dataclasses.replace(pack.delegation, agents=()))
    assert build(pack, target, built_at=BUILT, mode=mode) == build(empty, target, built_at=BUILT, mode=mode)
