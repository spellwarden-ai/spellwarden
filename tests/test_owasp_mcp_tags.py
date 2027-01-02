"""The OWASP MCP Top 10 (2025) tags of every rule, pinned (1.9.1). Until 1.9.0 the scanner could tag only MCP01, MCP02 and
MCP10, so rules whose subject is another entry carried the nearest allowed one: tool poisoning (SW-MCP-011) and a server
missing from the private registry (SW-REG-002) were tagged MCP10 "Context Injection & Over-Sharing", and the
authentication and plain-HTTP rules MCP01 "Token Mismanagement and Secret Exposure". Each tag below names the entry whose description, as
published at github.com/OWASP/www-project-mcp-top-10 (read 2026-11-07), covers what the rule detects. A rule with no tag
here has none. A change to this map is a change of what Spellwarden claims, so it is made here on purpose."""
from __future__ import annotations

from spellwarden_scan.packs.enforcement import ENFORCEMENT_RULES
from spellwarden_scan import RuleSet
from spellwarden_scan.rules import ALLOWED_OWASP, BASELINE_ONLY_TAGS, ORG_ALLOWED_OWASP

MCP_TAGS = {
    # MCP01 Token Mismanagement and Secret Exposure: secrets written into packages and configuration.
    "SW-SKL-011": ("MCP01",),
    # MCP01 and MCP07: a secret in configuration, a static key, is also a static credential ("Use of static credentials in
    # configuration files").
    "SW-CFG-002": ("MCP01", "MCP07"),
    "SW-CFG-010": ("MCP01", "MCP07"),
    "SW-MCP-002": ("MCP01", "MCP07"),
    # MCP02 Privilege Escalation via Scope Creep: write access where a read-only mode exists.
    "SW-CFG-013": ("MCP02",),
    # MCP02 also: a server given the whole home directory or the filesystem root is scope creep (SW-CFG-015, 1.25.0).
    "SW-CFG-015": ("MCP02",),
    "SW-CFG-018": ("MCP02",),
    # MCP03 Tool Poisoning: instructions hidden in a tool's description (the entry's "Detection Indicators").
    "SW-MCP-011": ("MCP03",),
    # MCP03 also: a tool definition changed after it was approved (a rug pull), the entry's "tool definitions are modified".
    "SW-MCP-012": ("MCP03",),
    # MCP04 Software Supply Chain Attacks & Dependency Tampering: MCP servers, plug-ins and code from floating references
    # without an integrity check.
    "SW-SKL-007": ("MCP04",),
    "SW-CFG-020": ("MCP04",),
    "SW-CFG-021": ("MCP04",),
    "SW-CFG-022": ("MCP03",),
    "SW-SKL-009": ("MCP04",),
    "SW-SKL-037": ("MCP04",),
    # MCP01 also: the whole environment printed, written or sent exposes every token in it (SW-SKL-039, 1.34.0); MCP04 also: a
    # package source changed or an integrity check turned off (SW-SKL-040, 1.34.0).
    "SW-SKL-039": ("MCP01",),
    "SW-SKL-040": ("MCP04",),
    "SW-CFG-003": ("MCP04",),
    "SW-CFG-009": ("MCP04",),
    # MCP04 also: a dependency with a known vulnerability or a malicious-package record (SW-DEP-001, SW-DEP-002, 1.31.0).
    "SW-DEP-001": ("MCP04",),
    "SW-DEP-002": ("MCP04",),
    "SW-DEP-003": ("MCP04",),  # 2.0.0: a name one slip from another package, and a package whose own code attacks
    "SW-DEP-004": ("MCP04",),
    # 1.37.0: content a published advisory lists
    "SW-ADV-001": ("MCP04",),
    # 2.0.0: the reader is told to add a server that anybody on the way, or anybody at all, can change
    "SW-SKL-047": ("MCP04",),
    # MCP04 also: code that is downloaded when the skill runs (SW-SKL-049, 2.0.0).
    "SW-SKL-049": ("MCP04",),
    # MCP06: instructions in content the agent retrieves into its context (here external content fetched without an
    # allowlist). Rules on a skill's own text or an agent card do not read MCP context and carry ASI01 only.
    "SW-SKL-019": ("MCP06",),
    # MCP05 Command Injection & Execution: a tool that takes a free-text command line and runs it (SW-MCP-013, 1.25.0).
    "SW-MCP-013": ("MCP05",),
    # MCP07 Insufficient Authentication & Authorization: no authentication, unprotected registration, unvalidated issuer.
    "SW-MCP-001": ("MCP07",),
    "SW-MCP-003": ("MCP07",),
    "SW-MCP-010": ("MCP07",),
    # MCP09 Shadow MCP Servers: an MCP server outside the organisation's approved list.
    "SW-REG-002": ("MCP09",),
    # Plain HTTP (SW-MCP-009, SW-CFG-001) has no tag: no 2025 entry is about transport, and the rules fire whether or not
    # a credential is sent.
}

ENFORCEMENT_MCP_TAGS = {
    "SW-HK-002": ("MCP01",),
    "SW-GW-003": ("MCP07",),
    "SW-GW-004": ("MCP06",),
    "SW-OB-008": ("MCP08",),
}

NEW_MCP_TAGS = {"MCP03", "MCP04", "MCP05", "MCP06", "MCP07", "MCP08", "MCP09"}
BASELINE = tuple(RuleSet.baseline())


def test_every_rule_carries_exactly_its_pinned_owasp_mcp_tags():
    actual = {rule.id: rule.owasp_mcp for rule in BASELINE if rule.owasp_mcp}
    assert actual == MCP_TAGS


def test_every_enforcement_rule_carries_exactly_its_pinned_owasp_mcp_tags():
    actual = {rule.id: rule.owasp_mcp for rule in ENFORCEMENT_RULES if rule.owasp_mcp}
    assert actual == ENFORCEMENT_MCP_TAGS


def test_no_rule_is_tagged_context_injection_and_over_sharing_any_more():
    tagged = [rule.id for rule in (*BASELINE, *ENFORCEMENT_RULES) if "MCP10" in rule.owasp_mcp]
    assert tagged == []


def test_the_new_tags_are_allowed_for_the_baseline_and_stay_out_of_organisation_rules():
    assert NEW_MCP_TAGS <= set(ALLOWED_OWASP)
    assert NEW_MCP_TAGS <= BASELINE_ONLY_TAGS
    assert not NEW_MCP_TAGS & set(ORG_ALLOWED_OWASP)
