"""Exports (Phase C spec 5.5): a pack document compiled to the files of an
enforcement target, as `{path: bytes}` relative to the archive root. Pure:
the caller zips and stores them. Every export holds `SPELLWARDEN-README.md`
(`readme_text`), which lists what the target enforces, what it cannot
enforce and why, and what the pack leaves out. User-controlled text (a pack
name, a rule title, the build time) reaches a generated file only through a
serialiser or `text.comment_safe`, so it can never start a line or a key."""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from spellwarden_scan.packs import ENFORCEMENT_RULES, PackDocument
from spellwarden_scan.text import comment_safe

if TYPE_CHECKING:
    from spellwarden_scan.exports.cloudflare import EgressSnapshot
    from spellwarden_scan.pins import ToolPin

EXPORT_TARGETS = ("claude-code-hooks", "kong", "zuplo", "toolhive", "docker-mcp-gateway", "agentgateway", "agentcore-policy",
                  "cloudflare-egress")
PLANNED_TARGETS: tuple[str, ...] = ()
EXPORT_MODES = ("project", "managed")
README_NAME = "SPELLWARDEN-README.md"
VENDOR_LINE = "Validate field names against the vendor's current documentation before use."
TARGET_NAMES = {"claude-code-hooks": "Claude Code hooks", "kong": "Kong", "zuplo": "Zuplo", "toolhive": "ToolHive",
                "docker-mcp-gateway": "Docker MCP Gateway", "agentgateway": "agentgateway",
                "agentcore-policy": "AWS AgentCore Policy", "cloudflare-egress": "Cloudflare sandbox egress",
                "registry": "Private registry"}
# Escaped text may be longer than what it escapes (`é` for one letter): user text in generated files is cut
# well above the longest valid value, never in the middle of a name the text rules accepted.
TEXT_MAX = 1200
_HOOKS_EXPORT = "enforced by the Claude Code hooks export"
_REGISTRY = "enforced by the private registry, not by an export"
_EGRESS = "enforced by the Cloudflare sandbox egress export, for an organisation with a private registry"
# `coverage_items` with no snapshot: the Cloudflare export of an organisation without a private registry admits no host.
NO_REGISTRY = ("this organisation has no private registry, so no host is admitted; the proxy allows only the hosts you add "
               "yourself")
# 1.47.0, `coverage_items` for Kong: the export configures the agents of the delegation policy that have an endpoint, so without
# one it writes nothing for the two rules on agent-to-agent calls that Kong enforces.
NO_ENDPOINT_AGENT = "this pack names no agent with an endpoint"
_MCP_PLUGINS = "needs Kong's MCP plugins"
_ZUPLO_SCRIPT = ("checked at deploy by the included script when your pipeline runs it; the gateway does not refuse "
                 "the route")
# 1.47.0: why a target that is not Kong enforces none of the five rules on agent-to-agent calls.
_DELEGATION_IDS = ("SW-DG-009", "SW-DG-010", "SW-DG-011", "SW-DG-012", "SW-DG-013")
_NO_AGENT_CALLS = "this target does not carry agent-to-agent calls"
_DELEGATION_REASONS = {
    "claude-code-hooks": _NO_AGENT_CALLS,
    "zuplo": _NO_AGENT_CALLS,
    "toolhive": _NO_AGENT_CALLS,
    "docker-mcp-gateway": _NO_AGENT_CALLS,
    # agentgateway can route such calls, so the sentence above would be false for it
    "agentgateway": "this export writes rules for MCP tools, not for agent-to-agent calls",
    "agentcore-policy": "this export does not write policy for agent-to-agent calls",
    "cloudflare-egress": "the egress proxy sees requests to hosts, not agent-to-agent calls",
}
# (enforcement rule id, export target) -> why an enabled rule is not enforced there (spec 5.5). Exactly the pairs
# whose target is not in the rule's `enforced_by` (a test keeps it so).
CANNOT_ENFORCE: dict[tuple[str, str], str] = {
    ("SW-HK-001", "kong"): _HOOKS_EXPORT,
    ("SW-HK-002", "kong"): _HOOKS_EXPORT,
    ("SW-GW-003", "kong"): _MCP_PLUGINS,
    ("SW-GW-003", "claude-code-hooks"): _MCP_PLUGINS,
    ("SW-GW-004", "claude-code-hooks"): "enforced by the Kong export, for prompts",
    ("SW-EG-005", "kong"): _EGRESS,
    ("SW-EG-005", "claude-code-hooks"): _EGRESS,
    ("SW-GW-006", "kong"): _HOOKS_EXPORT,
    ("SW-RG-007", "kong"): _REGISTRY,
    ("SW-RG-007", "claude-code-hooks"): _REGISTRY,
    ("SW-OB-008", "kong"): "a protected audit trail of tool calls is not in this version",
    ("SW-OB-008", "claude-code-hooks"): "a local activity log is not an audit trail",
    ("SW-HK-001", "zuplo"): _HOOKS_EXPORT,
    ("SW-HK-002", "zuplo"): _HOOKS_EXPORT,
    ("SW-GW-003", "zuplo"): _ZUPLO_SCRIPT,
    ("SW-EG-005", "zuplo"): _EGRESS,
    ("SW-GW-006", "zuplo"): _HOOKS_EXPORT,
    ("SW-RG-007", "zuplo"): _REGISTRY,
    ("SW-OB-008", "zuplo"): "Zuplo's audit logs are an Enterprise add-on set up in the Zuplo portal, not by this export",
    # 1.15.0: the ToolHive export (exports/toolhive.py)
    ("SW-HK-001", "toolhive"): _HOOKS_EXPORT,
    ("SW-HK-002", "toolhive"): _HOOKS_EXPORT,
    ("SW-GW-003", "toolhive"): "needs ToolHive's authentication settings on thv run, which this export does not write",
    ("SW-GW-004", "toolhive"): "the authorization file decides on requests, not on tool results",
    ("SW-EG-005", "toolhive"): _EGRESS,
    ("SW-RG-007", "toolhive"): _REGISTRY,
    ("SW-OB-008", "toolhive"): "ToolHive's audit log is configured on thv run, not by this export",
    # 1.15.0: the Docker MCP Gateway export (exports/docker_gateway.py)
    ("SW-HK-001", "docker-mcp-gateway"): _HOOKS_EXPORT,
    ("SW-HK-002", "docker-mcp-gateway"): _HOOKS_EXPORT,
    ("SW-GW-003", "docker-mcp-gateway"): "a remote server's OAuth is set per server in the gateway's catalog, not by this export",
    ("SW-EG-005", "docker-mcp-gateway"): _EGRESS,
    ("SW-RG-007", "docker-mcp-gateway"): _REGISTRY,
    ("SW-OB-008", "docker-mcp-gateway"): "the gateway's call log records tool names, not a protected audit trail",
    # 1.31.0: the agentgateway export (exports/agentgateway.py, engine 1.31.0 spec 5.1)
    ("SW-HK-001", "agentgateway"): _HOOKS_EXPORT,
    ("SW-HK-002", "agentgateway"): _HOOKS_EXPORT,
    ("SW-GW-003", "agentgateway"): "needs agentgateway's authentication policies, which this export does not write",
    ("SW-GW-004", "agentgateway"): "agentgateway's guardrails are not written by this export",
    ("SW-EG-005", "agentgateway"): _EGRESS,
    ("SW-RG-007", "agentgateway"): _REGISTRY,
    ("SW-OB-008", "agentgateway"): "agentgateway's access logs and traces are set in its own configuration, not by this export",
    # 1.41.0: the AWS AgentCore Policy export (exports/agentcore.py)
    ("SW-HK-001", "agentcore-policy"): _HOOKS_EXPORT,
    ("SW-HK-002", "agentcore-policy"): _HOOKS_EXPORT,
    ("SW-GW-003", "agentcore-policy"): "AgentCore Policy decides on tool calls and cannot see how a gateway target signs in "
                                       "to its server",
    ("SW-GW-004", "agentcore-policy"): "AgentCore Policy decides on tool calls, not on what tools return; reading results needs "
                                       "AgentCore guardrails, which this export does not set up",
    ("SW-EG-005", "agentcore-policy"): _EGRESS,
    ("SW-RG-007", "agentcore-policy"): _REGISTRY,
    ("SW-OB-008", "agentcore-policy"): "AgentCore Gateway's logs and traces are turned on in your AWS account, not by this "
                                       "export",
    # 1.41.0: the Cloudflare sandbox egress export (exports/cloudflare.py)
    ("SW-HK-001", "cloudflare-egress"): _HOOKS_EXPORT,
    ("SW-HK-002", "cloudflare-egress"): "the egress proxy controls network requests, not file reads inside the sandbox",
    ("SW-GW-003", "cloudflare-egress"): "the egress proxy sees requests to hosts, not how an MCP server signs in",
    ("SW-GW-004", "cloudflare-egress"): "the egress proxy checks where a request goes, not what comes back",
    ("SW-GW-006", "cloudflare-egress"): "the egress proxy sees requests to hosts, not MCP tool calls",
    ("SW-RG-007", "cloudflare-egress"): _REGISTRY,
    ("SW-OB-008", "cloudflare-egress"): "the proxy writes one log line per request to Workers Logs, which is not a protected "
                                        "audit trail",
    # 1.47.0: the rules on agent-to-agent calls
    **{(rule_id, target): reason for target, reason in _DELEGATION_REASONS.items() for rule_id in _DELEGATION_IDS},
    ("SW-DG-010", "kong"): "Kong decides the identity kind through the authentication plugin you attach, with your issuer, keys "
                           "or certificates; the README names the plugins that match the accepted identities",
    ("SW-DG-011", "kong"): "A2A requests do not name a skill, and Kong's A2A plugin has no per-skill or per-method setting",
    ("SW-DG-012", "kong"): "A2A requests carry no delegation chain, and this export does not read the actors a caller's token "
                           "may name (Kong 3.17 and later can), so it cannot count hops; the pack's chain check and the CI rules "
                           "bound the chains that scanned repositories declare",
}
# (rule id, target) -> the qualifier shown after the id of an enforced rule.
_CANNOT_ASK = "denied: the gateway cannot ask a person"
ENFORCED_NOTES: dict[tuple[str, str], str] = {("SW-GW-004", "kong"): "prompts only",
                                              ("SW-GW-004", "zuplo"): "MCP server responses",
                                              ("SW-GW-006", "toolhive"): _CANNOT_ASK,
                                              ("SW-GW-004", "docker-mcp-gateway"): "tool results",
                                              ("SW-GW-006", "docker-mcp-gateway"): _CANNOT_ASK,
                                              ("SW-GW-006", "agentgateway"): _CANNOT_ASK,
                                              ("SW-GW-006", "agentcore-policy"): _CANNOT_ASK,
                                              ("SW-EG-005", "cloudflare-egress"): "hosts admitted when the export was built; "
                                                                                  "HTTP and HTTPS only",
                                              ("SW-DG-009", "kong"): "for calls that pass through the gateway, with the "
                                                                     "authentication plugin you attach",
                                              ("SW-DG-013", "kong"): "for calls that pass through the gateway: call statistics "
                                                                     "in ai-a2a-proxy; your log or OpenTelemetry plugin sends "
                                                                     "them"}
_RULES = {rule.id: rule for rule in ENFORCEMENT_RULES}
_PACK_ID = re.compile(r"baseline|[0-9a-f]{32}")
_VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,4}")


@dataclass(frozen=True, slots=True)
class Coverage:
    """What `target` does with each rule of a pack (`coverage_items`): `enforced` holds `(rule id, note or None)`, `not_enforced`
    `(rule id, reason)` for an enabled rule the target cannot enforce, `not_included` the ids of rules the pack turns off and
    of org rules without this target. Enforcement rules first in id order, then org rules in id order. Only the rules the document
    lists are named: a pack of schema 1 says nothing about the rules a later schema added."""

    enforced: tuple[tuple[str, str | None], ...]
    not_enforced: tuple[tuple[str, str], ...]
    not_included: tuple[str, ...]


def coverage_items(doc: PackDocument, target: str, *, egress: EgressSnapshot | None = None) -> Coverage:
    """`coverage` as data. The one case that depends on more than the pack: `cloudflare-egress` enforces SW-EG-005 only with a
    registry snapshot (`egress`); without one the rule is not enforced and `NO_REGISTRY` says why. A rule the pack turns off is
    under `not_included` whatever `egress` is. 1.47.0: `kong` enforces the rules on agent-to-agent calls only for a policy that
    names an agent with an endpoint; without one they are not enforced and `NO_ENDPOINT_AGENT` says why."""
    unserved = (target == "kong" and doc.delegation is not None
                and all(agent.endpoint is None for agent in doc.delegation.agents))
    enforced: list[tuple[str, str | None]] = []
    not_enforced: list[tuple[str, str]] = []
    not_included: list[str] = []
    for rule_id, on in doc.rules:
        if not on:
            not_included.append(rule_id)
        elif target in _RULES[rule_id].enforced_by:
            if (rule_id, target) == ("SW-EG-005", "cloudflare-egress") and egress is None:
                not_enforced.append((rule_id, NO_REGISTRY))
            elif unserved and rule_id in _DELEGATION_IDS:
                not_enforced.append((rule_id, NO_ENDPOINT_AGENT))
            else:
                enforced.append((rule_id, ENFORCED_NOTES.get((rule_id, target))))
        else:
            not_enforced.append((rule_id, CANNOT_ENFORCE[(rule_id, target)]))
    for spec in doc.org_rules:
        if target in spec.get("targets", ()):
            enforced.append((spec["id"], None))
        else:
            not_included.append(spec["id"])
    return Coverage(tuple(enforced), tuple(not_enforced), tuple(not_included))


def coverage(doc: PackDocument, target: str) -> tuple[list[str], list[tuple[str, str]], list[str]]:
    """What `target` does with each rule of the pack: the enforced rules (labels: the id, then the note of
    ENFORCED_NOTES in parentheses), the enabled rules it cannot enforce with the reason, and the rules not included
    (disabled enforcement rules, org rules without this target). Enforcement rules first in id order, then org
    rules in id order. For `cloudflare-egress` this is the reading without a registry snapshot (`coverage_items`)."""
    items = coverage_items(doc, target)
    return ([f"{rule_id} ({note})" if note else rule_id for rule_id, note in items.enforced], list(items.not_enforced),
            list(items.not_included))


def _titles(doc: PackDocument) -> dict[str, str]:
    titles = {rule.id: rule.title for rule in ENFORCEMENT_RULES}
    titles.update({spec["id"]: spec["title"] for spec in doc.org_rules})
    return titles


def _safe(text: object) -> str:
    return comment_safe(str(text), TEXT_MAX)


def readme_text(doc: PackDocument, *, target: str, mode: str | None, built_at: str, enforced: Sequence[str],
                cannot_enforce: Sequence[tuple[str, str]], not_included: Sequence[str], install: Sequence[str],
                limits: Sequence[str], guide: str | None = None, source: str | None = None,
                extra: Sequence[str] = ()) -> bytes:
    """`SPELLWARDEN-README.md` of an export (spec 5.5). Each entry of `enforced` starts with a rule id (a label of
    `coverage`); `install` and `limits` are the target's own sentences. ASCII only: every value from the pack goes
    through `comment_safe`. `guide` (1.15.0, the gateway targets) is the target's guide, with its campaign tags, written as
    the last line after the vendor line; without it the README ends with the vendor line, as before. 1.41.0: `source` is a
    line `- Hosts from: <source>` after the target (the Cloudflare export), and `extra` are lines written after the limits
    (a section of the target's own), each through `comment_safe`; without them the README is as before."""
    titles = _titles(doc)

    def entry(label: str) -> str:
        rule_id = label.split(" ", 1)[0]
        return f"- {_safe(label)}: {_safe(titles.get(rule_id, ''))}"

    lines = [
        "# Spellwarden policy export",
        "",
        f"- Pack: {_safe(doc.name)} {_safe(doc.version)} (id {_safe(doc.pack_id)})",
        f"- Built: {_safe(built_at)}",
        f"- Target: {TARGET_NAMES[target]}",
    ]
    if mode is not None:
        lines.append(f"- Mode: {_safe(mode)}")
    if source is not None:
        lines.append(f"- Hosts from: {_safe(source)}")
    lines += ["", "## Enforced by this export", ""]
    lines += [entry(label) for label in enforced] or ["Nothing in this pack is enforced by this target."]
    lines += ["", "## Enabled but not enforced by this target", ""]
    lines += [f"{entry(rule_id)}. Not enforced here: {_safe(reason)}." for rule_id, reason in cannot_enforce] or ["None."]
    lines += ["", "## Not included", "", "Rules turned off in this pack, and org rules without this target:", ""]
    lines += [entry(rule_id) for rule_id in not_included] or ["None."]
    lines += ["", "## Install", ""]
    lines += [f"{number}. {step}" for number, step in enumerate(install, start=1)]
    lines += ["", "## Limits", ""]
    lines += [f"- {limit}" for limit in limits]
    lines += [_safe(line) if line else "" for line in extra]
    lines += ["", VENDOR_LINE, ""]
    if guide is not None:
        lines += [f"Guide: {guide}", ""]
    return "\n".join(lines).encode("ascii")


def build(doc: PackDocument, target: str, *, built_at: str, mode: str = "project",
          pins: Sequence[ToolPin] | None = None, egress: EgressSnapshot | None = None) -> dict[str, bytes]:
    """The files of the export of `doc` to `target` (spec 5.5), README included. `mode` matters only for
    `claude-code-hooks` (the other targets ignore it). `pins` (1.31.0, engine 1.31.0 spec 5.1) are the `pins.ToolPin`s of a
    lock file (`pins.read_pins`); only `agentgateway` reads them. `egress` (1.41.0) is the `EgressSnapshot` of a private registry;
    only `cloudflare-egress` reads it, and `None` there means an organisation with no private registry. Raises ValueError for a
    target outside EXPORT_TARGETS, a mode outside EXPORT_MODES, pins or a snapshot given to another target (so that no caller
    believes they were enforced where they were not), a snapshot given for a pack that turns SW-EG-005 off, or a document whose id
    or version could not have passed `validate_pack` (they name files)."""
    if target not in EXPORT_TARGETS:
        raise ValueError(f"unknown export target {target!r}")
    if mode not in EXPORT_MODES:
        raise ValueError(f"unknown export mode {mode!r}")
    if pins and target != "agentgateway":
        raise ValueError(f"the {TARGET_NAMES[target]} export does not use pins")
    if egress is not None and target != "cloudflare-egress":
        raise ValueError(f"the {TARGET_NAMES[target]} export does not use an egress snapshot")
    if _PACK_ID.fullmatch(doc.pack_id) is None or _VERSION.fullmatch(doc.version) is None:
        raise ValueError("the pack id or version is not one validate_pack accepts")
    if target == "kong":
        from spellwarden_scan.exports.kong import kong_files

        return kong_files(doc, built_at=built_at)
    if target == "zuplo":
        from spellwarden_scan.exports.zuplo import zuplo_files

        return zuplo_files(doc, built_at=built_at)
    if target == "toolhive":
        from spellwarden_scan.exports.toolhive import toolhive_files

        return toolhive_files(doc, built_at=built_at)
    if target == "docker-mcp-gateway":
        from spellwarden_scan.exports.docker_gateway import docker_gateway_files

        return docker_gateway_files(doc, built_at=built_at)
    if target == "agentgateway":
        from spellwarden_scan.exports.agentgateway import agentgateway_files

        return agentgateway_files(doc, built_at=built_at, pins=tuple(pins or ()))
    if target == "agentcore-policy":
        from spellwarden_scan.exports.agentcore import agentcore_files

        return agentcore_files(doc, built_at=built_at)
    if target == "cloudflare-egress":
        from spellwarden_scan.exports.cloudflare import cloudflare_files

        return cloudflare_files(doc, built_at=built_at, egress=egress)
    from spellwarden_scan.exports.hooks import hooks_files  # Task 6 (spec 5.5.1)

    return hooks_files(doc, built_at=built_at, mode=mode)


__all__ = [
    "CANNOT_ENFORCE", "ENFORCED_NOTES", "EXPORT_MODES", "EXPORT_TARGETS", "NO_ENDPOINT_AGENT", "NO_REGISTRY", "PLANNED_TARGETS",
    "README_NAME", "TARGET_NAMES", "TEXT_MAX", "VENDOR_LINE", "Coverage", "build", "coverage", "coverage_items", "readme_text",
]
