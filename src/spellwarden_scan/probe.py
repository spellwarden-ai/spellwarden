"""Classification of a recorded probe and `evaluate_probe` (spec 5.7)."""
from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable, Iterator
from datetime import date

from spellwarden_scan import checklist, toolhash
from spellwarden_scan.evidence import mask_location, redacted_address, redacted_url
from spellwarden_scan.model import McpScanResult, ProbeResult
from spellwarden_scan.orgrules import BudgetMeter, OrgRuleBudget
from spellwarden_scan.rules import RuleSet
from spellwarden_scan.scan import run_rules
from spellwarden_scan.version import RULES_VERSION, __version__

SPEC_BASELINE = "2026-07-28"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
TASKS_CAPABILITY = "io.modelcontextprotocol/tasks"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_JSON_TYPES = ("application/json", "text/event-stream")
_DEPRECATED_ORDER = ("sse", "initialize_only", "sessions", "roots", "sampling", "logging", "dcr")
_LONG_RUNNING = re.compile(r"(may take (several |a few )?(minutes|hours)|long[- ]running)", re.IGNORECASE)


def is_date(text: object) -> bool:
    """A real calendar date written `YYYY-MM-DD`: `9999-99-99` has the shape and is not one."""
    if not isinstance(text, str) or _DATE.match(text) is None:
        return False
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _media(value: str | None) -> str:
    return (value or "").split(";", 1)[0].strip().lower()


def transport_of(probe: ProbeResult) -> str:
    if probe.endpoint is None and probe.repository is not None:
        return "stdio"
    if probe.post_status == 200 and _media(probe.post_content_type) in _JSON_TYPES:
        return "streamable-http"
    if probe.post_status in (404, 405) and _media(probe.get_content_type) == "text/event-stream" and probe.sse_endpoint_event:
        return "sse"
    return "unknown"


def spec_version_of(probe: ProbeResult) -> str | None:
    if probe.discover is not None:
        versions = probe.discover.get("supportedVersions")
        if isinstance(versions, list):
            dates = sorted(v for v in versions if is_date(v))
            if dates:
                return dates[-1]
    if is_date(probe.negotiated_version):
        return probe.negotiated_version
    return None


def auth_mode_of(probe: ProbeResult) -> str:
    if probe.endpoint is None:
        return "unknown"
    status = probe.unauthenticated_status
    if status == 200 or (status is not None and 200 < status < 300 and probe.tools_partial is not None):  # 1.40.0: another 2xx
        return "none"
    if status not in (401, 403):
        return "unknown"
    asm = probe.auth_server_metadata
    if asm is not None:
        if asm.client_id_metadata_document_supported is True:  # the JSON value `true`, not a truthy string (spec 5.7)
            return "oauth-cimd"
        if JWT_BEARER in (asm.grant_types_supported or ()) and not asm.registration_endpoint:
            return "xaa"
        if asm.registration_endpoint:
            return "oauth-dcr"
    if probe.resource_metadata is None:
        return "static-key"
    return "unknown"


def initialize_only(probe: ProbeResult) -> bool:
    return probe.discover is None and probe.initialize is not None


def deprecated_capabilities(probe: ProbeResult) -> list[str]:
    """`roots`, `sampling`, `logging` in the order of spec 5.7. `logging` is a server capability and
    is read from the server maps only (`probe.capabilities`, the result's `capabilities`); `roots`
    and `sampling` are read from the server maps and from the client-side maps too
    (`clientCapabilities`, `requiredClientCapabilities`), as SW-MCP-008 says."""
    found: set[str] = set()
    server_maps: list[dict] = [probe.capabilities]
    client_maps: list[dict] = []
    for result in (probe.discover, probe.initialize):
        if isinstance(result, dict):
            server_maps.append(result.get("capabilities") or {})
            for key in ("clientCapabilities", "requiredClientCapabilities"):
                client_maps.append(result.get(key) or {})
    for source in server_maps:
        if isinstance(source, dict):
            for name in ("roots", "sampling", "logging"):
                if name in source:
                    found.add(name)
    for source in client_maps:
        if isinstance(source, dict):
            for name in ("roots", "sampling"):
                if name in source:
                    found.add(name)
    return [name for name in ("roots", "sampling", "logging") if name in found]


def long_running_tools_of(probe: ProbeResult) -> tuple[str, ...]:
    """Tools whose `annotations.longRunning` is true or whose description says the call may take minutes."""
    return tuple(tool.name for tool in probe.tools
                 if (isinstance(tool.annotations, dict) and tool.annotations.get("longRunning") is True)
                 or _LONG_RUNNING.search(text_of(tool.description)))


def text_of(value: object) -> str:
    """A server's JSON as the rules read it: a string as it is; a list or an object as every key, string and number
    in it, joined by spaces, all of it (an injection phrase hidden anywhere in a nested description is still read;
    the probe already caps the JSON it records); a number as its digits; `null` and booleans as nothing."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (int, float)):
        return str(value)
    parts: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, (int, float)) and not isinstance(item, bool):
            parts.append(str(item))
        elif isinstance(item, dict):
            for key, inner in reversed(list(item.items())):
                stack.extend((inner, key))
        elif isinstance(item, (list, tuple)):
            stack.extend(reversed(item))
    return " ".join(parts)


LOCATION_CUT = 200  # the address in a finding's location (`resource:<uri>`), spec 8.3


def _address(uri: str) -> str:
    """A resource address as a finding's location: no userinfo, query or fragment, token segments masked, then cut at
    `LOCATION_CUT`. The server wrote it, and a location goes into every report, the SARIF file and the connected upload. It is
    part of the fingerprint, so it is masked as 1.39.0 masked it (`mask_location`)."""
    shown = (redacted_url(uri, keep_empty_authority=True, location=True) if "://" in uri
             else redacted_address(uri, location=True))
    return shown[:LOCATION_CUT]


def _joined(parts: tuple[object, ...]) -> str:
    return " ".join(text for text in (text_of(part) for part in parts) if text)


def probe_texts(probe: ProbeResult) -> Iterator[tuple[str, str]]:
    """`(location path, text)` of each place a server speaks besides a tool description (Phase 3 batch 1 spec 8.3), in a
    fixed order: every prompt (its title, its description and each argument's description, joined by a space), every
    resource (name, title, description), every resource template (the same) and the server's instructions, then each other
    text it gave as them. A place with no text is not yielded. A tool keeps its own `tool:<name>` reading in `rules.mcp`
    and the org-rule check."""
    for prompt in probe.prompts:
        text = _joined((prompt.title, prompt.description, *(argument.description for argument in prompt.arguments)))
        if text:
            yield f"prompt:{mask_location(prompt.name)[:LOCATION_CUT]}", text
    for resource in probe.resources:
        text = _joined((resource.name, resource.title, resource.description))
        if text:
            yield f"resource:{_address(resource.uri)}", text
    for template in probe.resource_templates:
        text = _joined((template.name, template.title, template.description))
        if text:
            yield f"resource_template:{_address(template.uri_template)}", text
    instructions = text_of(probe.instructions)
    if instructions:
        yield "server_instructions", instructions
    for other in probe.other_instructions:  # 1.40.0
        if text := text_of(other):
            yield "server_instructions", text


def list_meta_missing_of(probe: ProbeResult) -> bool:
    """A `tools/list` result was observed and lacks `ttlMs` or `cacheScope` (checklist item 10)."""
    meta = probe.list_result_meta
    return meta is not None and not ("ttlMs" in meta and "cacheScope" in meta)


def classify(probe: ProbeResult) -> tuple[str | None, str, str, tuple[str, ...]]:
    """`(spec_version, transport, auth_mode, deprecated_features)` of spec 5.7."""
    transport = transport_of(probe)
    spec_version = spec_version_of(probe)
    auth_mode = auth_mode_of(probe)
    present = set(deprecated_capabilities(probe))
    if transport == "sse":
        present.add("sse")
    if initialize_only(probe):
        present.add("initialize_only")
    if probe.session_id_seen:
        present.add("sessions")
    if auth_mode == "oauth-dcr":
        present.add("dcr")
    return spec_version, transport, auth_mode, tuple(name for name in _DEPRECATED_ORDER if name in present)


def migration_status_of(spec_version: str | None, auth_mode: str, deprecated_features: tuple[str, ...], transport: str) -> str:
    if transport == "stdio":
        return "not_probeable"
    current = spec_version is not None and spec_version >= SPEC_BASELINE
    if current and auth_mode in ("oauth-cimd", "xaa") and not deprecated_features:
        return "ready"
    return "to_migrate"


def _with_tool_changes(ordered: tuple, baseline: toolhash.Baseline, listing: toolhash.ToolListing | None,
                       pinned: bool) -> tuple:
    """`ordered` with SW-MCP-012's detector comparing `listing` with `baseline`; a rule set without SW-MCP-012 is unchanged."""
    from spellwarden_scan.rules.mcp import TOOL_CHANGE_RULE, tool_change_findings  # here: rules.mcp imports this module

    def detect(_probe: ProbeResult):
        return tool_change_findings(baseline, listing, pinned)

    return tuple(dataclasses.replace(rule, detect=detect) if rule.id == TOOL_CHANGE_RULE else rule for rule in ordered)


def _with_schema_count(ordered: tuple, count: Callable[[int], None]) -> tuple:
    """`ordered` with SW-MCP-011's detector also telling `count` how many findings it left out in the schema of each tool; a rule
    set without SW-MCP-011, or with another detector under its id, is unchanged."""
    from spellwarden_scan.rules import mcp  # here: rules.mcp imports this module

    def detect(probe: ProbeResult):
        return mcp.tool_text_findings(probe, count)

    return tuple(dataclasses.replace(rule, detect=detect)
                 if rule.id == mcp.TOOL_TEXT_RULE and rule.detect is mcp._mcp_011 else rule for rule in ordered)


def evaluate_probe(probe: ProbeResult, rules: RuleSet, *, max_findings: int = 500, max_per_rule: int = 100,
                   org_rule_budget: OrgRuleBudget | None = None, baseline: toolhash.Baseline | None = None,
                   listing: toolhash.ToolListing | None = None, pinned: bool = False) -> McpScanResult:
    """The classification, the findings and the checklist of one probe. With `baseline` (1.15.0, the hosted product's approved
    list) SW-MCP-012 compares `listing` with it, or `toolhash.listing_of(probe)` when no listing is given (the hosted
    product gives the listing with the kinds it carried from an earlier probe); `pinned` grades a changed item high. Without
    `baseline` the result is the one 1.14.0 gave, and `listing` and `pinned` change nothing. Since 1.46.0
    `schema_findings_left_out` is the number SW-MCP-011 left out in the input schemas; `run_rules` asks a rule for all it finds,
    so the number is whole whatever the caps keep."""
    spec_version, transport, auth_mode, deprecated = classify(probe)
    meter = BudgetMeter(org_rule_budget)
    ordered = rules.ordered_for_scan("mcp")
    if baseline is not None:
        ordered = _with_tool_changes(ordered, baseline, listing if listing is not None else toolhash.listing_of(probe), pinned)
    left_out: list[int] = []
    ordered = _with_schema_count(ordered, left_out.append)
    findings, truncated = run_rules(ordered, probe, max_findings=max_findings, max_per_rule=max_per_rule, meter=meter)
    result = McpScanResult(
        findings=tuple(findings), truncated=truncated, spec_version=spec_version, transport=transport, auth_mode=auth_mode,
        deprecated_features=deprecated, migration_status=migration_status_of(spec_version, auth_mode, deprecated, transport),
        checklist=(), rules_version=RULES_VERSION, scanner_version=__version__,
        list_meta_missing=list_meta_missing_of(probe), long_running_tools=long_running_tools_of(probe),
        tasks_supported=TASKS_CAPABILITY in (probe.capabilities or {}),
        issuer_problem=any(f.rule_id == "SW-MCP-010" for f in findings),
        org_rules_incomplete=tuple(sorted(meter.incomplete)), schema_findings_left_out=sum(left_out),
    )
    return dataclasses.replace(result, checklist=checklist.migration_checklist(result))
