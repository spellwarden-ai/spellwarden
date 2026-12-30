"""`--format cyclonedx` (phase 3 batch 2a spec 7.3 scanner column, 11.5): a CycloneDX 1.7 JSON document of one scan, written
with `spellwarden_scan.cyclonedx`. Skills, plugins, marketplaces, instruction files and configuration documents are
components, MCP servers and A2A agent cards are services, findings are vulnerabilities naming the component or service of
their item. A pure function of the report: the timestamp is the scan's date (`as_of`, midnight UTC), so the same files, settings
and date give the same bytes, and the facts of each item come from `Report.details`, already free of secrets."""
from __future__ import annotations

import json

from spellwarden_scan import cyclonedx as cdx

from spellwarden_cli import can_do
from spellwarden_cli.output import reviewed as reviewed_view
from spellwarden_cli.output.notices import shown_everywhere
from spellwarden_cli.report import Report, ReportFinding, member_text, rule_fix

TAGS = "utm_source=scanner&utm_medium=cyclonedx&utm_campaign=ai-bom"  # spec 4.6
HOME_URL = f"https://spellwarden.ai/?{TAGS}"
RULE_URL = "https://spellwarden.ai/docs/rules/{}?" + TAGS
DOCUMENT_KINDS = ("mcp-config", "settings", "hooks", "plugin-manifest")
AUTHENTICATED = {"none": False, "static-key": True, "oauth-dcr": True, "oauth-cimd": True, "xaa": True}
_PREFIX = {"skill": "skill", "plugin": "plugin", "marketplace": "marketplace", "mcp-server": "mcp-server",
           "instructions": "instructions", **{kind: "document" for kind in DOCUMENT_KINDS}}


def _agent_ref(item: str) -> str:
    if item.startswith("a2a-agent:"):
        address = item[len("a2a-agent:"):]  # without a user name and a query; one that names no one host has no other form
        return "agent:a2a-agent:" + (cdx.reduce_url(address) or address)
    return "agent:" + item


def _common(item) -> list[dict]:
    """The properties every component and service of an item carries: its kind, and in a `--user` report its clients and the
    project directory of a project-scoped server."""
    found = [cdx.prop("kind", item.kind)]
    if item.plugin is not None:
        found.append(cdx.prop("plugin", item.plugin))
    found += [cdx.prop("client", client) for client in item.clients]
    if item.scope is not None:
        found.append(cdx.prop("scope", item.scope))
    return found


def _component(report: Report, item, ref: str) -> dict:
    facts = report.details.get(item.path, {})
    hashes = [facts["sha256"]] if "sha256" in facts else []
    properties = _common(item)
    external: list[tuple[str, str]] = []
    if item.kind == "skill":
        summary = next((entry for entry in report.capabilities or () if entry["skill"] == item.path), None)  # 2.0.0
        can = []
        if summary is not None:
            can = [cdx.prop(f"capability:{entry['kind']}", entry["name"]) for entry in summary["items"]]
            can += [cdx.prop("capability:not_known", text) for text in can_do.not_known(summary)]
        return cdx.component(ref=ref, type="library", name=item.name, hashes=hashes,
                             properties=[*properties, cdx.prop("path", item.path), *can])
    if item.kind == "instructions":
        return cdx.component(ref=ref, type="file", name=item.path, hashes=hashes,
                             properties=[*properties, cdx.prop("format", item.format)])
    if item.kind in ("plugin", "marketplace"):
        source = facts.get("source")
        # the canonical repository URL (no user name, no query) keeps its path as the marketplace wrote it, unmasked as on
        # 1.16.1; only a `<` or `|` in it is percent-encoded, so the reference stays a valid `iri-reference` (1.16.2)
        reference = (cdx.reduce_url(source, masking="none") if isinstance(source, str) and source.startswith("https://")
                     else None)
        if reference is not None:
            external.append(("vcs" if item.kind == "plugin" else "distribution", reference))
        elif isinstance(source, str):
            properties.append(cdx.prop("source", source))
        if "commit" in facts:
            properties.append(cdx.prop("commit", facts["commit"]))
        return cdx.component(ref=ref, type="library" if item.kind == "plugin" else "data", name=item.name,
                             hashes=hashes if item.kind == "marketplace" else [], external=external, properties=properties)
    return cdx.component(ref=ref, type="file", name=item.path, hashes=hashes, properties=properties)  # a configuration document


def _server(report: Report, item, ref: str, probes: dict) -> dict:
    facts = report.details.get(item.path, {})
    properties = _common(item)
    if "transport" in facts:
        properties.append(cdx.prop("transport", facts["transport"]))
    if "command_identity" in facts:
        properties.append(cdx.prop("command", facts["command_identity"]))
    elif "command_reason" in facts:
        properties.append(cdx.prop("command_reason", facts["command_reason"]))
    probe = probes.get(item.path)
    authenticated = None
    if probe is not None and probe.result is not None:
        authenticated = AUTHENTICATED.get(probe.result.auth_mode)
        properties += [cdx.prop("auth_mode", probe.result.auth_mode),
                       cdx.prop("migration_status", probe.result.migration_status)]
        properties += [cdx.prop("tool", name) for name in probe.tools]
    endpoints = [facts["endpoint"]] if "endpoint" in facts else []
    return cdx.service(ref=ref, name=item.name, endpoints=endpoints, authenticated=authenticated, properties=properties)


def _agent(agent, ref: str) -> dict:
    remote = agent.item.startswith("a2a-agent:")
    listed = agent.item[len("a2a-agent:" if remote else "a2a-card:"):]
    url = cdx.reduce_url(listed) if remote else None
    name = url or listed
    result = agent.result
    properties = [cdx.prop("kind", "a2a-agent"), cdx.prop("source", agent.source), cdx.prop("status", agent.status)]
    if result is not None:
        properties.append(cdx.prop("card_format", result.card_format))
        properties += [cdx.prop("protocol_version", version) for version in result.protocol_versions]
        properties += [cdx.prop("migration_status", result.migration_status),
                       cdx.prop("signature_status", result.signature_status)]
    return cdx.service(ref=ref, name=name, endpoints=[url] if url else [], properties=properties)


def _member(location) -> list[dict]:
    """1.33.0 (skill recall spec 10.5, review r1 C53): a finding inside a container carries `member` (and `member_line` when
    known) as properties of their own, after `location`; every other finding has neither, so its vulnerability is as in 1.32.0."""
    if location.member is None:
        return []
    line = [cdx.prop("member_line", location.member_line)] if location.member_line is not None else []
    return [cdx.prop("member", location.member), *line]


def _vulnerability(report: Report, finding: ReportFinding, ref: str, target: str | None) -> dict:
    f = finding.finding
    rule = report.rules.get(f.rule_id)
    public = rule is not None and not f.rule_id.startswith("SW-ORG-")
    status = "accepted" if finding.suppressed else "open"
    # 1.32.0 (reviewed lines spec 2026-12-07 D12): a review acceptance is a false positive with no response
    state, response = cdx.ANALYSIS["reviewed" if finding.accepted_by_review else status]
    location = (f"{f.location.path}:{f.location.line}" if f.location.line else f.location.path) + member_text(f.location)
    properties = [cdx.prop("location", location), *_member(f.location), cdx.prop("origin", "rule"), cdx.prop("status", status)]
    if finding.preset_from is not None:  # 1.18.0: the severity without the preset
        properties.append(cdx.prop("preset_from", finding.preset_from))
    baseline = finding.baseline or {}
    if finding.suppressed and baseline.get("expires"):
        properties.append(cdx.prop("expires", baseline["expires"]))
    if finding.accepted_by_review:
        properties += [cdx.prop("reviewed", f.reviewed.id),
                       cdx.prop("reviewed_url", reviewed_view.link("cyclonedx", f.reviewed.id))]
        detail = f.reviewed.note
    else:
        detail = baseline.get("reason") if finding.suppressed else None
    # 1.21.0 (P6-15 O-12, spec 6.9): the page's own address, the id in lower case (up to 1.20.0 the upper-case id answered
    # Page not found), and the rule's fix sentence as the vulnerability's `recommendation`
    return cdx.vulnerability(ref=ref, title=f.title, severity=f.severity, affects=[target] if target else [], state=state,
                             response=response, rule_id=f.rule_id, url=RULE_URL.format(f.rule_id.lower()) if public else None,
                             detail=detail, properties=properties, recommendation=rule_fix(rule) if public else None)


def _package_ref(advisory) -> str:
    """The `bom-ref` of the package a SW-DEP finding names: its package URL, ending `@*` when no version is known (spec 8.4)."""
    purl = cdx.package_url(advisory.ecosystem, advisory.package, advisory.version)
    return purl if advisory.version is not None else f"{purl}@*"


def _advisory_vulnerability(report: Report, finding: ReportFinding, ref: str, package: str) -> dict:
    """1.31.0 (spec 8.4): a SW-DEP finding, written by `cyclonedx.advisory_vulnerability`, affecting its package component."""
    f = finding.finding
    status = "accepted" if finding.suppressed else "open"
    state, response = cdx.ANALYSIS[status]
    location = (f"{f.location.path}:{f.location.line}" if f.location.line else f.location.path) + member_text(f.location)
    properties = [cdx.prop("rule_id", f.rule_id), cdx.prop("location", location), *_member(f.location),
                  cdx.prop("origin", "rule"), cdx.prop("status", status)]
    if finding.preset_from is not None:
        properties.append(cdx.prop("preset_from", finding.preset_from))
    baseline = finding.baseline or {}
    if finding.suppressed and baseline.get("expires"):
        properties.append(cdx.prop("expires", baseline["expires"]))
    return cdx.advisory_vulnerability(ref=ref, advisory=f.advisory.to_dict(), severity=f.severity, title=f.title,
                                      affects=[package], state=state, response=response,
                                      detail=baseline.get("reason") if finding.suppressed else None,
                                      fix=rule_fix(report.rules.get(f.rule_id)), properties=properties)


def build(report: Report) -> dict:
    refs: dict[str, str] = {}
    components: list[dict] = []
    services: list[dict] = []
    probes = {probe.item: probe for probe in report.probes}
    for item in report.items:
        ref = f"{_PREFIX[item.kind]}:{item.path}"
        refs[item.path] = ref
        if item.kind == "mcp-server":
            services.append(_server(report, item, ref, probes))
        else:
            components.append(_component(report, item, ref))
    numbered: dict[str, int] = {}
    for agent in report.agents:  # two addresses can read alike once masked: the later ones get a number, as findings do
        base = _agent_ref(agent.item)
        numbered[base] = numbered.get(base, 0) + 1
        refs[agent.item] = base if numbered[base] == 1 else f"{base}:{numbered[base]}"
        services.append(_agent(agent, refs[agent.item]))
    dependencies: dict[str, list[str]] = {}
    for item in report.items:
        facts = report.details.get(item.path, {})
        owner = facts.get("marketplace_item") if item.kind == "plugin" else facts.get("document")
        if item.kind in ("plugin", "mcp-server") and owner in refs:
            dependencies.setdefault(refs[owner], []).append(refs[item.path])
        if item.kind == "skill" and item.plugin is not None:
            for plugin in report.items:
                if plugin.kind == "plugin" and plugin.name == item.plugin and set(plugin.clients) >= set(item.clients):
                    dependencies.setdefault(refs[plugin.path], []).append(refs[item.path])
    vulnerabilities: list[dict] = []
    seen: dict[str, int] = {}
    packages: dict[str, dict] = {}  # 1.31.0 (spec 8.4): one component per package a SW-DEP finding names
    for finding in report.findings:
        base = f"finding:{finding.finding.fingerprint}"
        seen[base] = seen.get(base, 0) + 1
        ref = base if seen[base] == 1 else f"{base}:{seen[base]}"
        advisory = finding.finding.advisory
        if advisory is None:
            vulnerabilities.append(_vulnerability(report, finding, ref, refs.get(finding.item)))
            continue
        package = _package_ref(advisory)
        packages.setdefault(package, cdx.component(
            ref=package, type="library", name=advisory.package, version=advisory.version,
            purl=cdx.package_url(advisory.ecosystem, advisory.package, advisory.version)))
        owner = refs.get(finding.item)
        if owner is not None:
            dependencies.setdefault(owner, []).append(package)
        vulnerabilities.append(_advisory_vulnerability(report, finding, ref, package))
    components.extend(packages[ref] for ref in sorted(packages))
    if report.user is not None:
        subject = cdx.component(ref=None, type="device", name="workstation")
        mode = report.user
    else:
        subject = cdx.component(ref=None, type="application", name=report.root_name or ".")
        mode = "repository"
    properties = [cdx.prop("mode", mode), cdx.prop("rules_version", report.rules_version),
                  cdx.prop("as_of", report.as_of), cdx.prop("exit_code", report.exit_code()),
                  cdx.prop("complete", not report.errors), cdx.prop("errors", len(report.errors))]
    if report.preset is not None:  # 1.18.0: absent otherwise, so a scan without a preset writes the document of 1.17.0
        properties += [cdx.prop("preset", report.preset["name"]), cdx.prop("preset_source", report.preset["source"]),
                       cdx.prop("preset_changed", report.preset["changed"]), cdx.prop("preset_off", report.preset["off"])]
    properties += [cdx.prop(notice.code, notice.message) for notice in shown_everywhere(report)]  # absent without one
    for entry in report.clients or ():
        properties.append(cdx.prop(f"client:{entry['client']}", "found" if entry["found"] else "not_found"))
    return cdx.document(subject=subject, tool_version=report.scanner_version, tool_url=HOME_URL,
                        timestamp=f"{report.as_of}T00:00:00Z", components=components, services=services,
                        vulnerabilities=vulnerabilities,
                        dependencies=[cdx.dependency(ref, sorted(set(depends))) for ref, depends in sorted(dependencies.items())],
                        properties=properties)


def render(report: Report) -> str:
    """`ensure_ascii` writes every non-ASCII character as `\\uXXXX`, as the JSON report does, so a bidirectional or invisible
    character from a scanned file is inert wherever the document is shown."""
    return json.dumps(build(report), indent=2, ensure_ascii=True) + "\n"
