"""SARIF 2.1.0 (spec 6.9): one run, every rule of the set, one result per finding with the engine's fingerprint;
accepted findings carry an external suppression. No timestamps, and an invocation only after a failed workstation upload
(phase 3 batch 2c spec 11.2, F1), a time limit or a notice every output shows (`notices.shown_everywhere`), with no time of the
run in it."""
from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import quote

from spellwarden_scan import Rule, analyzer, lint
from spellwarden_scan.text import replace_lone_surrogates, utf8

from spellwarden_cli import escape, instruction_files
from spellwarden_cli.output import reviewed as reviewed_view
from spellwarden_cli.output.notices import shown_everywhere
from spellwarden_cli.output.text import analysis_kind
from spellwarden_cli.output.upload import upload_path
from spellwarden_cli.report import Notice, Report, ReportFinding, fail_severity, rule_fix, rule_url

SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
INFORMATION_URI = "https://github.com/spellwarden-ai/spellwarden"
HELP_URI = "https://github.com/spellwarden-ai/spellwarden/blob/main/docs/rules.md#the-rules"
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_WORD = re.compile(r"[A-Za-z0-9]+")
# Phase 3 batch 2c spec 11.2 (F1): a report holding one of these errors names every error of the run in the invocation.
UPLOAD_ERRORS = ("workstation_upload_failed", "workstation_upload_too_large")
# 1.24.0 (speed and deadline spec 11.3): the error of a scan that reached `--time-limit` is named in the invocation as well;
# 1.46.0: so is that of a submodule or a nested repository with agent content the scan did not read
INVOCATION_ERRORS = (*UPLOAD_ERRORS, "time_limit", "nested_repository_unread")


def _uri(report: Report, path: str) -> str:
    """The `artifactLocation.uri` of a path: percent-encoded UTF-8, a lone surrogate as U+FFFD (1.18.0), so no path can make
    the encoding raise."""
    return quote(replace_lone_surrogates(upload_path(report, path)), safe="/")


def _name(rule: Rule) -> str:
    """SARIF's `name` is an identifier: the title in PascalCase (`RemoteScriptPipedToAShell`)."""
    return "".join(word[:1].upper() + word[1:] for word in _WORD.findall(rule.title))


def _rule(rule: Rule) -> dict:
    entry = {
        "id": rule.id,
        "name": _name(rule),
        "shortDescription": {"text": rule.title},
        "helpUri": HELP_URI,
        "defaultConfiguration": {"level": LEVEL[rule.severity_default]},
        "properties": {"tags": ["security", *rule.owasp_agentic, *rule.owasp_mcp, *rule.nist, *rule.atlas, *rule.owasp_ast],
                       "security-severity": SECURITY_SEVERITY[rule.severity_default]},
    }
    sentence, url = rule_fix(rule), rule_url(rule)
    if sentence is not None and url is not None:  # 1.21.0 (P6-15 spec 6.8): what a code scanning alert shows as its help
        entry["help"] = {"text": sentence, "markdown": f"{escape.markdown(sentence)}\n\n[How to fix {rule.id}]({url})"}
        entry["helpUri"] = url
    return entry


def _result(report: Report, item: ReportFinding, index: dict[str, int], instructions: dict[str, dict],
            clients_of: dict[str, list[str]] | None = None) -> dict:
    finding = item.finding
    text = f"{finding.title}: {finding.evidence}" if finding.evidence else finding.title
    advisory = finding.advisory
    if advisory is not None:  # 1.31.0 (spec 8.4): the message names the record and the fixed version
        fixed = f"fixed in {advisory.fixed}" if advisory.fixed else "no fixed version is known"
        text = f"{finding.title}: {advisory.id} ({advisory.package} {advisory.version or 'any version'}, {fixed})"
    physical: dict = {"artifactLocation": {"uri": _uri(report, finding.location.path)}}
    if finding.location.line:
        physical["region"] = {"startLine": finding.location.line}
    location: dict = {"physicalLocation": physical}
    rule = report.rules.get(finding.rule_id)
    # a finding of a probed MCP server and one of a remote A2A agent name the resource they are about (O4 spec 6.10)
    if rule is not None and (rule.area == "mcp" or (rule.area == "a2a" and item.item.startswith("a2a-agent:"))):
        location["logicalLocations"] = [{"fullyQualifiedName": escape.message(item.item), "kind": "resource"}]
    result: dict = {
        "ruleId": finding.rule_id,
        "level": LEVEL[fail_severity(finding)],  # 1.29.1 (owner decision 1): a lowered finding at the level it fails at
        "message": {"text": escape.message(text)},
        "locations": [location],
        "partialFingerprints": {"spellwarden/v1": finding.fingerprint},
    }
    if finding.rule_id in index:
        result["ruleIndex"] = index[finding.rule_id]
    if finding.location.member is not None:  # 1.33.0 (skill recall spec 10.5): a finding inside a container
        result["properties"] = {"member": escape.message(finding.location.member),
                                **({"member_line": finding.location.member_line} if finding.location.member_line else {})}
    if item.item in instructions:  # a finding of an instruction file says which format it is and when the agent applies it
        result.setdefault("properties", {})["instructions"] = instructions[item.item]
    if clients_of is not None:  # `scan --user` (phase 3 batch 2a spec 11.3): the clients whose configuration holds the item
        result.setdefault("properties", {})["clients"] = clients_of.get(item.item, [])
    if item.preset_from is not None:  # 1.18.0: the severity without the preset
        result.setdefault("properties", {})["preset_from"] = item.preset_from
    if finding.lowered_from is not None:  # 1.29.1 (item a): the severity before the teaching or negated context lowered it
        result.setdefault("properties", {})["lowered_from"] = finding.lowered_from
    if item.in_tests:  # 1.28.0 (spec 5.6): presentation only; level, fingerprints and suppressions are unchanged
        result.setdefault("properties", {})["in_tests"] = True
    if item.opinion is not None:  # 2.0.0: a note beside the finding; level and suppressions are unchanged
        said = item.opinion
        result.setdefault("properties", {})["second_opinion"] = {
            "opinion": said["opinion"], "reason": escape.message(said["reason"]),
            "quote": {name: escape.message(held) if isinstance(held, str) else held for name, held in said["quote"].items()}}
    if finding.fix_lines is not None:  # 1.21.0 (P6-15 spec 6.8): the setting lines, text to copy; never a SARIF `fixes` object
        result.setdefault("properties", {})["fix_lines"] = finding.fix_lines.to_dict()
    if finding.advisory is not None:  # 1.31.0 (spec 8.4)
        result.setdefault("properties", {}).update({"advisory_id": finding.advisory.id, "fixed": finding.advisory.fixed})
    if item.accepted_by_review:  # 1.32.0 (spec 2026-12-07 section 5.5): the entry as a property, the review as the justification
        result.setdefault("properties", {})["reviewed"] = finding.reviewed.id
        result["suppressions"] = [{"kind": "external", "justification": escape.message(reviewed_view.sentence(item))}]
    elif item.suppressed:
        reason = (item.baseline or {}).get("reason", "")
        result["suppressions"] = [{"kind": "external", "justification": escape.message(reason)}]
    return result


def _invocation(report: Report, said: list[Notice]) -> dict:
    """One tool execution notification per error, its code as the descriptor id (the run did not complete), and one of level
    `note` per notice that every output shows."""
    return {"executionSuccessful": not report.errors,
            "toolExecutionNotifications": [{"descriptor": {"id": entry.code}, "level": level,
                                            "message": {"text": escape.message(entry.message)}}
                                           for level, entries in (("error", report.errors), ("note", said)) for entry in entries]}


LINT_HELP_URI = ("https://spellwarden.ai/docs/activation-checks?utm_source=scanner&utm_medium=cli"
                 "&utm_campaign=description-lint")


def _lint_rule(note_id: str) -> dict:
    """The descriptor of a description lint check (Phase 4 batch B spec 11.4): level `note`, no security severity."""
    title = lint.TITLES[note_id]
    return {"id": note_id, "name": "".join(word[:1].upper() + word[1:] for word in _WORD.findall(title)),
            "shortDescription": {"text": title}, "helpUri": LINT_HELP_URI, "defaultConfiguration": {"level": "note"},
            "properties": {"tags": ["description-lint"]}}


def _lint_results(report: Report, first_index: int) -> list[dict]:
    """One SARIF result of level `note` per lint note, on the skill's skill file as written (r0:F2), with a fingerprint of the
    check, the skill and the other skill. Never a finding: no `security-severity`."""
    results = []
    for entry in report.lint or ():
        skill_file = entry.skill_file_path()
        for note in entry.notes:
            digest = hashlib.sha256(utf8(f"{note.id}\n{entry.skill}\n{note.other_path or ''}")).hexdigest()
            results.append({
                "ruleId": note.id, "ruleIndex": first_index + lint.LINT_IDS.index(note.id), "level": "note",
                "message": {"text": escape.message(note.message)},
                "locations": [{"physicalLocation": {"artifactLocation": {
                    "uri": _uri(report, skill_file)}}}],
                "partialFingerprints": {"spellwarden/v1": digest},
                "properties": {"description_lint": True},
            })
    return results


ANALYZER_HELP_URI = ("https://spellwarden.ai/docs/model-assisted-analyzer?utm_source=scanner&utm_medium=cli"
                     "&utm_campaign=analyzer")


def analyzer_rule_id(category: str) -> str:
    """The SARIF rule id of an analyzer category (spec 11.3): `SW-ANALYZER-` and the category in capitals, hyphenated."""
    return "SW-ANALYZER-" + category.upper().replace("_", "-")


def _analyzer_rule(category: str) -> dict:
    title = f"Model-assisted: {category.replace('_', ' ')} (advisory)"
    return {"id": analyzer_rule_id(category), "name": "".join(word[:1].upper() + word[1:] for word in _WORD.findall(title)),
            "shortDescription": {"text": title}, "helpUri": ANALYZER_HELP_URI, "defaultConfiguration": {"level": "note"},
            "properties": {"tags": ["model-assisted"], "model_assisted": True}}


def _analysis_results(report: Report, first_index: int) -> list[dict]:
    """One result of level `note` per category with the verdict `issue`, with `properties.model_assisted: true` (owner
    decision idea:Q4: advisory in every output), at its first span or, without one, the skill file as written (`skill_file`,
    r0:F2); span paths are already as written. An item that is no skill (1.37.0) names its kind and item in the message and the
    properties; its spans are repository paths, except a server's, whose texts are no file: its result stands at the
    configuration line that names the server, and the message names the entry of the server the span quotes."""
    results = []
    for entry in report.analysis or ():
        if entry["status"] != "analyzed" and not entry["categories"]:  # 2.0.0: a skill read in part holds what the model said
            continue
        if "kind" in entry:
            results.extend(_item_results(report, entry, first_index))
            continue
        base = "" if entry["skill"] == "." else f"{entry['skill']}/"
        skill_file = entry.get("skill_file") or f"{base}SKILL.md"
        for category in entry["categories"]:
            if category["verdict"] != "issue":
                continue
            spans = category["spans"]
            where = base + spans[0]["path"] if spans else skill_file
            physical: dict = {"artifactLocation": {"uri": _uri(report, where)}}
            if spans:
                physical["region"] = {"startLine": spans[0]["line"]}
            digest = hashlib.sha256(utf8(f"{category['id']}\n{entry['skill']}")).hexdigest()
            how, form = f"{category['confidence']} confidence", {}
            if entry.get("form") == analyzer.SHORT_FORM:  # it asks the model for no confidence, so the message names none
                how = f"short form {entry['analyzer_version']}"
                form = {"form": entry["form"], "variant": escape.message(str(entry.get("variant")))}
            results.append({
                "ruleId": analyzer_rule_id(category["id"]),
                "ruleIndex": first_index + analyzer.CATEGORIES.index(category["id"]), "level": "note",
                "message": {"text": escape.message(f"Model-assisted, advisory ({entry['model']}, {how}): "
                                                   f"{category['summary']}")},
                "locations": [{"physicalLocation": physical}],
                "partialFingerprints": {"spellwarden/v1": digest},
                "properties": {"model_assisted": True, "confidence": category["confidence"], "model": entry["model"],
                               "measured": entry["measured"], "rules_found": category["rules_found"], **form},
            })
    return results


def _confidence(category: dict) -> str:
    lowered = f", lowered from {category['lowered_from']}" if "lowered_from" in category else ""
    return f"{category['confidence']} confidence{lowered}"


def _item_results(report: Report, entry: dict, first_index: int) -> list[dict]:
    """P6-7: `_analysis_results` for an analysed item that is no skill."""
    results = []
    for category in entry["categories"]:
        if category["verdict"] != "issue":
            continue
        place, quoted = entry["location"], ""
        if category["spans"]:
            first = category["spans"][0]
            if entry["kind"] == "mcp-server":
                quoted = f" (in {first['path']})"
            else:
                place = first
        physical: dict = {"artifactLocation": {"uri": _uri(report, place["path"])}}
        if place["line"] is not None:
            physical["region"] = {"startLine": place["line"]}
        digest = hashlib.sha256(utf8(f"{category['id']}\n{entry['kind']}\n{entry['item']}")).hexdigest()
        results.append({
            "ruleId": analyzer_rule_id(category["id"]),
            "ruleIndex": first_index + analyzer.CATEGORIES.index(category["id"]), "level": "note",
            "message": {"text": escape.message(
                f"Model-assisted, advisory ({entry['model']}, {_confidence(category)}), {entry['item']}"
                f"{analysis_kind(entry)}: {category['summary']}{quoted}")},
            "locations": [{"physicalLocation": physical}],
            "partialFingerprints": {"spellwarden/v1": digest},
            "properties": {"model_assisted": True, "confidence": category["confidence"], "model": entry["model"],
                           "measured": entry.get("measured", False), "rules_found": category["rules_found"],
                           "kind": entry["kind"], "item": escape.message(entry["item"]),
                           **({"lowered_from": category["lowered_from"]} if "lowered_from" in category else {})},
        })
    return results


def render(report: Report) -> str:
    # 1.37.0: the rule of the advisory check is described in a file that holds one of its findings, so a file without one is
    # unchanged
    matched = any(row.finding.rule_id.startswith("SW-ADV-") for row in report.findings)
    rules = [rule for rule in report.rules if matched or rule.area != "advisory"]
    index = {rule.id: position for position, rule in enumerate(rules)}
    scopes = instruction_files.scopes(report.items)
    instructions = {entry.path: {"format": entry.format, "scope": escape.message(scopes[entry.path])}
                    for entry in report.items if entry.kind == "instructions"}
    clients_of = {entry.path: list(entry.clients) for entry in report.items} if report.clients is not None else None
    document = {
        "$schema": SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Spellwarden", "semanticVersion": report.scanner_version,
                                "informationUri": INFORMATION_URI, "rules": [_rule(rule) for rule in rules]}},
            "results": [_result(report, item, index, instructions, clients_of) for item in report.findings],
        }],
    }
    run = document["runs"][0]
    if report.preset is not None:  # 1.18.0: absent otherwise, so a scan without a preset writes the SARIF file of 1.17.0
        run["properties"] = {"preset": dict(report.preset)}
    if report.verdicts is not None:  # 2.0.0
        run.setdefault("properties", {})["skill_verdicts"] = [
            {**entry, "skill": escape.message(entry["skill"])} for entry in report.verdicts]
    if any(entry.notes for entry in report.lint or ()):  # absent otherwise, so a report without notes is unchanged
        run["tool"]["driver"]["rules"].extend(_lint_rule(note_id) for note_id in lint.LINT_IDS)
        run["results"].extend(_lint_results(report, len(rules)))
    if report.analysis is not None:  # under --analyze only
        first = len(run["tool"]["driver"]["rules"])
        run["tool"]["driver"]["rules"].extend(_analyzer_rule(category) for category in analyzer.CATEGORIES)
        run["results"].extend(_analysis_results(report, first))
    said = shown_everywhere(report)
    if said or any(error.code in INVOCATION_ERRORS for error in report.errors):  # absent otherwise: the file is unchanged
        document["runs"][0]["invocations"] = [_invocation(report, said)]
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
