"""The terminal report (spec 6.9): one block per item with findings, then (1.28.0) the same blocks for the findings in tests and
fixtures under their own heading, then the lock changes, the probes, the notices, the errors and a summary line. Every
string from the scanned revision is escaped with `escape.terminal`, and no line can be read as a CI workflow
command (`escape.log_lines`)."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection

from spellwarden_scan import analyzer
from spellwarden_scan.capabilities import in_words as _in_words

from spellwarden_cli import can_do, clients, instruction_files, presets, skill_verdicts
from spellwarden_cli.escape import log_lines, terminal
from spellwarden_cli.output import agents as agent_view
from spellwarden_cli.output import report_link as report_forms
from spellwarden_cli.output import reviewed as reviewed_view
from spellwarden_cli.output.dependencies import advisory_url, advisory_words, inspected_line, lookup_line
from spellwarden_cli.output.fixes import ORG_LINE, rule_fixes
from spellwarden_cli.report import (
    FREE_MODE_NOTICES,
    ProbeReport,
    Report,
    ReportFinding,
    by_opinion,
    left_out,
    level_words,
    lowered_note,
    member_text,
    opinion_line,
    split_in_tests,
)


def in_part(probe: ProbeReport) -> str:
    """What a report adds to the result of an MCP server that was judged only in part; nothing for any other."""
    return ", judged in part" if probe.result is not None and probe.result.not_judged is not None else ""


def passed(report: Report) -> str:
    """The verdict at exit code 0, for the text, Markdown and HTML reports: a server judged only in part fails no scan, so the
    verdict says how many there were."""
    count = sum(1 for probe in report.probes if in_part(probe))
    return f"passed, with {_plural(count, 'MCP server')} judged only in part" if count else "passed"


def _summary(report: Report) -> str:
    counts = {severity: 0 for severity in ("critical", "high", "medium", "low")}
    for rf in report.unsuppressed():
        counts[rf.finding.severity] += 1
    accepted = len(report.findings) - len(report.unsuppressed())
    in_tests = sum(1 for rf in report.unsuppressed() if rf.in_tests)  # 1.28.0 (spec 5.2): M, the marked open findings
    code = report.exit_code()
    if code == 1:
        verdict = f"failed at {level_words(report.fail_on)}"
    elif code == 3:
        verdict = f"lock file {report.lock.status}"
    elif code == 2:
        verdict = "incomplete: see the errors above"
    else:
        verdict = passed(report)
    marked = f", {in_tests} in tests and fixtures" if in_tests else ""
    reviewed_count = len(reviewed_view.rows(report))  # 1.32.0 (spec 2026-12-07 section 5.5): K of the accepted ones
    reviewed_words = f" ({_plural(reviewed_count, 'reviewed line')})" if reviewed_count else ""
    return (f"{sum(counts.values())} findings ({counts['critical']} critical, {counts['high']} high, "
            f"{counts['medium']} medium, {counts['low']} low), {accepted} accepted{reviewed_words}{marked}; {verdict}")


_DOCUMENT_KINDS = ("mcp-config", "settings", "hooks", "plugin-manifest")
_COUNTED = (("mcp-server", "server"), ("skill", "skill"), ("plugin", "plugin"), ("marketplace", "marketplace"))


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def client_summary(report: Report, client: str) -> str:
    """Phase 3 batch 2a spec 11.3: what a client of a `--user` report has, in words (`4 servers, 12 skills, 2 plugins, 1
    marketplace, 3 hooks, 2 instruction files`); counts of zero are left out."""
    mine = [item for item in report.items if client in item.clients]
    counts = Counter(item.kind for item in mine)
    hooks = sum(report.details.get(item.path, {}).get("hooks", 0) for item in mine if item.kind in _DOCUMENT_KINDS)
    parts = [_plural(counts[kind], word) for kind, word in _COUNTED if counts[kind]]
    parts += [_plural(hooks, "hook")] if hooks else []
    parts += [_plural(counts["instructions"], "instruction file")] if counts["instructions"] else []
    return ", ".join(parts) if parts else "found, nothing to list"


def client_lines(report: Report) -> list[str]:
    """One line per client of a `--user` report: its name and `client_summary`, or `not found`. Nothing for a repository."""
    if report.clients is None:
        return []
    return [f"{clients.CLIENT_NAMES[entry['client']]}: "
            f"{client_summary(report, entry['client']) if entry['found'] else 'not found'}" for entry in report.clients]


def _inventory_lines(report: Report) -> list[str]:
    """`--inventory`: every item under the first client that reaches it, a server with its transport and its reduced endpoint
    or command identity (never an argument or an environment value)."""
    lines: list[str] = []
    for entry in report.clients or ():
        mine = [item for item in report.items if item.clients and item.clients[0] == entry["client"]]
        if not mine:
            continue
        lines.append(f"{clients.CLIENT_NAMES[entry['client']]}:")
        for item in mine:
            facts = report.details.get(item.path, {})
            extra = [facts[key] for key in ("transport", "endpoint", "command_identity", "command_reason") if facts.get(key)]
            others = item.clients[1:]
            if others:
                extra.append("also " + ", ".join(clients.CLIENT_NAMES[name] for name in others))
            suffix = f" ({terminal(', '.join(extra))})" if extra else ""
            lines.append(f"  {item.kind} {terminal(item.path)}{suffix}")
    return lines


_UNAVAILABLE = re.compile(r"Connected mode was not available \(([a-z_]+)\)")


def _gate(block: dict) -> str:
    policy = block.get("policy") or {}
    gate = policy.get("gate") or {}
    if policy.get("registry_name") is None:
        return "not in plan"
    if not gate.get("enabled", True):
        return "off"
    applied = (block.get("registry") or {}).get("scope_applied") or gate.get("scope") or "changed"
    return f"on, scope {applied}"


def connected_lines(report: Report) -> list[str]:
    """O3 spec 6.10, a pure function of the report's `connected` block and notices (P28). In connected mode: the
    `Connected to` line, `Results:` once uploaded and the line for rules that need a newer scanner; after a fallback
    to free mode: the one line saying so. Free mode: nothing."""
    block = report.connected
    if block is None:
        for notice in report.notices:
            found = _UNAVAILABLE.search(notice.message) if notice.code in FREE_MODE_NOTICES else None
            if found is not None:
                return [f"Connected mode unavailable ({found.group(1)}): baseline rules only, nothing uploaded."]
        return []
    policy = block.get("policy") or {}
    run = block.get("run") or {}
    chosen = "the organisation" if policy.get("chosen_by") == "organisation" else "this repository"
    name, version = terminal(str(policy.get("pack_name") or policy.get("pack_id"))), terminal(str(policy.get("version")))
    source = "organisation rules" if policy.get("source") == "org_rules" else f"pack {name} {version}"
    lines = [f"Connected to {terminal(block['org']['name'])} as {terminal(str(run.get('identity') or 'an unnamed repository'))} "
             f"({block['credential']}): {len(policy.get('org_rule_ids') or [])} organisation rules ({source}, chosen by "
             f"{chosen}), registry gate {_gate(block)}"]
    upload = block.get("upload") or {}
    if upload.get("status") == "uploaded" and isinstance(upload.get("url"), str):
        lines.append(f"Results: {terminal(upload['url'])}")
    rules, sections = left_out(policy.get("skipped") or [])
    if rules:
        ids = ", ".join(terminal(str(entry["id"])) for entry in rules)
        lines.append(f"{len(rules)} organisation rules need a newer scanner and were not applied: {ids}")
    if sections:
        ids = ", ".join(terminal(str(entry["id"])) for entry in sections)
        lines.append(f"{len(sections)} section{'s' if len(sections) > 1 else ''} of the organisation's pack "
                     f"{'were' if len(sections) > 1 else 'was'} not applied: {ids}")
    return lines


def verdict_lines(report: Report) -> list[str]:
    """2.0.0: the verdict on each skill; those with a mild one are only counted."""
    if not report.verdicts:
        return []
    named = [f"  {terminal(entry['skill'])}: {skill_verdicts.words(entry)}" for entry in skill_verdicts.named(report.verdicts)]
    return [skill_verdicts.HEADING, *named, *(f"  {line}" for line in skill_verdicts.counted(report.verdicts)), ""]


def capability_lines(report: Report) -> list[str]:
    """2.0.0: what changed in what a skill can do since the lock file, then, when asked for, what each skill can do."""
    lines: list[str] = []
    if report.capability_changes:
        lines.append(can_do.change_heading(report.capability_changes))
        for change in report.capability_changes:
            lines.append(f"  {terminal(change['skill'])}{' (new skill)' if change['new_skill'] else ''}")
            if change["added"]:
                lines.append(f"    new: {terminal(_in_words(can_do.pairs(change['added'])))}")
            if change["removed"]:
                lines.append(f"    gone: {terminal(_in_words(can_do.pairs(change['removed'])))}")
            lines.extend(f"    not known: {terminal(text)}" for text in change["uncertain"])
        if other := can_do.other_reader(report.capability_changes):
            lines.append(f"  {terminal(other)}")
        lines.append("")
    if report.capabilities:
        lines.append(can_do.HEADING)
        for summary in report.capabilities:
            lines.append(f"  {terminal(summary['skill'])}")
            for verb, listed in can_do.grouped(summary):
                lines.append(f"    {verb}: " + ", ".join(f"{terminal(item['name'])} ({terminal(item['path'])}:{item['line']})"
                                                         for item in listed))
            lines.extend(f"    {terminal(text)}" for text in (*can_do.not_known(summary), *summary["notes"]))
            if not (summary["items"] or summary["unresolved"] or summary["unread"]):
                lines.append("    nothing the scanner follows: no program, host, file outside the skill, variable, package "
                             "or tool")
        lines.append("")
    return lines


def lint_lines(report: Report) -> list[str]:
    """Phase 4 batch B spec 11.4: the description lint's notes, one line each under the skill they concern, then a blank line;
    nothing when no skill has a note. Informational: the summary line and the exit code never count them."""
    entries = [entry for entry in report.lint or () if entry.notes or entry.left_out]
    if not entries:
        return []
    lines = ["Description lint (informational, never changes the exit code)"]
    for entry in entries:
        lines.append(f"  {terminal(entry.skill)}")
        for note in entry.notes:
            other = f" (with {terminal(note.other_path)})" if note.other_path is not None else ""
            lines.append(f"    {note.id}{other} {terminal(note.message)}")
        if entry.left_out:
            lines.append(f"    {entry.left_out} more notes were not kept")
    return [*lines, ""]


_NOT_DONE = {"no_verdict": "no verdict", "incomplete": "not analysed", "not_analyzed": "not analysed"}


def not_done_why(entry: dict) -> str:
    """Why an analysis has no verdict: its reason or its limit's code; for an endpoint failure also the endpoint's code, status
    and its message, already masked and bounded (r0:F6). Plain text: each writer escapes it as third-party text."""
    why = entry.get("reason") or (entry.get("limit") or {}).get("code") or ""
    failure = entry.get("endpoint")
    if failure:
        why += f": {failure['code']}"
        if failure.get("status") is not None:
            why += f", status {failure['status']}"
        if failure.get("message"):
            why += f": {failure['message']}"
    return why


def read_in_part(entry: dict) -> bool:
    """2.0.0: whether the model judged a part of the skill: the entry is `incomplete` and holds what the model said, which in the
    short form can be a judgement of the whole without a category."""
    return entry["status"] == "incomplete" and bool(entry["categories"] or entry.get("overall"))


def files_not_sent(entry: dict) -> list[str]:
    """2.0.0: the sentence that names the files of a skill the model did not read whole. Plain text: each writer escapes it."""
    files = entry.get("files_not_sent") or ()
    if not files:
        return []
    named = "; ".join(f"{one['path']} ({one['reason']})" for one in files[:UNSEEN_MAX])
    more = max(len(files) - UNSEEN_MAX, 0) + entry["files_not_sent_left_out"]
    return [f"files the model did not read, or not in full: {named}" + (f"; and {more} more" if more else "")]


def overall_words(entry: dict) -> str:
    """2.0.0: the model's judgement of a skill as a whole, with its confidence, or "" where the entry holds none. The short form
    asks the model for no confidence, so none is written."""
    said = entry.get("overall")
    if not said:
        return ""
    return f"as a whole {said['verdict']}" + ("" if _short_form(entry) else f" ({said['confidence']} confidence)")


def _short_form(entry: dict) -> bool:
    return entry.get("form") == analyzer.SHORT_FORM


def category_confidence(entry: dict, category: dict) -> str:
    """" (medium)" after the name of a category, or "" for a review in the short form, which asks for no confidence. A lowered
    one names the model's own word too."""
    return "" if _short_form(entry) else f" ({confidence_words(category)})"


def confidence_words(category: dict) -> str:
    """"medium", or "low, lowered from medium" (`analyzer.ABILITIES`)."""
    lowered = category.get("lowered_from")
    return category["confidence"] if lowered is None else f"{category['confidence']}, lowered from {lowered}"


def analysis_form(entry: dict) -> str:
    """" with the short form (short-1, purpose-places)" for a review in the short form, with its version and variant; "" for one
    in the normal form. Plain text: each writer escapes it."""
    return f" with the short form ({entry['analyzer_version']}, {entry.get('variant')})" if _short_form(entry) else ""


def analysis_given(entry: dict) -> list[str]:
    """What the model was given in a review in the short form, and which requests have no answer that counts; nothing for the
    normal form, and nothing without any answer, since the entry then says why. Plain text: each writer escapes it."""
    asked = entry.get("asked") or {}
    if not _short_form(entry) or not asked.get("answered"):
        return []
    lines, places, files, parts = (asked[name] for name in ("page_lines_left_out", "places", "files_not_shown", "parts"))
    requests = ("" if asked["parts_given"] == parts else f"{asked['parts_given']} of ") + _plural(parts, "request")
    page = "SKILL.md" + (f" but for its last {f'{lines} lines' if lines > 1 else 'line'}" if lines else "")
    shown = places - asked["places_left_out"] - asked["places_without_lines"]
    count = f"{shown} of {places}" if shown < places else f"{places}"
    around = f"the lines around {count} marked {'place' if places == 1 else 'places'}" if places else "no marked place"
    calls = "kept result, no call" if entry["cached"] else _plural(asked["calls"], "call")
    other = f"; it saw no line of the other {'file' if files == 1 else f'{files} files'}" if files else ""
    said = [f"short form: the model was given {page} and {around}, in {requests} ({calls}){other}"]
    if missing := parts - asked["answered"]:
        why = f" ({entry['reason']})" if entry.get("reason") else ""
        said.append(f"short form: {missing} of {parts} requests gave no answer that counts or were not sent, so their lines are "
                    f"not covered{why}")
    return said


def retried(entry: dict) -> str:
    """P5-2 review B5: ", asked once more after <reason>" for an analysis whose first reply broke the format, else ""; the
    reason is one of `analyzer.RETRY_REASONS` or `answer_cut`, never text of the reply."""
    reason = entry.get("retry_reason")
    return f", asked once more after {reason}" if reason else ""


# P6-7: how the reports name the kind of an `analysis` entry that is no skill, and what they say while its kind has no rate.
ANALYSIS_KINDS = {"instructions": "instruction file", "hooks": "hooks", "mcp-server": "MCP server"}
ANALYSIS_UNMEASURED = "unmeasured: the published rates are for skills only"
UNSEEN_MAX = 20  # the files named in one sentence of `analysis_not_read`


def analysis_name(entry: dict) -> str:
    """The name of an analysed item: the skill, or the item of another kind. Plain text: each writer escapes it."""
    return entry["item"] if "kind" in entry else entry["skill"]


def analysis_unrated(kinds: Collection[str]) -> str:
    """What a report says once over the items of `kinds`: which of them have no published rate, or that only skills have one;
    "" when each has one. A kind has a rate when `analyzer.MEASURED_BY_KIND` holds a model for it."""
    none = [kind for kind in analyzer.ITEM_KINDS if not analyzer.MEASURED_BY_KIND.get((kind, analyzer.NORMAL_FORM))]
    without = [kind for kind in none if kind in kinds]
    if without and len(none) == len(analyzer.ITEM_KINDS):
        return ANALYSIS_UNMEASURED
    names = ", ".join(analyzer.KIND_NAMES[kind] for kind in without)
    return f"unmeasured: no rates are published for {' and '.join(names.rsplit(', ', 1))}" if without else ""


def analysis_label(entry: dict) -> str:
    """Why an item that is no skill has no measured result though its kind has a rate (another model, another version), as
    `analyzer.measured_label` says it; else "". Plain text that holds the model's name: each writer escapes it."""
    if entry.get("measured") or analysis_unrated([entry["kind"]]):
        return ""
    return analyzer.measured_label(entry["model"], entry["kind"]) or ""


def analysis_kind(entry: dict) -> str:
    """P6-7: " (hooks)" after the name of an entry that is no skill, with why its result is not a measured one: " (hooks,
    unmeasured: ...)"; "" for a skill. Plain text that can hold the model's name: each writer escapes it."""
    if "kind" not in entry:
        return ""
    why = analysis_unrated([entry["kind"]]) or analysis_label(entry).removesuffix(".")
    return f" ({ANALYSIS_KINDS[entry['kind']]}{', ' if why else ''}{why})"


def analysis_not_read(entry: dict) -> list[str]:
    """P6-7: what an entry's model did not see, one sentence each, also after a full answer: the paths and scripts a hook
    names that were not sent (the first 20 here, all in the JSON report), the hooks that are no shell command, and what the probe
    read of a server in part or not at all. Plain text: each writer escapes it."""
    said = []
    if files := entry.get("scripts_not_read"):
        more = f" and {len(files) - UNSEEN_MAX} more" if len(files) > UNSEEN_MAX else ""
        said.append("the model did not see these paths and scripts the hooks name: " + ", ".join(files[:UNSEEN_MAX]) + more)
    if count := entry.get("hooks_not_read"):
        said.append(f"{count} {'hook of this file is' if count == 1 else 'hooks of this file are'} no shell command and "
                    f"{'was' if count == 1 else 'were'} not sent")
    if entry.get("read_in_part"):
        said.append("the probe read only a part of: " + ", ".join(entry["read_in_part"]))
    if entry.get("not_read"):
        who = "the scan did not read" if entry["kind"] == "hooks" else "the probe did not read, or masking hid a part of"
        said.append(f"{who}: " + ", ".join(entry["not_read"]))
    return said


def analysis_lines(report: Report) -> list[str]:
    """Phase 4 batch B spec 11.3: under `--analyze`, each skill's analysis: the categories with an issue (confidence,
    summary, quoted spans), the categories where the rules found an issue and the model did not, the count of the rest; or
    why there is no verdict. Since 1.37.0 the items of the other kinds too, each with its kind and what the model did not see.
    Advisory: the summary line and the exit code never count it. Nothing without `--analyze`."""
    if report.analysis is None:
        return []
    lines = ["Model-assisted analysis (advisory, its verdicts never change the exit code)"]
    for entry in report.analysis:
        cached = ", cached" if entry["cached"] else ""
        name = f"{terminal(analysis_name(entry))}{terminal(analysis_kind(entry))}"
        unseen = [f"    {terminal(said)}" for said in analysis_not_read(entry)]
        unseen += [f"    {terminal(said)}" for said in (*files_not_sent(entry), *analysis_given(entry))]
        form = terminal(analysis_form(entry))
        if entry["status"] != "analyzed" and not read_in_part(entry):
            lines.append(f"  {name}: {_NOT_DONE[entry['status']]} ({terminal(not_done_why(entry))}){form}"
                         f"{terminal(retried(entry))}")
            lines += unseen
            continue
        part = " in part" if read_in_part(entry) else ""
        lines.append(f"  {name}: analysed{part} by {terminal(entry['model'])}{form}{cached}{terminal(retried(entry))}")
        if entry.get("overall"):
            lines.append(f"    {terminal(overall_words(entry))}: {terminal(entry['overall']['summary'])}")
        quiet = 0
        for category in entry["categories"]:
            if category["verdict"] == "issue":
                lines.append(f"    issue {category['id']}{category_confidence(entry, category)}: {terminal(category['summary'])}")
                for span in category["spans"]:
                    lines.append(f"      {terminal(span['path'])}:{span['line']} {terminal(span['text'])}")
                if category["spans_left_out"]:
                    lines.append(f"      {category['spans_left_out']} more spans were not kept")
            elif category["rules_found"]:
                lines.append(f"    {category['id']}: rules found an issue; the model did not")
            else:
                quiet += 1
        if quiet:
            lines.append(f"    no issue found by the model in {quiet} {'category' if quiet == 1 else 'categories'} (advisory)")
        lines += unseen
    return [*lines, ""]


def how_to_fix_lines(report: Report) -> list[str]:
    """1.21.0 (P6-15 spec 6.5): the "How to fix" section: per baseline rule with an open finding, in rule id order, its fix
    sentence and its page; then the organisation line when an open finding is an organisation rule's; nothing without an open
    finding."""
    fixes, organisation = rule_fixes(report, report.unsuppressed())
    if not fixes and not organisation:
        return []
    lines = ["How to fix"]
    for entry in fixes:
        lines += [f"  {entry.rule_id} {entry.sentence}", f"    {entry.url}"]
    if organisation:
        lines.append(f"  {ORG_LINE}")
    return [*lines, ""]


def _item_blocks(report: Report, rows: tuple[ReportFinding, ...], scopes: dict[str, str]) -> list[str]:
    """One block per item of `rows`, in item order: the item line, then each finding line with its scope and fix lines, then a
    blank line."""
    lines: list[str] = []
    by_item: dict[str, list[ReportFinding]] = {}
    for rf in rows:
        by_item.setdefault(rf.item, []).append(rf)
    for item in sorted(by_item):
        lines.append(terminal(item))
        for rf in by_opinion(by_item[item]):
            f = rf.finding
            line = "-" if f.location.line is None else str(f.location.line)
            if rf.accepted_by_review:  # 1.32.0 (spec 2026-12-07 section 5.5): the entry here, its note on the next line
                accepted = f" (reviewed line, Spellwarden: {terminal(f.reviewed.id)})"
            else:
                accepted = f" (accepted: {terminal(rf.baseline['reason'])})" if rf.suppressed and rf.baseline else ""
            moved = (f" ({presets.change_words(rf.preset_from, f.severity, report.preset['name'])})"
                     if rf.preset_from is not None and report.preset is not None else "")
            lines.append(f"  {f.severity} {f.rule_id} {terminal(f.location.path)}:{line}{terminal(member_text(f.location))} "
                         f"{terminal(f.title)}{moved}{accepted}")
            if f.rule_id == agent_view.AGENT_NOT_ADMITTED and not rf.suppressed:  # 1.47.0: whom to ask, and where
                name = rf.item.removeprefix("a2a-agent:")  # not from the evidence, which masks parts of an address
                link = agent_view.request_link(report, name)
                where = f": {terminal(link)}" if link is not None else "."
                lines.append(f"    {agent_view.NOT_ADMITTED.format(url=terminal(name))}{where}")
            if rf.accepted_by_review:
                lines.append(f"    {terminal(f.reviewed.note)}")
            note = lowered_note(f, rf.suppressed)
            if note is not None:  # 1.29.1: a lowered finding says what it was and that it still fails at that severity
                lines.append(f"    {note}")
            second = opinion_line(rf)
            if second is not None:
                lines.append(f"    {terminal(second)}")
            if item in scopes:
                lines.append(f"    {terminal(scopes[item])}")
            if f.fix_lines is not None:  # 1.21.0 (P6-15 spec 6.5): the setting lines, text to copy
                lines.append(f"    write in {terminal(f.fix_lines.where)}: {terminal(f.fix_lines.text)}")
            words = advisory_words(f)
            if words is not None:  # 1.31.0 (spec 8.4): the record, the package and version, the fixed version
                url = advisory_url(f)
                lines.append(f"    {terminal(f.advisory.id)} {terminal(words)}" + (f" ({url})" if url else ""))
        lines.append("")
    return lines


def render(report: Report, *, report_link: bool = False) -> str:
    lines: list[str] = []
    if report.connected is None:
        lines.extend(connected_lines(report))  # the first line says that connected mode was not used
    if report.clients is not None:  # `scan --user`: one line per client, then (`--inventory`) every item
        lines.extend(client_lines(report))
        if report.user == "inventory":
            lines.extend(_inventory_lines(report))
        lines.append("")
    scopes = instruction_files.scopes(report.items)  # Phase 3 batch 1 spec 10.4: when each instruction file is applied
    outside, inside = split_in_tests(report.findings)
    lines.extend(_item_blocks(report, outside, scopes))
    if inside:  # 1.28.0 (spec 5.2): every marked finding listed in full under its own heading; a CI log holds each of them
        lines.append(f"In tests and fixtures ({_plural(len(inside), 'finding')}; open ones count toward the result like every "
                     "other finding)")
        lines.extend(_item_blocks(report, inside, scopes))
    lines.extend(how_to_fix_lines(report))
    if report.lock.status in ("stale", "absent"):
        lines.append(f"lock: {report.lock.status}")
        for label, changes in (("added", report.lock.added), ("removed", report.lock.removed),
                               ("changed", report.lock.changed)):
            for change in changes:
                lines.append(f"  {label} {terminal(change['kind'])} {terminal(change['path'])}")
        lines.append("")
    lines.extend(verdict_lines(report))
    lines.extend(capability_lines(report))
    for probe in report.probes:
        detail = probe.skip_reason if probe.status == "skipped" else (
            probe.result.migration_status if probe.result is not None else "")
        lines.append(f"probe {terminal(probe.item)}: {probe.status} {terminal(detail or '')}".rstrip() + in_part(probe))
    if report.agents:  # O4 spec 6.10: after the probe section, one block per agent
        lines.append("A2A agent cards")
        for view in agent_view.views(report):
            lines.append(f"  {terminal(view.item)} ({view.origin}): {terminal(view.summary)}")
            if view.signature is not None:
                lines.append(f"    {terminal(view.signature)}")
            if view.delegation is not None:  # 1.47.0
                lines.append(f"    delegation policy: {terminal(view.delegation)}")
            if view.unsigned:
                lines.append(f"    verified without these members: {terminal(', '.join(view.unsigned))}")
            lines.extend(f"    {terminal(step)}" for step in view.checklist)
        if agent_view.remote_note_applies(report):
            lines.append(f"  {agent_view.remote_note(report)}")
        if agent_view.added_note_applies(report):  # 1.47.0
            lines.append(f"  {agent_view.ADDED_NOTE}")
        lines.append("")
    lines.extend(lint_lines(report))
    lines.extend(analysis_lines(report))
    dependency_line = lookup_line(report)
    if dependency_line is not None:  # 1.31.0 (spec 8.4)
        lines.append(terminal(dependency_line))
    code_line = inspected_line(report)
    if code_line is not None:  # 2.0.0
        lines.append(terminal(code_line))
    for notice in report.notices:
        lines.append(f"notice {notice.code} {terminal(notice.path)}: {terminal(notice.message)}")
    for error in report.errors:
        lines.append(f"error {error.code} {terminal(error.path)}: {terminal(error.message)}")
    if scopes and report.user != "inventory":
        lines.append(f"instruction files: {len(scopes)} scanned")
    if report.user == "inventory":
        lines.append(f"{_plural(len(report.items), 'item')} listed, not judged (--inventory)"
                     + ("; incomplete: see the errors above" if report.errors else ""))
    else:
        lines.append(_summary(report))
    if report_forms.shown(report, report_link):  # 1.30.1 (spec 5.2): right after the summary line
        lines.append(f"{report_forms.REPORT_PROMPT} {report_forms.REPORT_PAGE}")
    if report.connected is not None:
        lines.extend(connected_lines(report))
    if reviewed_view.rows(report):  # 1.32.0 (spec 2026-12-07 section 5.5): the last line, only when a reviewed line was accepted
        lines.append(f"reviewed lines list {reviewed_view.list_number()}; --no-reviewed counts them: {reviewed_view.link('cli')}")
    return log_lines("\n".join(lines) + "\n")
