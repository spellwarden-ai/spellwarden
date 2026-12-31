"""`--format html` (1.18.0): the report as one self-contained HTML file for a person to open in a browser. It is hostile-data
output: every string from the scanned revision or a probed server, and every string of Spellwarden's own, passes through
`escape.html`; attributes hold only the scanner's own values (fixed class names, `finding-N` ids, and the rule page of a rule id
that matches `RULE_ID_RE` and names a rule of the scanner, and since 1.31.0 the osv.dev address of an advisory id that matches
`osv.ID_RE`); there is no script element, no event attribute, no form, no frame,
no image and no external asset, one inline style without `url(`, and a Content-Security-Policy that forbids every fetch, so
opening the file makes no network request. It holds every finding, notice and error the JSON report holds, in its order, without
a cap of its own, and the same report gives the same bytes. The elements, in order: the head (charset, the
Content-Security-Policy, viewport, title, style), the title, the meta line, the preset, the outcome, the counts table, the notices
and errors, the clients, the findings by item (`section` and `article`, then, since 1.28.0, the findings in tests and fixtures by
item inside one `details` element with its `summary`, which need no script and get the browser's default look), the items, the
probes, the agents, the lock, the lint, the analysis and, since 1.30.1, the report line (`report_link`), whose anchor to the
report forms on github.com is the one link that is no rule page, and, since 1.42.0, the dashboard paragraph (`invite`) before it:
written in free mode unless `--no-invite` is given, its one anchor is the tagged sign-up page `DASHBOARD_PAGE`, whatever the CI
service."""
from __future__ import annotations

from collections import Counter

from spellwarden_scan.capabilities import in_words
from spellwarden_scan.rules import RULE_ID_RE

from spellwarden_cli import can_do, escape, presets, skill_verdicts
from spellwarden_cli.output import agents as agent_view
from spellwarden_cli.output import markdown
from spellwarden_cli.output import report_link as report_forms
from spellwarden_cli.output import reviewed as reviewed_view
from spellwarden_cli.output.dependencies import advisory_url, advisory_words, inspected_line, lookup_line
from spellwarden_cli.output.text import (
    analysis_form,
    analysis_given,
    analysis_kind,
    analysis_name,
    analysis_not_read,
    category_confidence,
    client_lines,
    in_part,
    files_not_sent,
    not_done_why,
    read_in_part,
    overall_words,
    passed,
    retried,
)
from spellwarden_cli.report import (
    Report,
    ReportFinding,
    by_opinion,
    level_words,
    lowered_note,
    member_text,
    opinion_line,
    rule_fix,
    split_in_tests,
)

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
RULE_DOCS = "https://spellwarden.ai/docs/rules/{}?utm_source=scanner&utm_medium=html-report&utm_campaign=rule-docs"
# 1.42.0: the dashboard paragraph's address; the medium is fixed, so the report is the same bytes in every environment
DASHBOARD_PAGE = markdown.tagged(markdown.SIGNUP_PAGE, "html-report", "dashboard")
TITLE = "Spellwarden scan report"
SEVERITIES = ("critical", "high", "medium", "low")
_OUTCOME = {0: "passed", 1: "failed", 2: "incomplete", 3: "failed"}
STYLE = (
    ":root{color-scheme:light dark;--fg:#1d1d1f;--bg:#ffffff;--muted:#5f6368;--line:#d0d4d9;--critical:#a50e0e;"
    "--high:#c5221f;--medium:#b06000;--low:#1a73e8}"
    "@media (prefers-color-scheme:dark){:root{--fg:#e8eaed;--bg:#16181b;--muted:#9aa0a6;--line:#3c4043;"
    "--critical:#f28b82;--high:#ee675c;--medium:#fdd663;--low:#8ab4f8}}"
    "body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}"
    "main{max-width:960px;margin:0 auto;padding:24px 16px}"
    "h1{font-size:24px;margin:0 0 4px}"
    "h2{font-size:18px;margin:32px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}"
    "h3{font-size:15px;margin:20px 0 8px}"
    "h3,td,th,pre,code,li{overflow-wrap:anywhere}"
    ".meta,.fingerprint{color:var(--muted)}"
    "table{border-collapse:collapse}"
    "th,td{border:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top}"
    ".finding{border-left:4px solid var(--line);padding:4px 12px;margin:12px 0}"
    ".severity-critical{border-left-color:var(--critical)}.severity-high{border-left-color:var(--high)}"
    ".severity-medium{border-left-color:var(--medium)}.severity-low{border-left-color:var(--low)}"
    ".severity{font-weight:600;text-transform:uppercase;font-size:12px}"
    "pre,code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}"
    "pre{white-space:pre-wrap;background:rgba(127,127,127,.12);padding:8px;margin:4px 0}"
    ".outcome-failed,.outcome-incomplete,.errors{font-weight:600}"
)


def _e(value: object) -> str:
    return escape.html(str(value))


def _rule_link(report: Report, rule_id: str) -> str | None:
    """The rule page of one of the scanner's rules, a plain link a person may click, escaped for the attribute; None for an
    organisation rule, a rule the set lacks or an id that is not an id."""
    if RULE_ID_RE.fullmatch(rule_id) is None or rule_id.startswith("SW-ORG-") or report.rules.get(rule_id) is None:
        return None
    # 1.21.0 (P6-15 O-12): the id in lower case, the page's own address; up to 1.20.0 the upper-case id answered Page not found
    return escape.html(RULE_DOCS.format(rule_id.lower()))


def _verdict(report: Report) -> tuple[str, str]:
    """The class and the words of the outcome. A scan that passed with a server judged only in part has the class of an incomplete
    one; the words decide it, so that the two cannot part."""
    code = report.exit_code()
    words = {0: passed(report), 1: f"failed at {level_words(report.fail_on)}",
             2: "incomplete: some agent content could not be scanned",
             3: f"failed: the lock file is {report.lock.status}"}[code]
    outcome = "incomplete" if code == 0 and words != "passed" else _OUTCOME[code]
    return outcome, f"{words}; exit code {code}"


def _finding(report: Report, row: ReportFinding, number: int) -> list[str]:
    f = row.finding
    severity_class = f"severity-{f.severity}" if f.severity in SEVERITIES else "severity-unknown"
    link = _rule_link(report, f.rule_id)
    rule = f'<a href="{link}">{_e(f.rule_id)}</a>' if link else _e(f.rule_id)
    location = (f"{f.location.path}:{f.location.line}" if f.location.line else f.location.path) + member_text(f.location)
    lines = [f'<article class="finding {severity_class}" id="finding-{number}">',
             f'<p><span class="severity">{_e(f.severity)}</span> {rule} {_e(f.title)}</p>']
    if row.preset_from is not None and report.preset is not None:
        lines.append(f'<p class="preset-from">{_e(presets.change_words(row.preset_from, f.severity, report.preset["name"]))}</p>')
    note = lowered_note(f, row.suppressed)
    if note is not None:  # 1.29.1: a lowered finding says what it was and that it still fails at that severity
        lines.append(f'<p class="lowered-from">{_e(note)}</p>')
    if f.malicious_indicator:
        lines.append('<p class="malicious">Malicious indicator</p>')
    lines.append(f"<p>Location: <code>{_e(location)}</code></p>")
    words = advisory_words(f)
    if words is not None:  # 1.31.0 (spec 8.4): the record (its osv.dev address, an OSV id only), the package, the fixed version
        url = advisory_url(f)
        record = f'<a href="{escape.html(url)}">{_e(f.advisory.id)}</a>' if url else _e(f.advisory.id)
        lines.append(f'<p class="advisory">Advisory {record}: {_e(words)}</p>')
        if f.advisory.summary:
            lines.append(f'<p class="advisory-summary">{_e(f.advisory.summary)}</p>')
    if f.evidence:
        lines.append(f'<pre class="evidence">{_e(f.evidence)}</pre>')
    lines.append(f'<p class="fingerprint">Fingerprint <code>{_e(f.fingerprint)}</code></p>')
    if row.accepted_by_review:  # 1.32.0 (spec 2026-12-07 section 5.5): the review, its note and the entry's row of the page
        page = escape.html(reviewed_view.link("html-report", f.reviewed.id))
        lines.append(f'<p class="accepted reviewed">{_e(reviewed_view.sentence(row))} <a href="{page}">Reviewed lines</a></p>')
    elif row.suppressed:
        baseline = row.baseline or {}
        until = f" until {baseline['expires']}" if baseline.get("expires") else ""
        lines.append(f'<p class="accepted">Accepted by the baseline{_e(until)}: {_e(baseline.get("reason", ""))}</p>')
    second = opinion_line(row)
    if second is not None:
        lines.append(f'<p class="opinion">{_e(second)}</p>')
    if link:
        sentence = rule_fix(report.rules.get(f.rule_id))
        if sentence is not None:  # 1.21.0 (P6-15 spec 6.7): the rule's fix sentence and, for three rules, the lines to write
            lines.append(f'<p class="fix-sentence">{_e(sentence)}</p>')
        if f.fix_lines is not None:
            lines += [f'<p class="fix-lines-where">In {_e(f.fix_lines.where)}, write:</p>',
                      f'<pre class="fix-lines">{_e(f.fix_lines.text)}</pre>']
        lines.append(f'<p class="fix">How to fix: <a href="{link}">the rule page</a></p>')
    return [*lines, "</article>"]


def _notices(report: Report) -> list[str]:
    parts: list[str] = []
    groups = (("Notices", report.notices, "notices"), ("Errors: the scan is incomplete", report.errors, "errors"))
    for title, entries, css in groups:
        if not entries:
            continue
        parts += [f"<h2>{_e(title)}</h2>", f'<ul class="{css}">']
        for entry in entries:
            where = f" <code>{_e(entry.path)}</code>" if entry.path else ""
            detail = f" (<code>{_e(entry.detail)}</code>)" if entry.detail else ""
            parts.append(f"<li><code>{_e(entry.code)}</code>{where}: {_e(entry.message)}{detail}</li>")
        parts.append("</ul>")
    return parts


def _findings(report: Report) -> list[str]:
    parts = ["<h2>Findings</h2>"]
    if not report.findings:
        if report.errors:
            return [*parts, "<p>No findings in what was read; the scan is incomplete (see the errors above).</p>"]
        return [*parts, "<p>No findings.</p>"]
    outside, inside = split_in_tests(report.findings)
    sections, number = _item_sections(report, outside, 0)
    parts += sections
    if inside:  # 1.28.0 (spec 5.4): the findings in tests and fixtures, collapsed; their numbers continue, so every id is unique
        if not outside:
            parts.append("<p>No findings outside tests and fixtures.</p>")
        noun = "finding" if len(inside) == 1 else "findings"
        parts.append(f'<details class="in-tests"><summary>{len(inside)} {noun} in tests and fixtures (open ones count toward '
                     "the result)</summary>")
        parts += _item_sections(report, inside, number)[0]
        parts.append("</details>")
    return parts


def _item_sections(report: Report, rows: tuple[ReportFinding, ...], number: int) -> tuple[list[str], int]:
    """One `section` per item of `rows`, in item order, its findings numbered on from `number`; with the last number given."""
    parts: list[str] = []
    by_item: dict[str, list[ReportFinding]] = {}
    for row in rows:
        by_item.setdefault(row.item, []).append(row)
    for item in sorted(by_item):
        parts += ['<section class="item">', f"<h3>{_e(item)}</h3>"]
        for row in by_opinion(by_item[item]):
            number += 1
            parts += _finding(report, row, number)
        parts.append("</section>")
    return parts, number


def _clients(report: Report) -> list[str]:
    if report.clients is None:
        return []
    return ["<h2>Clients</h2>", "<ul>", *(f"<li>{_e(line)}</li>" for line in client_lines(report)), "</ul>"]


def _items(report: Report) -> list[str]:
    if not report.items:
        return []
    return ["<h2>Items scanned</h2>", "<table>", "<tr><th>Kind</th><th>Path</th><th>Name</th></tr>",
            *(f"<tr><td>{_e(item.kind)}</td><td><code>{_e(item.path)}</code></td><td>{_e(item.name)}</td></tr>"
              for item in report.items), "</table>"]


def _probes(report: Report) -> list[str]:
    if not report.probes:
        return []
    parts = ["<h2>MCP servers probed</h2>", "<table>",
             "<tr><th>Server</th><th>Result</th><th>Transport</th><th>Auth</th><th>Spec version</th><th>Migration</th></tr>"]
    for probe in report.probes:
        result = probe.result
        outcome = f"probed{in_part(probe)}" if probe.status == "probed" else f"skipped ({probe.skip_reason})"
        cells = ([result.transport, result.auth_mode, result.spec_version or "-", result.migration_status]
                 if result is not None else ["-", "-", "-", "-"])
        parts.append(f"<tr><td><code>{_e(probe.item)}</code></td><td>{_e(outcome)}</td>"
                     + "".join(f"<td>{_e(cell)}</td>" for cell in cells) + "</tr>")
    return [*parts, "</table>"]


def _agents(report: Report) -> list[str]:
    if not report.agents:
        return []
    parts = ["<h2>A2A agent cards</h2>", "<ul>"]
    for view in agent_view.views(report):
        signature = f"; {_e(view.signature)}" if view.signature is not None else ""
        delegation = f"; delegation policy: {_e(view.delegation)}" if view.delegation is not None else ""  # 1.47.0
        unsigned = f"<br>verified without these members: {_e(', '.join(view.unsigned))}" if view.unsigned else ""
        steps = "".join(f"<br>{_e(step)}" for step in view.checklist)
        parts.append(f"<li><code>{_e(view.item)}</code> ({_e(view.origin)}): {_e(view.summary)}"
                     f"{signature}{delegation}{unsigned}{steps}</li>")
    parts.append("</ul>")
    if agent_view.remote_note_applies(report):
        parts.append(f"<p>{_e(agent_view.remote_note(report))}</p>")
    if agent_view.added_note_applies(report):  # 1.47.0
        parts.append(f"<p>{_e(agent_view.ADDED_NOTE)}</p>")
    return parts


def _lock(report: Report) -> list[str]:
    state = report.lock
    if state.status not in ("stale", "absent"):
        return []
    parts = [f"<h2>Lock file: {_e(state.status)}</h2>"]
    changes = [(label, change) for label, group in (("added", state.added), ("removed", state.removed),
                                                    ("changed", state.changed)) for change in group]
    if changes:
        parts += ["<ul>", *(f"<li>{label} {_e(change['kind'])} <code>{_e(change['path'])}</code></li>"
                            for label, change in changes), "</ul>"]
    else:
        parts.append("<p><code>.spellwarden/lock.json</code> is missing. Run <code>spellwarden lock</code> and commit the "
                     "file.</p>")
    return parts


def _verdicts(report: Report) -> list[str]:
    """2.0.0: the verdict on each skill; those with a mild one are only counted."""
    if not report.verdicts:
        return []
    return [f"<h2>{_e(skill_verdicts.HEADING)}</h2>", "<ul>",
            *(f"<li><code>{_e(entry['skill'])}</code>: {_e(skill_verdicts.words(entry))}</li>"
              for entry in skill_verdicts.named(report.verdicts)),
            *(f"<li>{_e(line)}</li>" for line in skill_verdicts.counted(report.verdicts)), "</ul>"]


def _capabilities(report: Report) -> list[str]:
    """2.0.0: what changed in what a skill can do, then what each skill can do."""
    parts: list[str] = []
    if report.capability_changes:
        parts += [f"<h2>{_e(can_do.change_heading(report.capability_changes))}</h2>", "<ul>"]
        for change in report.capability_changes:
            told = [f"{label}: {_e(in_words(can_do.pairs(change[key]), quote=''))}"
                    for label, key in (("new", "added"), ("gone", "removed")) if change[key]]
            told += [f"not known: {_e(text)}" for text in change["uncertain"]]
            new = " (new skill)" if change["new_skill"] else ""
            parts.append(f"<li><code>{_e(change['skill'])}</code>{new}: {'; '.join(told)}</li>")
        parts.append("</ul>")
        if other := can_do.other_reader(report.capability_changes):
            parts.append(f"<p>{_e(other)}</p>")
    if report.capabilities:
        parts += [f"<h2>{_e(can_do.HEADING)}</h2>"]
        for summary in report.capabilities:
            parts += [f"<h3><code>{_e(summary['skill'])}</code></h3>", "<table>",
                      "<tr><th>It</th><th>What</th><th>First line</th></tr>"]
            parts += [f"<tr><td>{_e(verb)}</td><td><code>{_e(item['name'])}</code></td>"
                      f"<td>{_e(item['path'])}:{item['line']}</td></tr>"
                      for verb, listed in can_do.grouped(summary) for item in listed]
            parts.append("</table>")
            told = [*can_do.not_known(summary), *summary["notes"]]
            if told:
                parts += ["<ul>", *(f"<li>{_e(text)}</li>" for text in told), "</ul>"]
    return parts


def _lint(report: Report) -> list[str]:
    entries = [entry for entry in report.lint or () if entry.notes or entry.left_out]
    if not entries:
        return []
    parts = ["<h2>Description lint (informational, never changes the exit code)</h2>", "<table>",
             "<tr><th>Skill</th><th>Check</th><th>Note</th></tr>"]
    for entry in entries:
        for note in entry.notes:
            other = f" (with {note.other_path})" if note.other_path is not None else ""
            parts.append(f"<tr><td><code>{_e(entry.skill)}</code></td><td>{_e(note.id)}</td>"
                         f"<td>{_e(note.message + other)}</td></tr>")
    parts.append("</table>")
    left_out = sum(entry.left_out for entry in entries)
    if left_out:
        parts.append(f"<p>{left_out} more notes were not kept.</p>")
    return parts


def _analysis(report: Report) -> list[str]:
    if report.analysis is None:
        return []
    parts = ["<h2>Model-assisted analysis (advisory, its verdicts never change the exit code)</h2>"]
    for entry in report.analysis:
        name = f"<code>{_e(analysis_name(entry))}</code>{_e(analysis_kind(entry))}"  # P6-7: the kind of an item that is no skill
        unseen = [f"<p>{_e(said)}</p>" for said in analysis_not_read(entry)]
        unseen += [f"<p>{_e(said)}</p>" for said in (*files_not_sent(entry), *analysis_given(entry))]
        form = _e(analysis_form(entry))
        if entry["status"] != "analyzed" and not read_in_part(entry):
            parts.append(f"<p>{name}: {_e(entry['status'])} ({_e(not_done_why(entry))}){form}"
                         f"{_e(retried(entry))}</p>")
            parts += unseen
            continue
        cached = ", cached" if entry["cached"] else ""
        done = "analysed in part" if read_in_part(entry) else "analysed"
        parts.append(f"<p>{name}: {done} by {_e(entry['model'])}{form}{cached}{_e(retried(entry))}</p>")
        if entry.get("overall"):
            parts.append(f"<p>{_e(overall_words(entry))}: {_e(entry['overall']['summary'])}</p>")
        parts += unseen
        issues = [category for category in entry["categories"] if category["verdict"] == "issue"]
        if not issues:
            parts.append("<p>No issue found by the model (advisory).</p>")
            continue
        parts.append("<ul>")
        for category in issues:
            spans = "".join(f"<br><code>{_e(span['path'])}:{_e(span['line'])}</code> {_e(span['text'])}"
                            for span in category["spans"])
            more = f"<br>{category['spans_left_out']} more spans were not kept" if category["spans_left_out"] else ""
            parts.append(f"<li>{_e(category['id'])}{_e(category_confidence(entry, category))}: {_e(category['summary'])}"
                         f"{spans}{more}</li>")
        parts.append("</ul>")
    return parts


def _in_tests_row(open_findings: tuple[ReportFinding, ...]) -> list[str]:
    """1.28.0 (spec 5.4): the counts table's row for M, the open findings in tests and fixtures; none when M is 0."""
    marked = sum(1 for row in open_findings if row.in_tests)
    return [f"<tr><td>in tests and fixtures</td><td>{marked}</td></tr>"] if marked else []


def _report_link(report: Report, enabled: bool) -> list[str]:
    """1.30.1 (spec 5.2): the one paragraph that links the report forms, after the analysis; none with `--no-invite`."""
    if not report_forms.shown(report, enabled):
        return []
    page = _e(report_forms.REPORT_PAGE)
    return [f'<p class="report-it">{_e(report_forms.REPORT_PROMPT)} <a href="{page}">{page}</a></p>']


def _dashboard(report: Report, enabled: bool) -> list[str]:
    """1.42.0 (spec 2.1): the paragraph that invites to the Spellwarden dashboard, before the report line; written when the run
    may invite (`--no-invite` not given) and the report is in free mode, whatever the verdict. The words are Markdown's."""
    if not (enabled and markdown.free_mode(report)):
        return []
    return [f'<p class="dashboard">Spellwarden dashboard: see the findings of all your repositories in one place and turn on a '
            f'live status badge for each one. <a href="{_e(DASHBOARD_PAGE)}">Create an account</a>. To leave this paragraph '
            "out, add <code>--no-invite</code>.</p>"]


def render(report: Report, *, report_link: bool = False, invite: bool = False) -> str:
    open_findings = report.unsuppressed()
    counts = Counter(row.finding.severity for row in open_findings)
    outcome, verdict = _verdict(report)
    parts = ["<!doctype html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
             f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">', f"<title>{_e(TITLE)}</title>",
             f"<style>{STYLE}</style>", "</head>", "<body>", "<main>", f"<h1>{_e(TITLE)}</h1>",
             f'<p class="meta">Spellwarden {_e(report.scanner_version)}, rules {_e(report.rules_version)}, '
             f"as of {_e(report.as_of)}</p>"]
    notice = presets.notice_of(report)
    if notice is not None:
        parts.append(f'<p class="preset">{_e(notice.message)}</p>')
    parts.append(f'<p class="outcome outcome-{outcome}">{_e(verdict)}</p>')
    dependency_line = lookup_line(report)
    if dependency_line is not None:  # 1.31.0 (spec 8.4)
        parts.append(f'<p class="dependencies">{_e(dependency_line)}</p>')
    code_line = inspected_line(report)
    if code_line is not None:  # 2.0.0
        parts.append(f'<p class="dependencies">{_e(code_line)}</p>')
    parts += ['<table class="counts">', "<tr><th>Severity</th><th>Open findings</th></tr>",
              *(f"<tr><td>{severity}</td><td>{counts[severity]}</td></tr>" for severity in SEVERITIES),
              f"<tr><td>accepted</td><td>{len(report.findings) - len(open_findings)}</td></tr>",
              *_in_tests_row(open_findings), "</table>"]
    parts += _verdicts(report)
    parts += _notices(report) + _clients(report) + _findings(report) + _items(report) + _probes(report) + _agents(report)
    parts += _lock(report) + _capabilities(report) + _lint(report) + _analysis(report)
    parts += _dashboard(report, invite) + _report_link(report, report_link)
    parts += ["</main>", "</body>", "</html>"]
    return escape.log_lines("\n".join(parts) + "\n")
