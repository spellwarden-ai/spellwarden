"""The Markdown report (spec 6.9): what a person reads in the job summary and the pull or merge request comment.
It starts with the comment marker, states the verdict and the counts, lists at most 25 open findings outside tests and fixtures,
then the instruction files, the errors, (1.45.0) what was not judged (the archives the scanner does not open and, 1.47.0, the MCP
servers judged only in part) and (1.47.0) what a delegation policy could not judge, then (1.28.0) at most 25 open findings in
tests and fixtures in a collapsed block, the lock changes, the probe summary and the accepted findings, and never exceeds 60,000
characters (a cut inside the collapsed block closes it before the cut notice). Every value from the scanned revision or a probed
server is escaped (spec 6.13)."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from spellwarden_scan.capabilities import in_words
from spellwarden_scan.gate import GATE_REASONS
from spellwarden_scan.package import NOT_CLEAN

from spellwarden_cli import can_do, escape, instruction_files, presets, skill_verdicts
from spellwarden_cli.output import agents as agent_view
from spellwarden_cli.output import report_link as report_forms
from spellwarden_cli.output import reviewed as reviewed_view
from spellwarden_cli.output.dependencies import advisory_url, advisory_words, inspected_line, lookup_line
from spellwarden_cli.output.fixes import ORG_LINE, rule_fixes
from spellwarden_cli.output.notices import about_an_unjudged_signature
from spellwarden_cli.output.text import (
    ANALYSIS_KINDS,
    analysis_form,
    analysis_given,
    analysis_label,
    analysis_name,
    analysis_not_read,
    analysis_unrated,
    category_confidence,
    client_lines,
    connected_lines,
    in_part,
    not_done_why,
    read_in_part,
    overall_words,
    passed,
    retried,
)
from spellwarden_cli.report import (
    ADVISORY_NOTICES,
    CONNECTED_ERRORS,
    DELEGATION_NOTICES,
    Report,
    ReportFinding,
    by_opinion,
    level_words,
    lowered_note,
    member_text,
    opinion_line,
    split_in_tests,
)

if TYPE_CHECKING:  # a type only: this module never imports `ci` when it runs
    from spellwarden_cli.ci import CiContext

MARKER = "<!-- spellwarden-scan -->"
MAX_CHARS = 60_000
MAX_ROWS = 25
CELL_MAX = 200
NOT_CLEAN_MAX = 2000  # the sentence that names the files that are not clean UTF-8, which leaves the findings below it their room
ERROR_FIX_MAX = 1000  # a connected error says what to fix: it is not cut at a table cell's length
# 1.24.0: nor is the error of a scan that reached `--time-limit`, whose message ends with the way out; 1.46.0: nor that of a
# submodule or a nested repository, whose message does too
WHOLE_ERRORS = (*CONNECTED_ERRORS, "time_limit", "nested_repository_unread")
# what `_not_judged` lists
NOT_JUDGED = ("archive_not_read", "probe_not_judged", "a2a_card_not_checked", "dependency_dir_skipped")
# 2.3.0: one folder in the message of `dependency_dir_skipped`, as `nested_repositories.named` writes it, up to the comma behind
# it or the end. A quoted name can hold a comma itself, and has a backslash before each mark of its own kind
_FOLDER = re.compile(r"""(?:'(?:[^'\\]|\\.){0,100}'|"(?:[^"\\]|\\.){0,100}"|[^\s'",()]{1,103})(?: \(in part\))?(?=, |\Z)""")
# 1.47.0: the notices of what a delegation policy did not judge, one of which is about a settings file that may name a policy and
# could not be read, and those a run without a policy has too (`_not_checked`)
POLICY_NOT_CHECKED = (*DELEGATION_NOTICES, "a2a_base_settings_unread")
SIGNATURE_NOT_CHECKED = ("a2a_keys_unavailable", "a2a_signature_unverified")
CALLER_RULE = "SW-A2A-020"  # its item is `a2a-agent:` and the address without its query (`agents.reduced`)
README_URL = "https://github.com/spellwarden-ai/spellwarden"
# O3 spec 6.10: where the manual explains why an item cannot be judged. Its page on connected mode (the README up to 1.49.0, which
# keeps the anchors for the reports written until then) has one heading per
# reason, "Gate reason: <reason>", whose GitHub anchor is this (tests/test_readme_connected.py reads them back).
REASONS_PAGE = f"{README_URL}/blob/main/docs/connected-mode.md"
REASON_ANCHORS = {reason: f"#gate-reason-{reason.replace('_', '-')}" for reason in GATE_REASONS}
_SEVERITIES = ("critical", "high", "medium", "low")
_LINK = re.compile(r"https://[A-Za-z0-9._~:/?#@!$&'*+,;=%-]+")
_CUT = "\n\nThe report was cut at 60,000 characters. The JSON and SARIF reports hold everything.\n"
# 1.28.0 (spec 5.3): the collapsed block of the findings in tests and fixtures; a cut inside it writes `_CLOSE` before `_CUT`
_OPEN = "\n<details>"
_CLOSE = "\n</details>"
# Links back (spec 5.1): the `utm_medium` of every spellwarden.ai and dash link this report writes names the CI service the run
# detected. A closed table: the medium never comes from the environment.
MEDIUMS = {"github": "github-action", "gitlab": "gitlab-component", "other": "ci", None: "cli"}
RULES_DOCS_PAGE = "https://spellwarden.ai/docs/rules"
LINT_GUIDE_PAGE = "https://spellwarden.ai/docs/activation-checks"
ANALYZER_GUIDE_PAGE = "https://spellwarden.ai/docs/model-assisted-analyzer"
PRESETS_GUIDE_PAGE = "https://spellwarden.ai/docs/presets"
SIGNUP_PAGE = "https://dash.spellwarden.ai/signup"
BADGES_PAGE = "https://spellwarden.ai/docs/badges"


@dataclass(frozen=True)
class MarkdownLinks:
    """What the report's links and invitation lines depend on (spec 5.1); the default is a local run with no invitation."""
    medium: str = "cli"   # a value of MEDIUMS: the utm_medium of every spellwarden.ai and dash link the report writes
    invite: bool = False  # the dashboard line, and since 1.42.0 the HTML paragraph, may be written (free mode decides the rest)
    badge: bool = False   # the badge offer may be written (free mode and the cap decide the rest, spec 5.6, 5.7)
    report: bool = False  # 1.30.1 (spec 5.2): the line that links the report forms may be written (`--no-invite` hides it)


LOCAL_LINKS = MarkdownLinks()


def links_for(context: CiContext, *, invite: bool) -> MarkdownLinks:
    """The links of a run in `context` (spec 5.1): the medium of its CI service; the badge offer only for a default-branch run of
    a public GitHub repository, and only when `invite`."""
    badge = (invite and context.provider == "github" and context.run_kind() == "default_branch"
             and context.visibility == "public")
    return MarkdownLinks(medium=MEDIUMS.get(context.provider, MEDIUMS["other"]), invite=invite, badge=badge, report=invite)


def tagged(page: str, medium: str, campaign: str) -> str:
    """`page` with the scanner's campaign tags (spec 5.1)."""
    return f"{page}?utm_source=scanner&utm_medium={medium}&utm_campaign={campaign}"


SUMMARY_MARKER = "<!-- spellwarden-summary-only -->"
BADGE_IMAGE = f"{BADGES_PAGE}/scanned-by-spellwarden.svg"
BADGE_TARGET = f"{BADGES_PAGE}?utm_source=badge&utm_medium=readme&utm_campaign=scanned-by"
# Spec 5.6: the badge offer, a constant appended after the body, so the comment poster can remove it as the exact end of the file
# (`comment_body`). It starts with a blank line: the body ends with a line break.
SUMMARY_TAIL = "\n".join([
    "",
    SUMMARY_MARKER,
    "<details>",
    '<summary>Add a "Scanned by Spellwarden" badge to your README</summary>',
    "",
    "Copy this line into your README:",
    "",
    "```markdown",
    f"[![Scanned by Spellwarden]({BADGE_IMAGE})]({BADGE_TARGET})",
    "```",
    "",
    "The badge shows that this repository runs the Spellwarden scan, not that the scan passed. A repository connected to the "
    "Spellwarden dashboard can show a live status badge with its latest result instead: "
    f"[how the badges work]({tagged(BADGES_PAGE, 'github-action', 'badge')}).",
    "",
    "</details>",
]) + "\n"


def comment_body(text: str) -> str:
    """The pull or merge request comment of a Markdown report: `text` without `SUMMARY_TAIL` when it ends with it, else `text`."""
    return text[:-len(SUMMARY_TAIL)] if text.endswith(SUMMARY_TAIL) else text


def dashboard_line(medium: str) -> str:
    """Spec 5.5: the one line about the dashboard, with the way to leave it out that fits the surface."""
    if medium in (MEDIUMS["github"], MEDIUMS["gitlab"]):
        opt_out = "set the input `invite` to `false`, or add `--no-invite` if you run the scanner yourself"
    else:
        opt_out = "add `--no-invite`"
    return ("**Spellwarden dashboard:** see the findings of all your repositories in one place and turn on a live status badge "
            f"for each one. [Create an account]({tagged(SIGNUP_PAGE, medium, 'dashboard')}). To leave this line out, {opt_out}.")


def _short(text: str) -> str:
    return text if len(text) <= CELL_MAX else text[:CELL_MAX - 3] + "..."


def _text(text: str) -> str:
    return escape.markdown(_short(text))


def _code(text: str) -> str:
    return escape.code_span(_short(text))


def _code_cell(text: str) -> str:
    """A code span inside a table cell: GitHub splits cells at every unescaped `|`, code spans included."""
    return _code(text).replace("|", "\\|")


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _verdict(report: Report) -> str:
    code = report.exit_code()
    if code == 2:
        return "incomplete: some agent content could not be scanned"
    if code == 1:
        return f"failed at {level_words(report.fail_on)}"
    if code == 3:
        return "failed: the lock file is out of date"
    return passed(report)


def _counts(open_findings: Sequence[ReportFinding], accepted: int, in_tests: int = 0) -> str:
    by_severity = {severity: 0 for severity in _SEVERITIES}
    for item in open_findings:
        by_severity[item.finding.severity] += 1
    parts = ", ".join(f"{by_severity[severity]} {severity}" for severity in _SEVERITIES)
    counts = f"{_plural(len(open_findings), 'finding')} ({parts}), {accepted} accepted."
    if in_tests == 1:  # 1.28.0 (spec 5.3): M, the open findings in tests and fixtures, which the counts above include
        return f"{counts} 1 of them is in tests and fixtures and still counts."
    return f"{counts} {in_tests} of them are in tests and fixtures and still count." if in_tests else counts


def _location(item: ReportFinding) -> str:
    location = item.finding.location
    return (f"{location.path}:{location.line}" if location.line else location.path) + member_text(location)


def _rule_cell(report: Report, rule_id: str, medium: str) -> str:
    """Spec 5.2: a baseline rule's id links to its page; an organisation rule and an id the set lacks stay plain text."""
    rule = report.rules.get(rule_id)
    page = rule.page if rule is not None else None
    return rule_id if page is None else f"[{rule_id}]({tagged(page, medium, 'rule-docs')})"


def _table(report: Report, rows: Sequence[ReportFinding], medium: str = "cli") -> list[str]:
    """The findings table of `rows` (at most `MAX_ROWS`) and, when more are left out, the line that counts them."""
    lines = ["| Severity | Rule | Location | Title |", "|---|---|---|---|"]
    for item in by_opinion(rows[:MAX_ROWS]):
        finding = item.finding
        severity = finding.severity
        if item.preset_from is not None and report.preset is not None:  # 1.18.0: how a preset moved it
            severity += f" ({presets.change_words(item.preset_from, finding.severity, report.preset['name'])})"
        note = lowered_note(finding, item.suppressed)
        if note is not None:  # 1.29.1: a lowered finding says what it was and that it still fails at that severity
            severity += f" ({note})"
        title = _text(finding.title)
        words = advisory_words(finding)
        if words is not None:  # 1.31.0 (spec 8.4): the record linked, the package and version, the fixed version
            url = advisory_url(finding)
            record = f"[{_text(finding.advisory.id)}]({url})" if url else _text(finding.advisory.id)
            title += f" ({record}, {_text(words)})"
        if finding.rule_id == CALLER_RULE:  # 1.47.0: every refused call is at the settings file, so the row says which one it is
            title += f": {_code_cell(item.item.removeprefix('a2a-agent:'))}"
        second = opinion_line(item)
        if second is not None:
            title += f"<br>{_text(second)}"
        lines.append(f"| {severity} | {_rule_cell(report, finding.rule_id, medium)} | {_code_cell(_location(item))} | "
                     f"{title} |")
    if len(rows) > MAX_ROWS:
        lines += ["", f"{len(rows) - MAX_ROWS} more findings are in the JSON and SARIF reports."]
    return lines


def _findings(report: Report, outside: Sequence[ReportFinding], inside: Sequence[ReportFinding],
              medium: str = "cli") -> list[str]:
    """The main table of the open findings outside tests and fixtures, or (1.28.0, spec 5.3) the sentence that says there are
    none when some are inside; then "How to fix" for the rows both tables show."""
    if not outside and not inside:
        return []
    lines = _table(report, outside, medium) if outside else ["No findings outside tests and fixtures."]
    fixes = _fixes(report, [*outside[:MAX_ROWS], *inside[:MAX_ROWS]], medium)
    if fixes:
        lines += ["", *fixes]
    return lines + [""]


def _in_tests(report: Report, inside: Sequence[ReportFinding], medium: str = "cli") -> list[str]:
    """1.28.0 (spec 5.3): the open findings in tests and fixtures in a collapsed block, at most `MAX_ROWS` rows with the line
    that counts the rest; nothing when there are none. The summary holds no value from the scanned revision."""
    if not inside:
        return []
    counts = "it counts" if len(inside) == 1 else "they count"
    summary = f"<summary>{_plural(len(inside), 'finding')} in tests and fixtures ({counts} toward the result)</summary>"
    return ["<details>", summary, "", *_table(report, inside, medium), "", "</details>", ""]


def _reviewed(report: Report, rows: Sequence[ReportFinding], medium: str = "cli") -> list[str]:
    """1.32.0 (reviewed lines spec 2026-12-07 section 5.5): the findings Spellwarden's review accepted, in a collapsed block after
    the baseline sentence, at most `MAX_ROWS` rows of file, line, rule and the entry linked to its row of the reviewed lines page;
    nothing when there are none."""
    if not rows:
        return []
    verb = "is a line" if len(rows) == 1 else "are lines"
    lines = ["<details>", f"<summary>{_plural(len(rows), 'finding')} {verb} reviewed by Spellwarden</summary>", "",
             "| File | Line | Rule | Entry |", "|---|---|---|---|"]
    for row in rows[:MAX_ROWS]:
        finding, entry = row.finding, row.finding.reviewed.id
        number = str(finding.location.line) if finding.location.line else "-"
        lines.append(f"| {_code_cell(finding.location.path)} | {number} | {_rule_cell(report, finding.rule_id, medium)} | "
                     f"[{_text(entry)}]({reviewed_view.link(medium, entry)}) |")
    if len(rows) > MAX_ROWS:
        lines += ["", f"{len(rows) - MAX_ROWS} more findings are in the JSON and SARIF reports."]
    return [*lines, "", "`--no-reviewed` counts them.", "", "</details>", ""]


def _fixes(report: Report, shown: Sequence[ReportFinding], medium: str = "cli") -> list[str]:
    """1.21.0 (P6-15 spec 6.6): the section "How to fix" for the rows the table shows: one bullet per baseline rule, in rule id
    order, with its fix sentence and its page, and under it one bullet per distinct set of setting lines; then the organisation
    line when a shown row is an organisation rule's. The JSON and SARIF reports hold every rule's fix."""
    fixes, organisation = rule_fixes(report, shown)
    if not fixes and not organisation:
        return []
    lines = ["**How to fix**", ""]
    for entry in fixes:
        page = tagged(report.rules.get(entry.rule_id).page, medium, "rule-fix")  # spec 5.3; FIX_TAGS stays for the other reports
        lines.append(f"- **{entry.rule_id}** {escape.markdown(entry.sentence)} [Rule page]({page})")
        lines += [f"  - In {escape.markdown(fix.where)}, write: {escape.code_span(fix.text)}" for fix in entry.lines]
    if organisation:
        lines.append(f"- {escape.markdown(ORG_LINE)}")
    return lines


def _preset(report: Report, medium: str = "cli") -> list[str]:
    """1.18.0: the preset's notice under the verdict, its guide as a link; nothing without a preset or with balanced."""
    notice = presets.notice_of(report)
    if notice is None:
        return []
    body = notice.message.removesuffix(f" See {presets.GUIDE_URL}")
    return [f"**Preset:** {escape.markdown(body)} [How presets work]({tagged(PRESETS_GUIDE_PAGE, medium, 'presets')})", ""]


def _instruction_files(report: Report) -> list[str]:
    """Phase 3 batch 1 spec 10.4: how many instruction files were scanned and, for each one with an open finding, when the agent
    applies it (a table row has no line under it, so the scope words sit here). Nothing when there is no instruction file."""
    scopes = instruction_files.scopes(report.items)
    if not scopes:
        return []
    lines = [f"**Instruction files:** {_plural(len(scopes), 'file')} scanned.", ""]
    with_findings = sorted({item.item for item in report.unsuppressed() if item.item in scopes})
    lines += [f"- {_code(path)}: {_text(scopes[path])}" for path in with_findings[:MAX_ROWS]]
    if len(with_findings) > MAX_ROWS:
        lines.append(f"- and {len(with_findings) - MAX_ROWS} more in the JSON report")
    return [*lines, ""] if with_findings else lines


def _errors(report: Report) -> list[str]:
    if not report.errors:
        return []
    lines = ["**These problems stopped a complete scan:**", ""]
    for error in report.errors[:MAX_ROWS]:
        where = f" {_code(error.path)}" if error.path else ""
        message = escape.markdown(error.message[:ERROR_FIX_MAX]) if error.code in WHOLE_ERRORS else _text(error.message)
        lines.append(f"- {error.code}{where}: {message}")
    if len(report.errors) > MAX_ROWS:
        lines.append(f"- and {len(report.errors) - MAX_ROWS} more in the JSON report")
    return lines + [""]


def _named(message: str, limit: int = CELL_MAX) -> str:
    """The words of a notice that ends in a list of names (its count stands before them), cut between two names."""
    if len(message) <= limit:
        return message
    rest = ", and more in the JSON report"
    head, comma, _name = message[:limit - len(rest) + 2].rpartition(", ")
    return head + rest if comma and ": " in head else _short(message)  # one name longer than the line is cut as any text is


def _folders_named(message: str) -> str:
    """2.3.0: the message of `dependency_dir_skipped`, cut between two folders. Its brackets, which say how to read the folders,
    end at the first `): ` and always stay. The names are read from the left, up to the first that does not fit or whose end is
    not certain. A quoted name that `named` cut has no mark at its end, so the next mark can be that of another name; it is longer
    than what is left of the line behind the brackets, so it never fits."""
    if len(message) <= CELL_MAX:
        return message
    head, end, _names = message.partition("): ")
    if not end:
        return _short(message)
    rest = ", and more in the JSON report"
    at = len(head) + len(end)
    kept = 0
    while (name := _FOLDER.match(message, at)) and name.end() + len(rest) <= CELL_MAX:
        kept, at = name.end(), name.end() + len(", ")
    return message[:kept] + rest if kept else f"{head}): named in the JSON report"


def _not_judged(report: Report) -> list[str]:
    """1.45.0: the notices of `NOT_JUDGED`, in the order of the report, at most `MAX_ROWS` with the line that counts the rest;
    nothing when there are none. `archive_not_read` names a skill or an instruction file that holds an archive the scanner does
    not open; its list of names is cut to a line. `probe_not_judged` names an MCP server judged only in part; its message is
    whole, since it holds the counts of what was not read. `a2a_card_not_checked` names a remote agent that is judged and whose
    card the probe phase did not read or, since 1.48.0, a card of the repository with an address that names no one host.
    `dependency_dir_skipped` (2.3.0) names the dependency folders the scan left out; it is about the whole scan, so it has no
    path, and its list of names is cut to a line too. The other codes are not here, to keep a pull request comment short: the JSON
    report holds every notice."""
    rows = [notice for notice in report.notices if notice.code in NOT_JUDGED]
    if not rows:
        return []
    lines = ["**Not judged:**", ""]
    for row in rows[:MAX_ROWS]:
        cut = {"archive_not_read": _named, "dependency_dir_skipped": _folders_named}.get(row.code)
        where = f" {_code(row.path)}" if row.path else ""
        lines.append(f"- {row.code}{where}: {escape.markdown(cut(row.message) if cut else row.message)}")
    if len(rows) > MAX_ROWS:
        lines.append(f"- and {len(rows) - MAX_ROWS} more in the JSON report")
    return lines + [""]


def _not_checked(report: Report) -> list[str]:
    """1.47.0: what the delegation policy did not judge, which must not look clean: the notices `POLICY_NOT_CHECKED` names (one
    says that the repository's own policy is not the one in force, one that the base revision's settings, which may name a policy,
    could not be read), and the ones about the signature of an agent the policy could not judge. At most `MAX_ROWS`, with the line
    that counts the rest."""
    of_a_signature = about_an_unjudged_signature(report)
    rows = [notice for notice in report.notices if notice.code in POLICY_NOT_CHECKED or of_a_signature(notice)]
    if not rows:
        return []
    lines = ["**Not checked against the delegation policy:**", ""]
    lines += [f"- {row.code}{f' {_code(row.path)}' if row.path else ''}: {escape.markdown(row.message[:ERROR_FIX_MAX])}"
              for row in rows[:MAX_ROWS]]
    if len(rows) > MAX_ROWS:
        lines.append(f"- and {len(rows) - MAX_ROWS} more in the JSON report")
    return lines + [""]


def _lock(report: Report) -> list[str]:
    state = report.lock
    if state.status == "absent":
        return ["**Lock file:** `.spellwarden/lock.json` is missing. Run `spellwarden lock` and commit the file.", ""]
    if state.status != "stale":
        return []
    changes = [(label, change) for label, group in (("added", state.added), ("removed", state.removed),
                                                    ("changed", state.changed)) for change in group]
    lines = ["**Lock file:** these agent files changed since `.spellwarden/lock.json` was written:", ""]
    lines += [f"- {label} {_text(change['kind'])} {_code(change['path'])}" for label, change in changes[:MAX_ROWS]]
    if len(changes) > MAX_ROWS:
        lines.append(f"- and {len(changes) - MAX_ROWS} more in the JSON report")
    return lines + [""]


def _verdicts(report: Report) -> list[str]:
    """2.0.0: the verdict on each skill; those with a mild one are only counted."""
    if not report.verdicts:
        return []
    named = skill_verdicts.named(report.verdicts)
    lines = [f"**{skill_verdicts.HEADING}:**", ""]
    lines += [f"- {_code(entry['skill'])}: {_text(skill_verdicts.words(entry))}" for entry in named[:MAX_ROWS]]
    if len(named) > MAX_ROWS:
        lines.append(f"- and {len(named) - MAX_ROWS} more skills in the JSON report")
    return [*lines, *(f"- {line}" for line in skill_verdicts.counted(report.verdicts)), ""]


def _capabilities(report: Report) -> list[str]:
    """2.0.0: what changed in what a skill can do, open, since a reviewer decides on it; the full summaries stay collapsed."""
    lines: list[str] = []
    changes = report.capability_changes
    if changes:
        lines += [f"**{_text(can_do.change_heading(changes))}:**", ""]
        for change in changes[:MAX_ROWS]:
            told = [f"{label}: {_doings(change[key])}" for label, key in (("new", "added"), ("gone", "removed")) if change[key]]
            new = " (new skill)" if change["new_skill"] else ""
            lines.append(f"- {_code(change['skill'])}{new}: {'; '.join(told) or 'no new capability by name'}")
            lines += [f"  - not known: {_text(text)}" for text in change["uncertain"][:5]]
            if len(change["uncertain"]) > 5:
                lines.append(f"  - and {len(change['uncertain']) - 5} more in the JSON report")
        if len(changes) > MAX_ROWS:
            lines.append(f"- and {len(changes) - MAX_ROWS} more skills in the JSON report")
        if other := can_do.other_reader(changes):
            lines += ["", _text(other)]
        lines.append("")
    if report.capabilities:
        lines += ["<details>", f"<summary>{can_do.HEADING}</summary>", ""]
        for summary in report.capabilities[:MAX_ROWS]:
            lines.append(f"- {_code(summary['skill'])}: {_doings(summary['items']) or 'nothing the scanner follows'}")
            missing = can_do.not_known(summary)
            lines += [f"  - {_text(text)}" for text in (*missing[:5], *summary["notes"])]
            if len(missing) > 5:
                lines.append(f"  - and {len(missing) - 5} more in the JSON report")
        if len(report.capabilities) > MAX_ROWS:
            lines.append(f"- and {len(report.capabilities) - MAX_ROWS} more skills in the JSON report")
        lines += ["", "</details>", ""]
    return lines


def _doings(entries: Sequence[Mapping]) -> str:
    """`reaches `api.example.com`, starts `docker``: at most 12 names, each as code."""
    shown = [(kind, _code(name)) for kind, name in can_do.pairs(entries[:12])]
    return in_words(shown, quote="") + (f" and {len(entries) - 12} more" if len(entries) > 12 else "")


def _probes(report: Report) -> list[str]:
    if not report.probes:
        return []
    lines = ["**MCP servers probed:**", "", "| Server | Result | Transport | Auth | Spec version | Migration |",
             "|---|---|---|---|---|---|"]
    for probe in report.probes[:MAX_ROWS]:
        outcome = f"probed{in_part(probe)}" if probe.status == "probed" else f"skipped ({probe.skip_reason})"
        result = probe.result
        cells = ([result.transport, result.auth_mode, result.spec_version or "-", result.migration_status]
                 if result is not None else ["-", "-", "-", "-"])
        lines.append(f"| {_code_cell(probe.item)} | {_text(outcome)} | " + " | ".join(_text(cell) for cell in cells) + " |")
    if len(report.probes) > MAX_ROWS:
        lines += ["", f"{len(report.probes) - MAX_ROWS} more servers are in the JSON report."]
    return lines + [""]


def _agents(report: Report) -> list[str]:
    """O4 spec 6.10: the section "A2A agent cards": one row per agent (where it came from, format and versions, migration,
    signature with its key source), and under it what each agent still needs: the members its signature does not cover and the
    checklist. The note on remote agents follows when it applies, and (1.47.0) the one on the agents a request adds. The table has
    the column "Delegation policy" (1.47.0) only when the policy in force says something of an agent."""
    if not report.agents:
        return []
    shown = agent_view.views(report)
    policy = any(view.delegation is not None for view in shown)
    lines = ["**A2A agent cards:**", "", "| Agent | Origin | Card | Signature |" + (" Delegation policy |" if policy else ""),
             "|---|---|---|---|" + ("---|" if policy else "")]
    for view in shown[:MAX_ROWS]:
        lines.append(f"| {_code_cell(view.item)} | {_text(view.origin)} | {_text(view.summary)} | "
                     f"{_text(view.signature or '-')} |" + (f" {_text(view.delegation or '-')} |" if policy else ""))
    if len(shown) > MAX_ROWS:
        lines += ["", f"{len(shown) - MAX_ROWS} more agents are in the JSON report."]
    for view in shown[:MAX_ROWS]:
        if view.unsigned or len(view.checklist) > 1:
            lines += ["", f"{_code(view.item)}:"]
            if view.unsigned:
                lines.append(f"- verified without these members: {_text(', '.join(view.unsigned))}")
            lines += [f"- {_text(step)}" for step in view.checklist if not step.endswith("Re-run the Spellwarden scan")]
    if agent_view.remote_note_applies(report):
        lines += ["", agent_view.remote_note(report)]
    if agent_view.added_note_applies(report):
        lines += ["", agent_view.ADDED_NOTE]
    return lines + [""]


def _lint(report: Report, medium: str = "cli") -> list[str]:
    """Phase 4 batch B spec 11.4: the section "Description lint": one row per note (at most 25), informational; nothing when
    no skill has a note."""
    rows = [(entry.skill, note) for entry in report.lint or () for note in entry.notes]
    left_out = sum(entry.left_out for entry in report.lint or ())
    if not rows and not left_out:
        return []
    lines = [f"**Description lint (informational, never changes the exit code):** {_plural(len(rows) + left_out, 'note')}. "
             f"[What each check means]({tagged(LINT_GUIDE_PAGE, medium, 'description-lint')})", "",
             "| Skill | Check | Note |", "|---|---|---|"]
    for skill, note in rows[:MAX_ROWS]:
        lines.append(f"| {_code_cell(skill)} | {note.id} | {_text(note.message)} |")
    more = len(rows) - MAX_ROWS + left_out if len(rows) > MAX_ROWS else left_out
    if more > 0:
        lines += ["", f"{more} more notes are in the JSON report."]
    return lines + [""]


def _analysis(report: Report, medium: str = "cli") -> list[str]:
    """Phase 4 batch B spec 11.3: the section "Model-assisted analysis" under `--analyze`: one row per skill (at most 25) with
    its status and the categories with an issue; advisory. Since 1.37.0 a second table holds the other kinds (at most 25 rows),
    under a line that names the kinds without a published rate. Nothing without `--analyze`."""
    if report.analysis is None:
        return []
    skills = [entry for entry in report.analysis if "kind" not in entry]
    others = [entry for entry in report.analysis if "kind" in entry]

    def result_of(entry: dict) -> str:
        if entry["status"] != "analyzed" and not read_in_part(entry):
            return f"{entry['status']}: {not_done_why(entry)}"
        issues = [f"{category['id']}{category_confidence(entry, category)}" for category in entry["categories"]
                  if category["verdict"] == "issue"]
        found = "issues: " + ", ".join(issues) if issues else "no issue found by the model"
        if read_in_part(entry):
            found = f"incomplete, read in part ({not_done_why(entry)}): {found}"
        return f"{overall_words(entry)}; {found}" if entry.get("overall") else found

    def label_of(entry: dict) -> list[str]:
        label = analysis_label(entry)
        return [label.removesuffix(".")] if label else []

    lines = [f"**Model-assisted analysis (advisory, its verdicts never change the exit code):** "
             f"[How it works and what it was measured on]({tagged(ANALYZER_GUIDE_PAGE, medium, 'analyzer')})", "",
             "| Skill | Model | Result |", "|---|---|---|"]
    # each part of a cell has the bound of its own, so that a long name or reason never hides the form or what the model was given
    lines += [f"| {_code_cell(entry['skill'])} | {_text(entry['model'])}{_text(analysis_form(entry))} | "
              f"{'; '.join(map(_text, [result_of(entry) + retried(entry), *analysis_given(entry)]))} |"
              for entry in skills[:MAX_ROWS]]
    if len(skills) > MAX_ROWS:
        lines += ["", f"{len(skills) - MAX_ROWS} more skills are in the JSON report."]
    if others:
        unrated = analysis_unrated({entry["kind"] for entry in others})
        lines += ["", f"Beside the skills ({unrated}):" if unrated else "Beside the skills:", "",
                  "| Item | Kind | Model | Result |", "|---|---|---|---|"]
        lines += [f"| {_code_cell(analysis_name(entry))} | {ANALYSIS_KINDS[entry['kind']]} | {_text(entry['model'])} | "
                  f"{'; '.join(map(_text, [result_of(entry) + retried(entry), *label_of(entry), *analysis_not_read(entry)]))} |"
                  for entry in others[:MAX_ROWS]]
        if len(others) > MAX_ROWS:
            lines += ["", f"{len(others) - MAX_ROWS} more items are in the JSON report."]
    return lines + [""]


def _not_admitted(report: Report) -> list[str]:
    """The section of O3 spec 6.10 for the items of the registry gate that failed it: `Request admission` for an item the
    registry does not hold (the link is only ever one under the dashboard address, `connected.run_gate`), the reason
    and the manual's anchor for an item that cannot be judged."""
    registry = (report.connected or {}).get("registry") or {}
    rows = []
    for item in registry.get("items") or ():
        if not item.get("in_scope"):
            continue
        label = f"{_text(str(item.get('name')))} ({_text(str(item.get('kind')))}, {_code(str(item.get('path')))})"
        reason = item.get("reason")
        if item.get("identity") is None and reason in REASON_ANCHORS:
            rows.append(f"- {label}: cannot be judged ([{reason}]({REASONS_PAGE}{REASON_ANCHORS[reason]}))")
        elif item.get("admitted") is False:
            url = item.get("request_url")
            linked = isinstance(url, str) and _LINK.fullmatch(url) is not None
            if item.get("kind") == "agent":  # 1.47.0: a registry administrator adds an agent, so the row says whom to ask
                said = agent_view.NOT_ADMITTED.format(url=_code(str(item.get("name"))))
                rows.append(f"- {said}: [Request admission]({url})" if linked else f"- {said}.")
            else:
                rows.append(f"- {label}: [Request admission]({url})" if linked else f"- {label}: not admitted")
    if not rows:
        return []
    shown = rows[:MAX_ROWS]
    if len(rows) > MAX_ROWS:
        shown.append(f"- and {len(rows) - MAX_ROWS} more in the JSON report")
    return ["**Not admitted in the private registry**", "", *shown, ""]


def connected_section(report: Report) -> str:
    """O3 spec 6.10, a pure function of the report's `connected` block and notices (P28): the lines of the text
    output under a heading, each escaped; a result link only when it is a plain https address; then, when the gate
    produced findings, the section "Not admitted in the private registry". Empty in free mode."""
    lines = connected_lines(report)
    if not lines:
        return ""
    out = ["**Connected mode**", ""]
    for line in lines:
        if line.startswith("Results: "):
            url = line[len("Results: "):]
            out += [f"Results: <{url}>" if _LINK.fullmatch(url) else "Results: see the JSON report", ""]
        else:
            out += [_text(line), ""]
    return "\n".join([*out, *_not_admitted(report)])


def free_mode(report: Report) -> bool:
    """Spec 5.5, public since 1.42.0 (the HTML report's dashboard paragraph asks it too): no connected block, no "Connected mode
    unavailable" line, and no error of connected mode."""
    return connected_section(report) == "" and not any(error.code in CONNECTED_ERRORS for error in report.errors)


def _cut(text: str, *, block: bool) -> str:
    """The report cut at the last line break that leaves room for `_CUT` within `MAX_CHARS`. With the collapsed block (1.28.0,
    spec 5.3) room is left for `_CLOSE` too, and a cut that lands inside the block writes it before `_CUT`, so the cut notice is
    never hidden in a closed block; without the block the cut is 1.27.0's, byte for byte."""
    room = MAX_CHARS - len(_CUT) - (len(_CLOSE) if block else 0)
    kept = text[:text.rfind("\n", 0, room)]
    if block and kept.rfind(_OPEN) > kept.rfind(_CLOSE):
        kept += _CLOSE
    return kept + _CUT


def render(report: Report, links: MarkdownLinks = LOCAL_LINKS) -> str:
    medium = links.medium
    open_findings = report.unsuppressed()
    accepted = len(report.findings) - len(open_findings)
    outside, inside = split_in_tests(open_findings)
    lines = [MARKER, f"**Spellwarden scan {_verdict(report)}.** {_counts(open_findings, accepted, len(inside))}", "",
             *_preset(report, medium)]
    dependency_line = lookup_line(report)
    if dependency_line is not None:  # 1.31.0 (spec 8.4): whole, never `_text`, which cuts at a table cell's length (CELL_MAX)
        lines += [escape.markdown(dependency_line), ""]
    code_line = inspected_line(report)
    if code_line is not None:  # 2.0.0
        lines += [escape.markdown(code_line), ""]
    for notice in report.notices:  # 1.37.0: this report lists no such notice, and what was not looked up must not look clean
        if notice.code in ADVISORY_NOTICES:
            lines += [escape.markdown(notice.message[:1].upper() + notice.message[1:] + "."), ""]
    for notice in report.notices:
        if notice.code == NOT_CLEAN:
            lines += [escape.markdown(_named(notice.message, NOT_CLEAN_MAX) + "."), ""]
    section = connected_section(report)
    if section:
        lines.append(section)
    if report.clients is not None:  # `scan --user` (phase 3 batch 2a spec 11.3)
        lines += ["**Clients:**", "", *(f"- {_text(line)}" for line in client_lines(report)), ""]
    lines += _findings(report, outside, inside, medium) + _instruction_files(report)
    # 1.28.0 (spec 5.3): errors, and since 1.45.0 what was not judged, stay above the collapsed block
    lines += _errors(report) + _not_judged(report) + _not_checked(report) + _in_tests(report, inside, medium)
    lines += _verdicts(report) + _lock(report) + _capabilities(report) + _probes(report) + _agents(report) + _lint(report, medium)
    lines += _analysis(report, medium)
    reviewed_rows = reviewed_view.rows(report)
    baselined = accepted - len(reviewed_rows)  # 1.32.0: the baseline sentence counts the baseline's acceptances only
    if baselined:
        lines += [f"{_plural(baselined, 'accepted finding')} with {'its' if baselined == 1 else 'their'} reasons "
                  f"{'is' if baselined == 1 else 'are'} listed in the baseline file.", ""]
    lines += _reviewed(report, reviewed_rows, medium)
    free = free_mode(report)
    if links.invite and free:
        lines += [dashboard_line(medium), ""]
    if report_forms.shown(report, links.report):  # 1.30.1 (spec 5.2): part of the body, so `SUMMARY_TAIL` still comes last
        lines += [f"{report_forms.REPORT_PROMPT} <{report_forms.REPORT_PAGE}>", ""]
    lines.append(f"Spellwarden {_text(report.scanner_version)}, rules {_text(report.rules_version)}. "
                 f"[What each rule checks]({tagged(RULES_DOCS_PAGE, medium, 'rule-docs')}), [source code]({README_URL})")
    text = escape.log_lines("\n".join(lines) + "\n")
    if len(text) > MAX_CHARS:
        return _cut(text, block=bool(inside) or bool(reviewed_rows))
    if links.badge and free and len(text) + len(SUMMARY_TAIL) <= MAX_CHARS:  # spec 5.7: the whole offer, or none of it
        text += SUMMARY_TAIL
    return text
