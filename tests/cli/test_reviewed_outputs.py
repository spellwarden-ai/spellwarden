"""Reviewed lines in every report (spec 2026-12-07 section 5.5; claims C23 and C16): text, Markdown, HTML, SARIF and CycloneDX show
the review acceptance with the entry id, the note and the docs page; every entry link has its campaign tags before `#rl-nnnn`;
Code Quality lists open findings only; JSON carries `reviewed`."""
from __future__ import annotations

import dataclasses
import json

from html_checks import inert_problems, missing_from_html
from reviewed_lines_helpers import ATTACK, LINE, NOTE, NOTES, SKILL_PATH, use

from spellwarden_scan import Finding, Location, Reviewed, RuleSet
from spellwarden_scan.evidence import fingerprint
from spellwarden_cli.output import codequality, cyclonedx, html, json_out, markdown, sarif, text
from spellwarden_cli.output import reviewed as reviewed_view
from spellwarden_cli.report import LockState, Report, ReportFinding

RULES = RuleSet.baseline()
TITLE = RULES.get("SW-SKL-001").title
PAGE = "https://spellwarden.ai/docs/reviewed-lines"


def finding(line: str, number: int, mark: Reviewed | None = None) -> Finding:
    return Finding("SW-SKL-001", "high", TITLE, Location(SKILL_PATH, number), line, fingerprint("SW-SKL-001", SKILL_PATH, line),
                   reviewed=mark)


def report(*, with_attack: bool = True) -> Report:
    rows = [ReportFinding(finding(LINE, 12, Reviewed("RL-0001", NOTE)), "skills/notes", True, None)]
    if with_attack:
        rows.append(ReportFinding(finding(ATTACK, 14), "skills/notes", False, None))
    return Report(scanner_version="1.32.0", rules_version="2026.12.6", as_of="2026-12-15", fail_on="high", items=(),
                  findings=tuple(rows), probes=(), lock=LockState(), notices=(), errors=(), repo_prefix="", rules=RULES).sorted()


def test_the_link_puts_the_campaign_tags_before_the_anchor():
    assert reviewed_view.link("cli") == f"{PAGE}?utm_source=scanner&utm_medium=cli&utm_campaign=reviewed-lines"
    assert reviewed_view.link("html-report", "RL-0001") == (f"{PAGE}?utm_source=scanner&utm_medium=html-report"
                                                           "&utm_campaign=reviewed-lines#rl-0001")


def test_c23_text_shows_the_entry_the_note_the_count_and_the_last_line(monkeypatch):
    use(monkeypatch, LINE, number=7)
    lines = text.render(report()).splitlines()
    index = lines.index(f"  high SW-SKL-001 {SKILL_PATH}:12 {TITLE} (reviewed line, Spellwarden: RL-0001)")
    assert lines[index + 1] == f"    {NOTE}"
    assert "1 findings (0 critical, 1 high, 0 medium, 0 low), 1 accepted (1 reviewed line); failed at high" in lines
    assert lines[-1] == f"reviewed lines list 7; --no-reviewed counts them: {reviewed_view.link('cli')}"


def test_c23_text_without_a_reviewed_row_has_neither_the_parenthesis_nor_the_last_line(monkeypatch):
    use(monkeypatch, LINE)
    plain = dataclasses.replace(report(), findings=tuple(row for row in report().findings if not row.suppressed))
    rendered = text.render(plain)
    assert "reviewed line" not in rendered and "--no-reviewed" not in rendered


def test_c23_markdown_lists_the_reviewed_rows_in_a_collapsed_block_with_linked_entries(monkeypatch):
    use(monkeypatch, LINE)
    rendered = markdown.render(report(), markdown.MarkdownLinks(medium="gitlab-component"))
    assert "<details>\n<summary>1 finding is a line reviewed by Spellwarden</summary>" in rendered
    entry = reviewed_view.link("gitlab-component", "RL-0001")
    assert f"| `{SKILL_PATH}` | 12 |" in rendered and f"[RL-0001]({entry})" in rendered
    assert "`--no-reviewed` counts them." in rendered and "listed in the baseline file" not in rendered
    table = rendered[:rendered.index("<details>")]
    assert ":12`" not in table and ":14`" in table  # the open table holds the injection only


def test_c23_html_writes_the_reviewed_paragraph_and_its_link_passes_the_inert_checks(monkeypatch):
    use(monkeypatch, LINE)
    rendered = html.render(report())
    assert f'<p class="accepted reviewed">Line reviewed by Spellwarden (RL-0001): {NOTE} <a href="' in rendered
    assert inert_problems(rendered) == []
    assert missing_from_html(rendered, json.loads(json_out.render(report()))) == []


def test_c23_sarif_suppresses_with_the_justification_and_names_the_entry(monkeypatch):
    use(monkeypatch, LINE)
    results = json.loads(sarif.render(report()))["runs"][0]["results"]
    (marked,) = [result for result in results if result.get("suppressions")]
    assert marked["suppressions"] == [{"kind": "external", "justification": f"Line reviewed by Spellwarden (RL-0001): {NOTE}"}]
    assert marked["properties"]["reviewed"] == "RL-0001"


def test_c23_cyclonedx_states_false_positive_with_the_note_and_the_entry(monkeypatch):
    use(monkeypatch, LINE)
    vulnerabilities = json.loads(cyclonedx.render(report()))["vulnerabilities"]
    (accepted,) = [v for v in vulnerabilities if v["analysis"]["state"] != "in_triage"]
    assert accepted["analysis"] == {"state": "false_positive", "detail": NOTE}
    properties = {p["name"]: p["value"] for p in accepted["properties"]}
    assert properties["spellwarden:status"] == "accepted" and properties["spellwarden:reviewed"] == "RL-0001"
    assert properties["spellwarden:reviewed_url"] == reviewed_view.link("cyclonedx", "RL-0001")


def test_c23_code_quality_lists_open_findings_only(monkeypatch):
    use(monkeypatch, LINE)
    issues = json.loads(codequality.render(report()))
    assert [issue["location"]["lines"]["begin"] for issue in issues] == [14]


def test_c16_every_format_of_a_scan_shows_the_mark(make_repo, run_cli, tmp_path, monkeypatch):
    use(monkeypatch, LINE)
    repo = make_repo(tmp_path / "repo", {SKILL_PATH: "---\nname: notes\ndescription: Keeps notes.\nversion: 1.0.0\nlicense: MIT\n"
                                                     "---\n\nThe sentence below is the one to quote back.\n" + LINE + "\n"})
    argv = ["scan", str(repo), "--no-telemetry", "--as-of", "2026-12-15"]
    for fmt in ("text", "json", "sarif", "markdown", "html"):
        argv += ["--format", fmt, "--output", str(tmp_path / fmt)]
    code, _out, err = run_cli(argv)
    assert code == 0, err
    read = {fmt: (tmp_path / fmt).read_text(encoding="utf-8") for fmt in ("text", "json", "sarif", "markdown", "html")}
    assert "(reviewed line, Spellwarden: RL-0001)" in read["text"]
    assert json.loads(read["json"])["findings"][0]["reviewed"] == {"id": "RL-0001", "note": NOTE}
    assert "Line reviewed by Spellwarden (RL-0001)" in read["sarif"] and "reviewed by Spellwarden</summary>" in read["markdown"]
    assert 'class="accepted reviewed"' in read["html"]
    assert NOTES  # the helper skill stays the canonical one; this test adds a pointing line of ours above it
