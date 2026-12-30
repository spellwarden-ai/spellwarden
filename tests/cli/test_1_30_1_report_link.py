"""Engine 1.30.1 (spec 5.2, Part B; claims B1 to B5): the text, Markdown and HTML reports end their findings with one line that
links the report forms of the public repository ("False alarm or miss? Report it:"), at the place the spec names, once; JSON,
SARIF, Code Quality and CycloneDX never hold it; `--no-invite` hides it in all three, `--quiet` does not, an inventory never has it;
the Markdown badge offer still comes last and `comment_body` still removes it; a renderer called without the keyword writes the
1.30.0 bytes; and the HTML report's link contract widens by exactly this one address."""
from __future__ import annotations

import json

import pytest
from homes import isolate, make_home
from html_checks import inert_problems

from spellwarden_scan import RULES_VERSION, RuleSet, __version__

from spellwarden_cli.output import html, markdown, text
from spellwarden_cli.output.report_link import REPORT_PAGE, REPORT_PROMPT, shown
from spellwarden_cli.report import LockState, Report

pytestmark = pytest.mark.usefixtures("fails_at_high")

FILES = {".mcp.json": json.dumps({"mcpServers": {"plain": {"url": "http://mcp.example.com/mcp"}}}, indent=2)}
TEXT_LINE = "False alarm or miss? Report it: https://github.com/spellwarden-ai/spellwarden/issues/new/choose"
MARKDOWN_LINE = "False alarm or miss? Report it: <https://github.com/spellwarden-ai/spellwarden/issues/new/choose>"
HTML_LINE = ('<p class="report-it">False alarm or miss? Report it: <a href="https://github.com/spellwarden-ai/spellwarden/issues/'
             'new/choose">https://github.com/spellwarden-ai/spellwarden/issues/new/choose</a></p>')
OTHERS = (("json", "report.json"), ("sarif", "report.sarif"), ("gitlab-codequality", "gl-code-quality-report.json"),
          ("cyclonedx", "report.cdx.json"))
HUMAN = (("text", "report.txt"), ("markdown", "report.md"), ("html", "report.html"))


def scan(run_cli, repo, out, *extra: str) -> dict[str, str]:
    argv = ["scan", str(repo), "--as-of", "2026-12-04", "--no-telemetry", "--no-probe", *extra]
    for fmt, name in (*HUMAN, *OTHERS):
        argv += ["--format", fmt, "--output", str(out / name)]
    run_cli(argv)
    return {name: (out / name).read_text(encoding="utf-8") for _, name in (*HUMAN, *OTHERS)}


def report(user: str | None = None) -> Report:
    return Report(scanner_version=__version__, rules_version=RULES_VERSION, as_of="2026-12-04", fail_on="high", items=(),
                  findings=(), probes=(), lock=LockState(), notices=(), errors=(), repo_prefix="", rules=RuleSet.baseline(),
                  user=user)


def test_the_constants_are_the_owner_approved_words():
    assert (REPORT_PROMPT, REPORT_PAGE) == ("False alarm or miss? Report it:",
                                            "https://github.com/spellwarden-ai/spellwarden/issues/new/choose")
    assert "utm_" not in REPORT_PAGE


def test_b1_each_human_report_holds_the_line_once_at_its_place_and_no_other_format_does(make_repo, run_cli, tmp_path):
    written = scan(run_cli, make_repo(tmp_path / "repo", FILES), tmp_path / "out")
    lines = written["report.txt"].rstrip("\n").split("\n")
    assert written["report.txt"].count(TEXT_LINE) == 1 and lines[-1] == TEXT_LINE and lines[-2].endswith("failed at high")
    md = written["report.md"].split("\n")
    assert written["report.md"].count(MARKDOWN_LINE) == 1
    at = md.index(MARKDOWN_LINE)
    assert md[at + 1] == "" and md[at + 2].startswith(f"Spellwarden {__version__}, rules ") and md[at - 2].startswith(
        "**Spellwarden dashboard:**")
    page = written["report.html"]
    assert page.count(HTML_LINE) == 1 and page.index(HTML_LINE) < page.index("</main>")
    assert page.split("\n")[page.split("\n").index(HTML_LINE) + 1] == "</main>"
    for _, name in OTHERS:
        assert "issues/new/choose" not in written[name], name


def test_b2_no_invite_hides_it_quiet_does_not(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", FILES)
    hidden = scan(run_cli, repo, tmp_path / "hidden", "--no-invite")
    quiet = scan(run_cli, repo, tmp_path / "quiet", "--quiet")
    for _, name in HUMAN:
        assert "issues/new/choose" not in hidden[name], name
        assert REPORT_PAGE in quiet[name], name


def test_b2_scan_user_shows_it_and_the_inventory_never(run_cli, tmp_path, monkeypatch):
    env = isolate(monkeypatch, make_home(tmp_path, "linux"), "linux")
    _, judged, _ = run_cli(["scan", "--user", "--as-of", "2026-11-14"], env=env)
    assert judged.count(TEXT_LINE) == 1
    _, hidden, _ = run_cli(["scan", "--user", "--as-of", "2026-11-14", "--no-invite"], env=env)
    assert TEXT_LINE not in hidden
    _, inventory, _ = run_cli(["scan", "--user", "--inventory", "--as-of", "2026-11-14"], env=env)
    assert TEXT_LINE not in inventory


def test_b2_shown_needs_the_switch_and_a_judging_report():
    assert shown(report(), True) and not shown(report(), False)
    assert shown(report("scan"), True) and not shown(report("inventory"), True)


def test_b3_the_badge_offer_still_comes_last_and_the_comment_keeps_the_line():
    links = markdown.MarkdownLinks(medium="github-action", invite=True, badge=True, report=True)
    written = markdown.render(report(), links)
    assert written.endswith(markdown.SUMMARY_TAIL) and written.count(MARKDOWN_LINE) == 1
    comment = markdown.comment_body(written)
    assert not comment.endswith(markdown.SUMMARY_TAIL) and MARKDOWN_LINE in comment
    assert comment.rstrip("\n").split("\n")[-1].startswith(f"Spellwarden {__version__}, rules ")


def test_b3_a_report_over_the_cap_is_cut_as_before(monkeypatch):
    monkeypatch.setattr(markdown, "MAX_CHARS", 400)
    links = markdown.MarkdownLinks(invite=True, report=True)
    written = markdown.render(report(), links)
    assert written.endswith("The JSON and SARIF reports hold everything.\n") and len(written) <= 400


@pytest.mark.parametrize("render", [text.render, html.render])
def test_b4_a_renderer_called_without_the_keyword_writes_the_1_30_0_bytes(render):
    plain = render(report())
    assert REPORT_PAGE not in plain and render(report(), report_link=False) == plain
    with_line = render(report(), report_link=True)
    line = TEXT_LINE + "\n" if render is text.render else HTML_LINE + "\n"
    assert with_line.count(line) == 1 and with_line.replace(line, "", 1) == plain


def test_b4_markdown_without_the_switch_is_1_30_0_s():
    assert REPORT_PAGE not in markdown.render(report()) and REPORT_PAGE not in markdown.render(report(), markdown.LOCAL_LINKS)
    with_line = markdown.render(report(), markdown.MarkdownLinks(report=True))
    assert with_line.replace(MARKDOWN_LINE + "\n\n", "", 1) == markdown.render(report())


def test_b5_the_html_contract_widens_by_exactly_the_one_address(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", FILES)
    page = scan(run_cli, repo, tmp_path / "out")["report.html"]
    assert inert_problems(page) == []
    for changed in (REPORT_PAGE[:-1] + "x", REPORT_PAGE + "?a=b", "https://example.com/x"):
        assert inert_problems(page.replace(f'href="{REPORT_PAGE}"', f'href="{changed}"')) == [f"link to {changed!r}"], changed
    hidden = scan(run_cli, repo, tmp_path / "hidden", "--no-invite")["report.html"]
    assert 'href="https://github.com' not in hidden
