"""Engine 1.42.0 (the dashboard paragraph of the HTML report): one paragraph that invites to the Spellwarden dashboard, written when
the run may invite (no `--no-invite`) and the report is in free mode, whatever the verdict, directly before the report-forms
paragraph; a renderer called without the keyword writes the 1.41.0 bytes; the address is the one fixed, tagged sign-up page whatever
the CI service; `scan --user` writes none; and the link contract of the HTML tests widens by exactly this one address."""
from __future__ import annotations

import dataclasses
import json
import re

import pytest
from golden_dashboard import HTML_LINE, without_dashboard
from homes import isolate, make_home
from html_checks import DASHBOARD_LINK, inert_problems
from test_markdown_links_command import github_push

from spellwarden_scan import RULES_VERSION, RuleSet, __version__

from spellwarden_cli.output import FORMATS, html, markdown
from spellwarden_cli.output.report_link import REPORT_PAGE, REPORT_PROMPT
from spellwarden_cli.report import LockState, Notice, Report

FILES = {".mcp.json": json.dumps({"mcpServers": {"plain": {"url": "http://mcp.example.com/mcp"}}}, indent=2)}
SOURCE_LINK = DASHBOARD_LINK.replace("&", "&amp;")
FORMS_LINE = f'<p class="report-it">{REPORT_PROMPT} <a href="{REPORT_PAGE}">{REPORT_PAGE}</a></p>\n'
GITLAB_PUSH = {"CI": "true", "GITLAB_CI": "true", "CI_PIPELINE_SOURCE": "push", "CI_PROJECT_ID": "42"}
CONNECTED = {"credential": "oidc", "org": {"slug": "acme", "name": "Acme"},
             "run": {"identity": "github:github.com/acme/tools", "scope": "", "kind": "default_branch", "event": "push"},
             "policy": {"source": "org_rules", "chosen_by": "organisation", "pack_id": "a" * 32, "version": "1.57",
                        "sha256": "b" * 64, "org_rule_ids": ["SW-ORG-001"], "skipped": [], "pack_name": "Organisation rules",
                        "registry_name": "acme", "gate": {"enabled": False, "scope": "changed", "stdio": True, "plugins": True}},
             "registry": None, "upload": None}


def report(**more) -> Report:
    base = Report(scanner_version=__version__, rules_version=RULES_VERSION, as_of="2026-12-21", fail_on="high", items=(),
                  findings=(), probes=(), lock=LockState(), notices=(), errors=(), repo_prefix="", rules=RuleSet.baseline())
    return dataclasses.replace(base, **more)


def scan(run_cli, repo, out, *extra: str, env: dict | None = None) -> str:
    argv = ["scan", str(repo), "--as-of", "2026-12-21", "--no-telemetry", "--no-probe", *extra,
            "--format", "html", "--output", str(out / "report.html")]
    run_cli(argv, env=env)
    return (out / "report.html").read_text(encoding="utf-8")


def test_1_the_paragraph_is_written_once_directly_before_the_report_forms_paragraph():
    page = html.render(report(), report_link=True, invite=True)
    assert page.count(HTML_LINE) == 1 and page.count('class="dashboard"') == 1
    assert HTML_LINE + FORMS_LINE + "</main>\n" in page


def test_1_without_the_report_forms_paragraph_it_is_directly_before_the_end_of_the_main_element():
    page = html.render(report(), invite=True)
    assert page.count(HTML_LINE) == 1 and HTML_LINE + "</main>\n" in page and REPORT_PAGE not in page


def test_2_without_the_invitation_there_is_no_paragraph():
    for page in (html.render(report()), html.render(report(), invite=False), html.render(report(), report_link=True)):
        assert 'class="dashboard"' not in page and "dash.spellwarden.ai" not in page


def test_3_a_connected_report_has_no_paragraph():
    page = html.render(dataclasses.replace(report(), connected=CONNECTED), invite=True)
    assert 'class="dashboard"' not in page


def test_3_an_error_of_connected_mode_leaves_the_paragraph_out_and_another_error_keeps_it():
    refused = dataclasses.replace(report(), errors=(Notice("connected_key_invalid", "", "Refused."),))
    assert 'class="dashboard"' not in html.render(refused, invite=True)
    incomplete = dataclasses.replace(report(), errors=(Notice("time_limit", "", "Stopped."),))
    assert html.render(incomplete, invite=True).count(HTML_LINE) == 1


def test_4_the_command_writes_the_paragraph_and_no_invite_leaves_it_out(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", FILES)
    page = scan(run_cli, repo, tmp_path / "out")
    assert page.count(HTML_LINE) == 1 and HTML_LINE + FORMS_LINE in page
    assert inert_problems(page) == []
    hidden = scan(run_cli, repo, tmp_path / "hidden", "--no-invite")
    assert 'class="dashboard"' not in hidden and 'href="https://dash.' not in hidden
    assert without_dashboard("report.html", page) == page.replace(HTML_LINE, "")


def test_6_the_address_is_the_tagged_sign_up_page_with_plain_tokens_and_the_same_in_every_environment(make_repo, run_cli, tmp_path):
    assert html.DASHBOARD_PAGE == markdown.tagged(markdown.SIGNUP_PAGE, "html-report", "dashboard") == DASHBOARD_LINK
    repo = make_repo(tmp_path / "repo", FILES)
    pages = [scan(run_cli, repo, tmp_path / "local"), scan(run_cli, repo, tmp_path / "pushed", env=github_push(tmp_path)),
             scan(run_cli, repo, tmp_path / "gitlab", env=GITLAB_PUSH)]
    for page in pages:
        addresses = re.findall(r'href="(https://dash\.[^"]*)"', page)
        assert addresses == [SOURCE_LINK]
        values = re.findall(r"utm_[a-z]+=([^&;\"]*)", addresses[0])
        assert len(values) == 3 and all(re.fullmatch(r"[a-z0-9._-]{1,64}", value) for value in values)
    assert pages[0] == pages[1] == pages[2]


def test_7_a_renderer_called_without_the_keyword_writes_the_1_41_0_bytes():
    plain = html.render(report())
    assert FORMATS["html"](report()) == plain == html.render(report(), invite=False)
    assert html.render(report(), invite=True).replace(HTML_LINE, "", 1) == plain


@pytest.mark.parametrize("changed", [DASHBOARD_LINK.replace("campaign=dashboard", "campaign=dashboard2"),
                                     DASHBOARD_LINK + "&x=1", "https://dash.spellwarden.ai/login"])
def test_8_a_changed_address_is_exactly_one_problem(changed, make_repo, run_cli, tmp_path):
    page = scan(run_cli, make_repo(tmp_path / "repo", FILES), tmp_path / "out")
    assert inert_problems(page) == []
    tampered = page.replace(f'href="{SOURCE_LINK}"', f'href="{changed.replace("&", "&amp;")}"')
    assert tampered != page and inert_problems(tampered) == [f"link to {changed!r}"]


def test_9_scan_user_has_no_dashboard_paragraph_and_keeps_the_report_forms(run_cli, tmp_path, monkeypatch):
    env = isolate(monkeypatch, make_home(tmp_path, "linux"), "linux")
    _, page, _ = run_cli(["scan", "--user", "--as-of", "2026-12-21", "--format", "html"], env=env)
    assert page.startswith("<!doctype html>") and 'class="dashboard"' not in page and FORMS_LINE in page
    _, hidden, _ = run_cli(["scan", "--user", "--as-of", "2026-12-21", "--format", "html", "--no-invite"], env=env)
    assert 'class="dashboard"' not in hidden and "issues/new/choose" not in hidden
