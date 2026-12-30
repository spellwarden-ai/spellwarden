"""What the reports say about an A2A agent the private registry does not admit (SW-REG-004): the line in the text report, the row
in the Markdown report, the second sentence of the note on remote agents, and its place in a signed statement."""
from __future__ import annotations

import dataclasses
import json
from datetime import date

import pytest
from a2a_cards import card_bytes, clean_card
from a2a_wire import Wire
from conftest import CHECK_PATH, policy_answer, write_tree
from test_1_42_0_html_dashboard import CONNECTED
from test_a2a_outputs import HOSTILE, agent_of, report_of
from test_attestation_output import by_subject
from test_connected_agents import TEMPLATE, answering, config, request_repo
from test_connected_gate import checks, env_of, serve

from spellwarden_scan import CardOrigin
from spellwarden_scan.gate import NOT_ADMITTED, gate_finding

from spellwarden_cli import run
from spellwarden_cli.output import FORMATS, agents as agent_view
from spellwarden_cli.report import AgentReport, Report, ReportFinding
from spellwarden_cli.settings import A2a, Settings

CONFIG = ".spellwarden/config.yml"
AGENT = "https://agent.example.com/"
LINK = ("https://dash.spellwarden.ai/acme/a2a-agents?add=1&url="
        "https%3A%2F%2Fagent.example.com%2F.well-known%2Fagent-card.json")
SAYS = "A2A agent not admitted in the private registry: "
ASK = ". Ask a registry administrator to add it"
ACCEPTED = {"reason": "reviewed by hand", "added": "2026-12-01", "expires": "2027-01-01"}
FIRST = "Findings on remote agents do not fail a pull or merge request; they fail the default-branch run."
SECOND = "SW-REG-004 is the exception: it counts on a pull or merge request too."
SCAN_FORMATS = ("text", "markdown", "html", "json", "sarif", "gitlab-codequality", "cyclonedx")


def refusal(name: str = AGENT, *, identity: str = "a" * 64, accepted: bool = False) -> ReportFinding:
    """The finding the gate makes for a refused agent: its evidence masks the name, its item holds it."""
    finding = gate_finding("agent", CONFIG, None, name, identity, NOT_ADMITTED)
    return ReportFinding(finding, f"a2a-agent:{name}", suppressed=accepted, baseline=ACCEPTED if accepted else None)


def entry(name: str = AGENT, link: object = LINK, *, kind: str = "agent", **more) -> dict:
    return {"kind": kind, "path": CONFIG, "name": name, "identity": "a" * 64, "in_scope": True, "admitted": False,
            "request_url": link, **more}


def registry_of(*items: dict) -> dict:
    return {"gate": True, "scope": "all", "scope_applied": "all", "stdio": True, "plugins": True, "checked": len(items),
            "not_admitted": sum(item["admitted"] is False for item in items), "unidentified": 0, "out_of_scope": 0,
            "items": list(items)}


def gated(report: Report, *items: dict) -> Report:
    """`report` as a connected run leaves it, with `items` in its registry block."""
    return dataclasses.replace(report, connected={**CONNECTED, "registry": registry_of(*items)})


def lines_with(report: Report, words: str, fmt: str = "text") -> list[str]:
    return [line for line in FORMATS[fmt](report).splitlines() if words in line]


# --- text -------------------------------------------------------------------------------------------------------------------

def test_text_says_under_the_finding_whom_to_ask_and_where():
    lines = FORMATS["text"](gated(report_of(findings=[refusal()]), entry())).splitlines()
    at = next(number for number, line in enumerate(lines) if line.startswith("  high SW-REG-004 "))
    assert lines[at + 1] == f"    {SAYS}{AGENT}{ASK}: {LINK}"
    assert len([line for line in lines if SAYS in line]) == 1


def test_text_takes_the_name_from_the_item_when_the_evidence_masks_it():
    name = "https://agents.example.com/agents/billing-reconciliation-service/v2/card.json"
    finding = refusal(name)
    assert name not in finding.finding.evidence  # the case this is about
    assert lines_with(gated(report_of(findings=[finding]), entry(name)), SAYS) == [f"    {SAYS}{name}{ASK}: {LINK}"]


@pytest.mark.parametrize("other", [
    {"admitted": True, "request_url": None}, {"admitted": None, "in_scope": False, "request_url": None},
    {"admitted": False, "in_scope": False, "request_url": "https://dash.spellwarden.ai/acme/other"},
    {"kind": "server", "request_url": "https://dash.spellwarden.ai/acme/other"},
    {"name": "https://other.example.com/", "request_url": "https://dash.spellwarden.ai/acme/other"}])
def test_text_takes_the_link_of_the_refused_agent_in_scope_not_of_another_item_before_it(other):
    report = gated(report_of(findings=[refusal()]), {**entry(), **other}, entry())
    assert lines_with(report, SAYS) == [f"    {SAYS}{AGENT}{ASK}: {LINK}"]


@pytest.mark.parametrize("connected", [
    None, {**CONNECTED, "registry": None}, {**CONNECTED, "registry": registry_of()},
    {**CONNECTED, "registry": registry_of(entry(link=None))},
    {**CONNECTED, "registry": registry_of(entry("https://other.example.com/"))}])
def test_text_without_a_link_ends_with_the_sentence(connected):
    report = dataclasses.replace(report_of(findings=[refusal()]), connected=connected)
    assert lines_with(report, SAYS) == [f"    {SAYS}{AGENT}{ASK}."]


def test_text_says_nothing_more_under_an_accepted_finding():
    report = gated(report_of(findings=[refusal(accepted=True)]), entry())
    assert lines_with(report, "SW-REG-004") and not lines_with(report, SAYS)


# --- Markdown ---------------------------------------------------------------------------------------------------------------

def test_markdown_has_a_row_with_the_request_link():
    markdown = FORMATS["markdown"](gated(report_of(findings=[refusal()]), entry()))
    assert f"**Not admitted in the private registry**\n\n- {SAYS}`{AGENT}`{ASK}: [Request admission]({LINK})\n" in markdown


@pytest.mark.parametrize("link", [None, 7, "", "http://dash.spellwarden.ai/x", "https://dash.spellwarden.ai/x) [y](z"])
def test_markdown_without_a_usable_link_ends_with_the_sentence(link):
    assert lines_with(gated(report_of(findings=[refusal()]), entry(link=link)), SAYS, "markdown") == [f"- {SAYS}`{AGENT}`{ASK}."]


def test_markdown_has_no_row_for_an_agent_that_is_admitted_or_out_of_scope():
    markdown = FORMATS["markdown"](gated(report_of(), entry(admitted=True, link=None), entry(in_scope=False, admitted=None)))
    assert "Not admitted in the private registry" not in markdown and SAYS not in markdown


def test_markdown_says_why_an_agent_without_an_identity_cannot_be_judged():
    unresolved = entry("https://[fe80::1%25eth0]/", None, identity=None, admitted=None, reason="unresolved")
    [row] = lines_with(gated(report_of(), unresolved), "cannot be judged", "markdown")
    assert row == ("- https://\\[fe80::1%25eth0\\]/ (agent, `.spellwarden/config.yml`): cannot be judged "
                   "([unresolved](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/connected-mode.md#gate-reason-unresolved))")


def test_markdown_keeps_the_rows_of_every_other_kind():
    rows = [entry(kind, LINK if number % 2 else None, kind=kind, path=f"p/{kind}")
            for number, kind in enumerate(("skill", "server", "stdio", "plugin", "marketplace"))]
    markdown = FORMATS["markdown"](gated(report_of(), *rows))
    assert ("**Not admitted in the private registry**\n\n"
            "- skill (skill, `p/skill`): not admitted\n"
            f"- server (server, `p/server`): [Request admission]({LINK})\n"
            "- stdio (stdio, `p/stdio`): not admitted\n"
            f"- plugin (plugin, `p/plugin`): [Request admission]({LINK})\n"
            "- marketplace (marketplace, `p/marketplace`): not admitted\n") in markdown


# --- names a contributor chose ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("link", [LINK, None])
def test_a_hostile_name_is_escaped_in_both(link):
    name = f"https://agent.example.com/{{url}}/{HOSTILE}"
    report = gated(report_of(findings=[refusal(name)]), entry(name, link))
    [line] = lines_with(report, SAYS)
    tail = f"{ASK}: {link}" if link else f"{ASK}."
    shown = "https://agent.example.com/{url}/a\\tb\\nc\\x1b[31m|`x``<script>@channel\\u{202E}.sh"
    assert line == f"    {SAYS}{shown}{tail}"
    [row] = lines_with(report, SAYS, "markdown")
    tail = f"{ASK}: [Request admission]({link})" if link else f"{ASK}."
    assert row == f"- {SAYS}```{shown}```{tail}"  # a fence longer than any run of backticks inside: all of it is literal


def test_a_hostile_link_is_escaped_in_text():
    [line] = lines_with(gated(report_of(findings=[refusal()]), entry(link="https://x/\x1b[31m\u202e\n::error::x")), SAYS)
    assert line == f"    {SAYS}{AGENT}{ASK}: https://x/\\x1b[31m\\u{{202E}}\\n::error::x"


# --- the note on remote agents ----------------------------------------------------------------------------------------------

def remote_agent(*, counts: bool) -> AgentReport:
    return agent_of(card_bytes(clean_card()), AGENT, source="remote", counts=counts,
                    origin=CardOrigin("remote", "well_known", AGENT, AGENT + ".well-known/agent-card.json"))[0]


NOTE_LINE = {"text": "  {}", "markdown": "{}", "html": "<p>{}</p>"}


@pytest.mark.parametrize("fmt", NOTE_LINE)
def test_the_note_names_the_exception_only_beside_an_open_refusal(fmt):
    def notes(report: Report) -> list[str]:
        return [line for line in FORMATS[fmt](report).splitlines() if FIRST in line or SECOND in line]

    exempt = remote_agent(counts=False)
    alone = [NOTE_LINE[fmt].format(FIRST)]
    assert notes(report_of(exempt, findings=[refusal()])) == [NOTE_LINE[fmt].format(f"{FIRST} {SECOND}")]
    assert notes(report_of(exempt)) == alone
    assert notes(report_of(exempt, findings=[refusal(accepted=True)])) == alone
    other = refusal()
    other = dataclasses.replace(other, finding=dataclasses.replace(other.finding, rule_id="SW-REG-002"))
    assert notes(report_of(exempt, findings=[other])) == alone
    assert notes(report_of(remote_agent(counts=True), findings=[refusal()])) == []


def test_the_texts_of_the_note():
    assert (agent_view.REMOTE_NOTE, agent_view.REMOTE_NOTE_GATE) == (FIRST, SECOND)
    assert agent_view.NOT_ADMITTED == SAYS + "{url}" + ASK


# --- every format -----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("fmt", SCAN_FORMATS)
@pytest.mark.parametrize("connected", [None, {**CONNECTED, "registry": registry_of()}])
def test_every_format_takes_a_refusal_whose_agent_is_in_no_list(fmt, connected):
    out = FORMATS[fmt](dataclasses.replace(report_of(findings=[refusal()]), connected=connected))
    assert "SW-REG-004" in out
    if fmt in ("json", "sarif", "gitlab-codequality", "cyclonedx"):
        json.loads(out)


@pytest.mark.parametrize("fmt", SCAN_FORMATS)
def test_no_format_says_a_word_of_it_without_a_refusal(fmt):
    agent, findings = agent_of(card_bytes(clean_card()), "card/agent-card.json")
    other = refusal()
    other = dataclasses.replace(other, finding=dataclasses.replace(other.finding, rule_id="SW-REG-002"), item="docs")
    out = FORMATS[fmt](gated(report_of(agent, remote_agent(counts=False), findings=[*findings, other]),
                             entry("docs", kind="server")))
    assert SAYS not in out and SECOND not in out


# --- signed statements ------------------------------------------------------------------------------------------------------

def probed(tmp_path, monkeypatch) -> Report:
    """A scan that fetched one agent's card and kept what a statement needs."""
    Wire(monkeypatch, {AGENT + ".well-known/agent-card.json": (200, {"Content-Type": "application/json"}, card_bytes(clean_card()))})
    root = write_tree(tmp_path / "repo", {"README.md": "x\n"})
    return run.scan(run.ScanOptions(root=str(root), settings=Settings(probe=True, a2a=A2a(agents=(AGENT,))),
                                    as_of=date(2026, 12, 21), env={}, attestation=True))


def statement_of(report: Report, *more: ReportFinding) -> dict:
    kept = dataclasses.replace(report.attestation, findings=(*report.attestation.findings, *more))
    return json.loads(FORMATS["attestation"](dataclasses.replace(report, attestation=kept)))


@pytest.mark.parametrize(("accepted", "state"), [(False, "open"), (True, "accepted")])
def test_a_statement_files_no_refusal_on_the_agents_card(accepted, state, tmp_path, monkeypatch):
    report = probed(tmp_path, monkeypatch)
    before, after = statement_of(report), statement_of(report, refusal(accepted=accepted))
    subject = f"agent-card:{AGENT}"
    assert by_subject(before, subject)["rules"]  # the card has findings of its own, and keeps them
    assert by_subject(after, subject) == by_subject(before, subject)
    was, now = before["predicate"]["outside_items"], after["predicate"]["outside_items"]
    assert now == {**was, f"{state}_counts": {**was[f"{state}_counts"], "high": was[f"{state}_counts"]["high"] + 1}}


def test_a_statement_files_the_other_gate_rules_where_it_did(tmp_path, monkeypatch):
    report = probed(tmp_path, monkeypatch)
    row = refusal()
    row = dataclasses.replace(row, finding=dataclasses.replace(row.finding, rule_id="SW-REG-003"))
    before, after = statement_of(report), statement_of(report, row)
    subject = f"agent-card:{AGENT}"
    assert by_subject(after, subject)["open_counts"]["high"] == by_subject(before, subject)["open_counts"]["high"] + 1
    assert after["predicate"]["outside_items"] == before["predicate"]["outside_items"]


# --- through the command ----------------------------------------------------------------------------------------------------

def test_a_run_says_whom_to_ask_and_that_the_refusal_counts_on_a_request(make_repo, run_cli, tmp_path, api_double):
    """Two addresses that differ only in their query have one name: the link is the refused one's, whichever comes first."""
    fake, _ = api_double
    shown = "https://cards.example.net/v1/card.json"
    listed = config(f"{shown}?tenant=blue", f"{shown}?tenant=gold")
    repo, env = request_repo(make_repo, tmp_path, listed, None)
    link = f"{TEMPLATE}https%3A%2F%2Fcards.example.net%2Fv1%2Fcard.json"
    expected = {"text": f"    {SAYS}{shown}{ASK}: {link}", "markdown": f"- {SAYS}`{shown}`{ASK}: [Request admission]({link})"}
    for links in ((None, TEMPLATE), (TEMPLATE, None)):
        for fmt, line in expected.items():
            serve(fake, policy=policy_answer([], gate={"agents": True, "scope": "all"}))
            fake.script("POST", CHECK_PATH, 200, answering(*links))
            code, out, err = run_cli(["scan", str(repo), "--format", fmt, "--no-telemetry"], env=env)
            assert code == 1, err
            assert [row for row in out.splitlines() if SAYS in row] == [line]
            assert [row.strip() for row in out.splitlines() if FIRST in row] == [f"{FIRST} {SECOND}"]


def test_the_statement_of_a_run_has_the_same_items_whether_or_not_the_gate_refuses_the_agent(make_repo, run_cli, tmp_path, api_double,
                                                                                            monkeypatch):
    fake, _ = api_double
    Wire(monkeypatch, {AGENT + ".well-known/agent-card.json": (200, {"Content-Type": "application/json"}, card_bytes(clean_card()))})
    repo = make_repo(tmp_path / "repo", {CONFIG: config(AGENT)})
    statements = {}
    for on in (False, True):
        fake.requests.clear()
        serve(fake, policy=policy_answer([], gate={"agents": on}))
        if on:
            fake.script("POST", CHECK_PATH, 200, answering(TEMPLATE))
        target = tmp_path / f"statement-{on}.json"
        code, _out, err = run_cli(["scan", str(repo), "--format", "attestation", "--output", str(target), "--no-telemetry", "--probe"],
                                  env=env_of())
        assert (code, len(checks(fake))) == ((1, 1) if on else (0, 0)), err
        statements[on] = json.loads(target.read_text(encoding="utf-8"))
    off, on = statements[False]["predicate"], statements[True]["predicate"]
    assert by_subject(statements[False], f"agent-card:{AGENT}")["rules"]  # the card was read and has findings of its own
    assert on["items"] == off["items"]
    was = off["outside_items"]
    assert on["outside_items"] == {**was, "open_counts": {**was["open_counts"], "high": was["open_counts"]["high"] + 1}}
