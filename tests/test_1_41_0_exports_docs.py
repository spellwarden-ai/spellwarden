"""Engine 1.41.0: the README says what the two new exports do and do not do, in plain English (no em or en dash, no exclamation
mark), and claims no more than was checked."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from spellwarden_scan import baseline_pack, build_export

README = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def paragraph(start: str) -> str:
    text = README[README.index(start):]
    return flat(text[:text.index("\n\n")])


def test_the_readme_names_both_targets_and_the_empty_planned_list():
    text = flat(README)
    assert "`build_export(pack, target, built_at=..., mode=..., pins=None, egress=None)`" in text
    assert "`agentgateway`, `agentcore-policy`, `cloudflare-egress`), and `PLANNED_TARGETS` is empty." in text
    assert "| Id | Rule | Enforced by (1.41.0) |" in README
    assert "Cloudflare sandbox egress, for an organisation with a private registry: hosts admitted when the export was built, HTTP and HTTPS only" in text
    assert "ToolHive, Docker MCP Gateway, agentgateway and AWS AgentCore Policy (deny: the gateway cannot ask a person)" in text


def test_the_agentcore_paragraph_says_what_the_planner_does_and_stops_at():
    text = paragraph("**AWS AgentCore Policy.**")
    for needle in ("Four files:", "cannot deny a tool by a pattern", "Python 3.8 or newer, standard library only",
                   "no redirect is followed and the token is never printed or written", "until you name one to lift with `--forget`",
                   "exit status 2 and nothing written", "nothing is denied until you deploy it and set the policy engine's mode on the gateway to ENFORCE",
                   "as the vendor documents it on 20 December 2026"):
        assert needle in text, needle


def test_the_cloudflare_paragraph_says_what_was_checked_and_what_was_not():
    text = paragraph("**Cloudflare sandbox egress.**")
    for needle in ("Six files:", "never the path", "Cloudflare documents that with `enableInternet: false` all other traffic is denied",
                   "wrangler dev 4.176.0, checked on 20 December 2026", "UDP packets to an IP address left the container, and the export does not stop them",
                   "does not follow the registry: export again when it changes", "runs under Node 24"):
        assert needle in text, needle
    assert "all other traffic is blocked" not in text.lower()


def test_the_new_text_has_no_dash_characters_and_no_exclamation_marks():
    for start in ("**AWS AgentCore Policy.**", "**Cloudflare sandbox egress.**"):
        assert not re.search("[\u2013\u2014!]", paragraph(start))


@pytest.mark.parametrize("name, target", [("agentcore", "agentcore-policy"), ("cloudflare", "cloudflare-egress")])
def test_the_readme_shows_the_baseline_packs_readme_of_each_new_export_equal_to_the_output(name, target):
    start = f"````markdown {name}-readme\n"
    shown = README[README.index(start) + len(start):]
    shown = shown[:shown.index("\n````\n")]
    built = build_export(baseline_pack(), target, built_at="2026-12-01T00:00:00Z")["SPELLWARDEN-README.md"].decode("ascii")
    assert shown == built.rstrip("\n")


def test_the_limits_section_names_the_bounds_of_the_planner_and_the_proxy():
    text = flat(README[README.index("### Limits\n"):README.index("### Settings: `.spellwarden/config.yml`")])
    for needle in ("The policy exports of 1.41.0 follow the same rule", "at most 64 MiB and 100,000 tools",
                   "at most 1,000 pages and 100,000 tools in at most 15 minutes, each request taking at most 30 seconds and each answer at most 64 MiB", "denials over 190,000 bytes or 1,000 policies on one gateway",
                   "more policies than one CloudFormation template holds (498)",
                   "at most 1,000 server addresses and at most 40 port targets", "Admitted but not reachable through this proxy",
                   "counted in the `ignored` field of the proxy's log line, and never allows anything"):
        assert needle in text, needle
    assert not re.search("[\u2013\u2014!]", text)
