"""Engine 1.31.0 spec section 10 and claim B18, the P6-11 half (tests/test_readme_guard.py holds the P6-12 half): the README has
the "Spellwarden at runtime" table with the threats (five, and since 1.47.0 a call between agents) and the six controls a team still needs, the agentgateway export's
paragraph, why mcp-context-protector, iron-proxy and Pipelock are not export targets, the agentgateway step of the release
check, and the CHANGELOG has the P6-11 sub-section under the one 1.31.0 heading, after P6-13 and before P6-12. Plain English: no
em dash, no en dash, no exclamation mark in the new text."""
from __future__ import annotations

from pathlib import Path

from spellwarden_scan import baseline_pack, build_export
from spellwarden_scan.exports import agentgateway

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
RUNTIME = "## Spellwarden at runtime"
THREATS = ("An instruction arriving in a tool result or a web page in the middle of a session",
           "A key leaking in the middle of a session", "A server changing a tool after approval", "A destructive operation",
           "An agent calling an agent it should not", "A server reaching an unexpected host")
CONTROLS = ("human approval for destructive operations", "restricted file and shell permissions", "network restrictions",
            "separate credentials for agents", "audit logs", "backups")


def flat(text: str) -> str:
    return " ".join(text.split())


def between(start: str, end: str) -> str:
    begin = README.index(start)
    return README[begin:README.index(end, begin)]


def paragraph(start: str) -> str:
    begin = README.index(start)
    return flat(README[begin:README.index("\n\n", begin)])


def plain(text: str) -> None:
    for character in ("—", "–", "!"):
        assert character not in text, character


def p6_11() -> str:
    return CHANGELOG[CHANGELOG.index("### P6-11: exports for runtime wrappers"):CHANGELOG.index("### P6-12: spellwarden guard")]


def test_the_runtime_section_follows_the_scope_and_holds_the_six_threats_and_the_six_controls():
    assert README.index("## What it checks and what it does not") < README.index(RUNTIME) < README.index("## Report a miss")
    section = between(RUNTIME, "## Report a miss")
    rows = [line for line in section.splitlines() if line.startswith("| ") and not line.startswith("| Threat")]
    assert "| Threat | What of Spellwarden enforces it, and where | What a team still needs beside it |" in section
    assert [row.split(" | ")[0].removeprefix("| ") for row in rows] == list(THREATS)
    needed = " ".join(row.rsplit(" | ", 1)[1].lower() for row in rows)
    for control in CONTROLS:
        assert control in needed, control
    text = flat(section)
    for needle in ("with the agentgateway export, the guard as a stdio target's command",
                   "the ToolHive, Docker MCP Gateway, agentgateway and AWS AgentCore Policy exports deny the tool",  # 1.41.0: AgentCore joins them
                   "a call by name to a withheld tool is not refused",
                   "elsewhere nothing of Spellwarden at run time",  # 1.41.0: the Cloudflare export is the run-time part for a sandbox on Cloudflare
                   "Nothing of Spellwarden inspects tool calls or tool results"):
        assert needle in text, needle
    assert "[Spellwarden at runtime](#spellwarden-at-runtime)" in between("## What it checks", RUNTIME)
    plain(section)


def test_the_exports_section_has_the_agentgateway_paragraph_naming_every_file():
    text = paragraph("**agentgateway.** Since 1.31.0.")
    for path in build_export(baseline_pack(), "agentgateway", built_at="2026-12-01T00:00:00Z"):
        assert f"`{path}`" in text, path
    for needle in ("agentgateway v1.8.1", "`mcp.policies`", "a `require` rule", "one `allow` rule per server with a format 2 pin",
                   "`build_export(pack, \"agentgateway\", built_at=..., pins=read_pins(lock_bytes))`", "A format 1 pin holds no tool names", "this export restricts tools only",
                   "`lock --approve` approves stdio servers only, so a lock file gives a remote target no `allow` rule",
                   "raise `ValueError`, because an agentgateway target has one name",
                   "the only choice from a lock file when the gateway also serves a remote target",
                   "no Unicode normalisation", "A remote target gets the allow and deny rules and no pin check",
                   "every tool of a target without a format 2 pin is denied",
                   "A call by name to a tool the guard withheld is not refused", "`agentgateway -f config.yaml --validate-only`",
                   "stdio: {cmd: spellwarden, args: [guard, --item, .mcp.json#orders, --lock,"):
        assert needle in text, needle
    assert agentgateway.GATEWAY_VERSION == "v1.8.1"
    assert ("| `SW-GW-006` | Destructive tool verbs require human approval | Claude Code hooks (asks for approval); ToolHive, Docker "
            "MCP Gateway, agentgateway and AWS AgentCore Policy (deny: the gateway cannot ask a person) |") in README
    plain(text)


def test_the_wrappers_that_are_not_targets_each_have_a_reason_and_two_a_condition():
    text = paragraph("mcp-context-protector, iron-proxy and Pipelock are not export targets")
    assert README.index("Obot is not an export target") < README.index("mcp-context-protector, iron-proxy and Pipelock")
    for needle in ("checked on 3 December 2026", "archived and was never released",
                   "It qualifies when it publishes a 1.0 release or a versioned configuration schema",
                   "Elastic License 2.0", "It qualifies when it offers a tool allowlist and a configuration that stays stable"):
        assert needle in text, needle
    plain(text)


def test_the_releases_section_names_the_agentgateway_check_after_the_existing_sentence():
    releases = between("## Releases", "## Development")
    first = "`gateway-exports` job runs ToolHive v0.65.0 and Docker MCP Gateway v0.44.3"
    second = "Since 1.31.0 it also runs agentgateway v1.8.1"
    assert first in releases and second in releases and releases.index(first) < releases.index(second)
    plain(paragraph("Since 1.31.0 it also runs agentgateway v1.8.1"))


def test_the_changelog_has_the_p6_11_sub_section_between_p6_13_and_p6_12():
    assert CHANGELOG.count("## 1.31.0 (2026-12-04)") == 1
    head = flat(CHANGELOG[CHANGELOG.index("## 1.31.0 (2026-12-04)"):CHANGELOG.index("### P6-8:")])
    assert "(P6-11)" in head and "(P6-12)" in head
    assert (CHANGELOG.index("### P6-13:") < CHANGELOG.index("### P6-11: exports for runtime wrappers")
            < CHANGELOG.index("### P6-12: spellwarden guard") < CHANGELOG.index("### P5-2:"))
    body = flat(p6_11())
    for needle in ("New export target `agentgateway`", "`build_export(pack, target, built_at=..., mode=..., pins=None)`",
                   "`read_pins(lock_bytes)`", "Any other target given pins raises `ValueError`", "no Unicode normalisation",
                   "A lock file gives a remote target no allow rule", "Two pins that name one server raise `ValueError`",
                   "agentgateway v1.8.1", "Spellwarden at runtime", "iron-proxy and Pipelock"):
        assert needle in body, needle
    plain(p6_11())
