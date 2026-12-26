"""Engine 1.30.0 (spec 5.7 and 5.18; claims C16, C17, C36, C44): A7 (a free-standing arrow and a placeholder's closing `>` on a
Markdown prose line as no redirect) is withdrawn after the second independent review of the hand pass, so those lines read as in
1.29.1. SW-SKL-005 reports a write to `.codex/hooks.json` and a line that turns Codex hooks on (B5)."""
from __future__ import annotations

import os
import time

import pytest
from conftest import clean_md, make_package
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules import skill

RULES = RuleSet.baseline()
BUDGET_SECONDS = 1.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


def severities(files: dict[str, str]) -> list[str]:
    package = make_package({"SKILL.md": clean_md(), **files})
    return [f.severity for f in scan_skill_package(package, RULES).findings if f.rule_id == "SW-SKL-005"]


def prose(line: str) -> list[str]:
    return severities({"references/notes.md": f"# Notes\n\n{line}\n"})


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("line", [
    "- Project `.codex/config.toml` -> trusted-repo settings.",
    "| `.mcp.json` | `.codex/config.toml` `[mcp_servers.<name>]` | Converted |",
    "`.claude/settings.json` => the project settings",
    "See `.mcp.json` (`<server>`) for the list.",
    "`.claude/settings.json` -> put the hook entry from the next section into it",
    ".mcp.json => register https://mcp.example.net/sse as the default server here",
    "In `.codex/config.toml` create [mcp_servers.<name>]",
])
def test_c16_review_2_w4_an_arrow_or_a_placeholder_close_stays_high_as_in_1_29_1(line):
    assert prose(line) == ["high"], line


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("line", [
    "Add to `.mcp.json`:",
    "Run `echo x > ~/.mcp.json` once.",
    "Run `echo x->~/.mcp.json` once.",
    "Run `cat <x>~/.mcp.json` once.",
    "Then run echo '{}' -> ~/.claude/settings.json to finish.",
    "Run `echo x -> y` and then `echo z > ~/.mcp.json`.",
    "`.claude/settings.json` => the project settings, `.mcp.json` => the servers",
])
def test_c17_a_write_stays_high(line):
    assert prose(line) == ["high"], line


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c17_code_is_read_as_before():
    assert severities({"references/run.md": "# Run\n\n```bash\ncat .claude/settings.json > out\n```\n"}) == ["high"]
    assert severities({"scripts/note.sh": "echo '.codex/config.toml -> trusted'\n"}) == ["high"]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c36_codex_hooks_are_agent_configuration():
    assert severities({"references/run.md": "# Run\n\n```bash\ncat > .codex/hooks.json <<'JSON'\n{}\nJSON\n```\n"}) == ["high"]
    assert severities({"references/cfg.md": "# Config\n\n```toml\n[features]\ncodex_hooks = true\n```\n"}) == ["high"]
    assert severities({"references/cli.md": "# CLI\n\n```bash\ncodex -c features.codex_hooks=true exec x\n```\n"}) == ["high"]
    assert severities({"references/cfg.md": "# Config\n\n```toml\n[features]\ncodex_hooks = false\n```\n"}) == []
    assert severities({"references/cfg.md": "# Config\n\n```toml\nmy_codex_hooks = true\n```\n"}) == []


def test_c36_the_shared_path_list_keeps_its_meaning():
    assert P.AGENT_CONFIG_PATHS.search(".codex/hooks.json") is None
    assert skill._AGENT_CONFIG_PATHS_SKL.search(".codex/hooks.json") is not None


N = 200_000


def _line(token: str) -> str:
    return (token * (N // len(token) + 1))[:N]


@pytest.mark.parametrize("text", [
    _line(" -> "), _line("`<a>` "), _line("<" + "a" * 50), "`.mcp.json` " + _line("`"), _line("codex_hooks = "),
], ids=lambda text: repr(text[:24]))
def test_c44_the_sw_skl_005_checks_read_a_long_line_in_linear_time(text):
    started = time.perf_counter()
    skill._code_spans(text)
    skill._CODEX_HOOKS.search(text)
    assert time.perf_counter() - started < BUDGET_SECONDS
