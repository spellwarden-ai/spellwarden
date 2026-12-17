"""The README's section on advisories (1.37.0) says what the code does: its numbers, names and addresses are the code's."""
from __future__ import annotations

from pathlib import Path

from spellwarden_scan import RuleSet, registries
from spellwarden_scan import advisories as engine
from spellwarden_cli import advisories, advisories_live, baseline
from spellwarden_cli.report import NOTICE_CODES

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
HEADING = "### Advisories\n"


def section() -> str:
    start = README.index(HEADING)
    return README[start:README.index("\n### ", start + len(HEADING))]


def test_the_section_names_the_rule_the_options_the_notices_and_the_feed():
    text = section()
    assert RuleSet.baseline().get(engine.RULE_ID).severity_default == "critical" and f"{engine.RULE_ID}, critical" in text
    for needle in ("--advisories-live", "SPELLWARDEN_ADVISORIES_LIVE=true", "advisories: {live: true}", "--advisories-cache DIR",
                   "--repo URL --commit SHA", "spellwarden hash PATH", advisories_live.FEED_URL, "CC BY 4.0",
                   f"at most {advisories.MAX_FINDINGS:,} matches"):
        assert needle.lower() in text.lower(), needle
    for code in ("advisory_withdrawn", "advisories_other_registry", "advisory_findings_not_uploaded", "findings_truncated"):
        assert code in NOTICE_CODES and f"`{code}`" in text, code
    assert all(host in text for host in engine.HOSTS)


def test_the_table_of_registries_is_the_codes():
    text = section()
    for tool, word in (("npm", "`npx`"), ("pnpm", "`pnpm dlx`"), ("yarn", "`yarn dlx`"), ("bun", "`bunx`"), ("uv", "`uvx`"), ("pipx", "`pipx run`")):
        row = next(line for line in text.splitlines() if line.startswith(f"| {word}"))
        for option in registries.OWN_OPTIONS[tool]:
            assert f"`{option}`" in row or (option == "--registry" and tool == "pnpm"), (tool, option)
        for name in registries.OWN_VARIABLES[tool]:
            assert name.strip("*").lower() in row.lower() or tool == "pnpm", (tool, name)
    for option in {option for table in registries.ADDED_OPTIONS.values() for option in table}:
        assert f"`{option}`" in text


def test_the_limits_and_the_baseline_period_are_the_codes():
    limits = README[README.index("### Limits\n"):]
    line = next(line for line in limits.splitlines() if line.startswith("- **What the advisory feed sends**"))
    for number in (f"{advisories_live.INDEX_BYTES // 2**20} MiB", f"{advisories_live.INDEX_ENTRIES:,} advisories",
                   f"{engine.RECORD_MAX // 1024} KiB", f"{advisories_live.REQUEST_SECONDS:.0f} seconds",
                   f"for {advisories_live.PHASE_SECONDS:.0f}", "`advisories_not_looked_up`"):
        assert number in line, number
    assert advisories_live.CACHE_SECONDS == 6 * 3600 and "kept for six hours" in section()
    assert "accepts it for at most 30 days" in section() and baseline.ADVISORY_PREFIX == "SW-ADV-"


def test_neither_text_says_what_a_publisher_meant():
    entry = CHANGELOG[CHANGELOG.index("### Advisories\n"):]
    for text in (section(), entry[:entry.index("\n### ", 5)]):
        for word in ("malicious", "malware", "attacker", "intent"):
            assert word not in text.lower(), word
        assert "\u2014" not in text and "\u2013" not in text and "!" not in text
