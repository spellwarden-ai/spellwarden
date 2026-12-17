"""The README's section on advisories (1.37.0) says what the code does: its numbers, names and addresses are the code's."""
from __future__ import annotations

from pathlib import Path

from spellwarden_scan import RuleSet
from spellwarden_scan import advisories as engine
from spellwarden_scan.launchwords import word_packages
from spellwarden_cli import advisories, advisories_live, baseline
from spellwarden_cli.report import ADVISORY_NOTICES, NOTICE_CODES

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
    for code in (*ADVISORY_NOTICES, "advisory_findings_not_uploaded", "advisories_ignored_files"):
        assert code in NOTICE_CODES and f"`{code}`" in text, code
    assert all(f"`{variable}`" in text for variable in ("CI_PROJECT_DIR", "GITHUB_WORKSPACE"))
    assert all(host in text for host in engine.HOSTS)


def test_the_forms_of_a_package_the_section_names_are_read_and_the_others_are_not():
    text = section()
    for word in ("name@version", "alias@npm:name@version", "name@npm:version", "npm:name@version", "name==version", "name@>=1.2.3 <=1.2.3",
                 ".../name/-/name-1.2.3.tgz"):
        assert f"`{word}`" in text and [name for _ecosystem, name, _version in word_packages([word.replace("version", "1.2.3")])
                                        if name == "name"], word
    for word in ("my-name@1.2.3", "@scope/name@1.2.3", "name@$VERSION"):
        assert f"`{word}`" in text and not [name for _ecosystem, name, _version in word_packages([word]) if name == "name"], word
    for program in ("npx", "npm", "pnpm", "yarn", "bun", "deno"):
        assert f"`{program}`" in text and {row[0] for row in word_packages([program, "name@1.2.3"])} == {"npm"}, program
    for program in ("uv", "uvx", "pipx", "pip"):
        assert f"`{program}`" in text and {row[0] for row in word_packages([program, "name@1.2.3"])} == {"PyPI"}, program
    for program in ("node", "python"):  # each runs any script
        assert f"`{program}`" in text and {row[0] for row in word_packages([program, "name@1.2.3"])} == {"npm", "PyPI"}, program
        assert {row[:2] for row in word_packages([program, "@scope/name@1.2.3"])} == {("npm", "@scope/name")}, program


def test_the_limits_and_the_baseline_period_are_the_codes():
    limits = README[README.index("### Limits\n"):]
    line = next(line for line in limits.splitlines() if line.startswith("- **What the advisory feed sends**"))
    for number in (f"{advisories_live.INDEX_BYTES // 2**20} MiB", f"{advisories_live.INDEX_ENTRIES:,} advisories",
                   f"{engine.RECORD_MAX // 1024} KiB", f"{advisories_live.REQUEST_SECONDS:.0f} seconds",
                   f"for {advisories_live.PHASE_SECONDS:.0f}, or for what `--time-limit` leaves", "`advisories_not_looked_up`"):
        assert number in line, number
    assert advisories_live.CACHE_SECONDS == 6 * 3600 and "kept for six hours" in section()
    assert "accepts it for at most 30 days" in section() and baseline.ADVISORY_PREFIX == "SW-ADV-"


def test_neither_text_says_what_a_publisher_meant():
    entry = CHANGELOG[CHANGELOG.index("### Advisories\n"):]
    for text in (section(), entry[:entry.index("\n### ", 5)]):
        for word in ("malicious", "malware", "attacker", "intent"):
            assert word not in text.lower(), word
        assert "\u2014" not in text and "\u2013" not in text and "!" not in text
