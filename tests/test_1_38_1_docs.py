"""Engine 1.38.1 (final review of 1.38.0): the CHANGELOG says that 1.38.1 withdraws the precision pass of 1.38.0 and why, and the
README no longer says that any SW-SKL-019 line is shown low or that `npm install && npm test` is no unpinned install."""
from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
BENCHMARKS = (ROOT / "benchmarks" / "README.md").read_text(encoding="utf-8")


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_changelog_has_the_1_38_1_section_first():
    assert CHANGELOG.startswith("# Changelog\n\n## Unreleased\n")
    assert re.findall(r"^## .*$", CHANGELOG, re.M)[1] == "## 1.46.0 (2026-12-23)"  # 1.46.0, 1.45.1, 1.45.0, 1.44.0, 1.43.1, 1.43.0, 1.42.0, 1.41.0, 1.40.0 and 1.39.0 sit above it
    assert CHANGELOG.index("## 1.39.0 (2026-12-18)") < CHANGELOG.index("## 1.38.1 (2026-12-18)")
    entry = flat(CHANGELOG[CHANGELOG.index("## 1.38.1 (2026-12-18)"):CHANGELOG.index("## 1.38.0 (2026-12-18)")])
    for needle in ("withdraws the precision pass of 1.38.0", "Every rule reads as in 1.37.0 again",
                   "`npm install && bun run npm install evil-pkg`", "`npm -g install evil-cli && npm install && npm test`",
                   "`npm install && npm test` is reported again", "cut by `max_per_rule`", "reported at medium, as in 1.37.0",
                   "Rule benchmark:"):
        assert needle in entry, needle
    assert not re.search("[\u2013\u2014!]", entry)


def test_the_readme_and_the_benchmark_readme_say_what_1_38_1_reads():
    flat_readme = flat(README)
    assert "1.38.1 withdrew both" in flat_readme
    for stale in ("`npm install && npm test` is no unpinned install", "the fetch tool is only named",
                  "SW-SKL-019's prose mention of the agent's fetch tool", "Since 1.38.0 the fetch tool marker",
                  "since 1.38.0 the fetch tool marker"):
        assert stale not in flat_readme and stale not in flat(BENCHMARKS), stale
