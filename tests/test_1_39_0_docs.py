"""Engine 1.39.0: the CHANGELOG and the README say that SW-SKL-009 reports a quoted scoped npm name and that every line 1.38.1
reports keeps its finding."""
from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_changelog_has_the_1_39_0_section_below_1_40_0():
    assert CHANGELOG.startswith("# Changelog\n\n## Unreleased\n")
    assert re.findall(r"^## .*$", CHANGELOG, re.M)[1] == "## 1.46.0 (2026-12-23)"  # 1.46.0, 1.45.1, 1.45.0, 1.44.0, 1.43.1, 1.43.0, 1.42.0, 1.41.0 and 1.40.0 sit above it
    assert CHANGELOG.index("## 1.40.0 (2026-12-20)") < CHANGELOG.index("## 1.39.0 (2026-12-18)")
    entry = flat(CHANGELOG[CHANGELOG.index("## 1.39.0 (2026-12-18)"):CHANGELOG.index("## 1.38.1 (2026-12-18)")])
    for needle in ('`npm install "@scope/pkg"`', "every line 1.38.1 reports keeps its finding", "the fingerprint then covers the joined command", "stands alone between spaces", "the overall cap of 500 findings", "the line as written", '`"@scope/pkg@1.2.3"`',
                   "Rule benchmark:"):
        assert needle in entry, needle
    assert not re.search("[\u2013\u2014!]", entry)


def test_the_readme_says_it():
    assert 'Since 1.39.0 SW-SKL-009 also reports a quoted scoped npm name (`npm install "@scope/pkg"`)' in flat(README)
