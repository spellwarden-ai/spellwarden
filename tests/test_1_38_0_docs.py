"""Engine 1.38.0 (precision pass spec 8.1): the CHANGELOG's 1.38.0 section, kept as history, says what 1.38.0 showed at low, that
it still failed `--fail-on medium`, how SW-SKL-009 read an `npm install` line, and that the `npx` and headers-only `curl`
lowerings were withdrawn in review. 1.38.1 withdrew the rest (tests/test_1_38_1_docs.py)."""
from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_changelog_has_the_1_38_0_section_above_1_37_0():
    assert CHANGELOG.startswith("# Changelog\n\n## Unreleased\n")
    assert re.findall(r"^## .*$", CHANGELOG, re.M)[1] == "## 1.46.0 (2026-12-23)"  # 1.46.0, 1.45.1, 1.45.0, 1.44.0, 1.38.1, 1.39.0, 1.40.0, 1.41.0, 1.42.0, 1.43.0 and 1.43.1 sit above it
    assert CHANGELOG.index("## 1.38.1 (2026-12-18)") < CHANGELOG.index("## 1.38.0 (2026-12-18)")
    start = CHANGELOG.index("## 1.38.0 (2026-12-18)")
    entry = flat(CHANGELOG[start:CHANGELOG.index("## 1.37.0 (2026-12-17)")])
    for needle in ("SW-SKL-009", "SW-SKL-019", "`npm install && npm test`", "`npm install && npm install evil-pkg`",
                   "`lowered_from` medium", "the fetch tool is only named", "`--preset strict`", "read to its end as in 1.37.0",
                   "`... && yarn global add evil-cli`", "`... && pip install evil-cli`", "the 1.30.0 kept shapes",
                   "name both reasons", "`npx playwright test`) stays medium", "`directories.bin`", "`npx.js`",
                   "A headers-only `curl -sI` stays medium", "`eval \"$(curl -sI URL)\"`",
                   "Counted the way `--fail-on` judges, each rate is 1.37.0's"):
        assert needle in entry, needle
    assert "NPX_WELL_KNOWN" not in entry and "`omitted`" not in entry
    assert not re.search("[\u2013\u2014!]", entry)
