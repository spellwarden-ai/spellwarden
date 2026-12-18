"""Engine 1.38.0 (precision pass spec 8.1): the CHANGELOG and the README say what SW-SKL-019 shows at low since 1.38.0, that it
still fails `--fail-on medium`, how SW-SKL-009 reads an `npm install` line, and that the `npx` and headers-only `curl` lowerings
were withdrawn in review and keep medium."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_changelog_has_the_1_38_0_section_above_1_37_0():
    assert CHANGELOG.startswith("# Changelog\n\n## 1.38.0 (2026-12-18)\n")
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


def test_the_readme_has_the_paragraph_of_1_38_0_and_the_marker_list_names_the_fetch_tool():
    assert README.count("Since 1.38.0 SW-SKL-019 shows one shape at low") == 1
    paragraph = flat(README[README.index("Since 1.38.0 SW-SKL-019"):README.index("Since 1.22.0 the skill rules SW-SKL-001")])
    for needle in ("keep medium as in 1.37.0", "(`lowered_from`)", "the fetch tool is only named",
                   "`npm install && npm test` is no unpinned install", "Still medium: every `npx` run", "`curl -sI URL | sh`",
                   "is read to its end as before", "the 1.30.0 kept shapes", "`&& pip install x`",
                   "fails exactly where 1.37.0 failed"):
        assert needle in paragraph, needle
    assert "NPX_WELL_KNOWN" not in README
    assert README.index("Since 1.30.1 the rules report newly") < README.index("Since 1.38.0 SW-SKL-019") \
        < README.index("Since 1.22.0 the skill rules SW-SKL-001")
    assert "since 1.38.0, SW-SKL-019's prose mention of the agent's fetch tool)" in README[README.index("Since 1.29.1 a finding lowered"):][:900]
