"""Engine 1.40.0: the CHANGELOG and the README say what SW-SKL-009 reads behind a quote and what stays out, in plain English (no em
or en dash, no exclamation mark)."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_changelog_s_1_40_0_entry_says_what_the_rule_reads_newly():
    entry = CHANGELOG[CHANGELOG.index("## 1.40.0 (2026-12-20)"):CHANGELOG.index("## 1.39.0 (2026-12-18)")]
    for needle in ("### SW-SKL-009", '`npm install "@scope/pkg"&`', '`npx "@scope/pkg"`', "never push an old finding out",
                   "every finding 1.39.0 gives keeps its rule, severity, place and fingerprint"):
        assert needle in flat(entry), needle
    assert not re.search("[\u2013\u2014!]", entry)


def test_the_readme_says_what_the_rule_reads_and_what_stays_out():
    text = flat(README)
    assert 'Since 1.39.0 SW-SKL-009 also reports a quoted scoped npm name (`npm install "@scope/pkg"`), which the quote had hidden. Since 1.40.0' in text
    for needle in ("`os.system('...')`", "a name broken by a line continuation inside its quotes", "`bun add`, `bunx`, `npm exec`, `pnpm dlx`, `yarn dlx`",
                   "a name inside shell braces"):
        assert needle in text, needle


def test_the_readme_no_longer_lists_as_out_of_reach_what_1_41_0_reads():
    text = flat(README)
    stays_out = text[text.index("What stays out: a name broken by a line continuation"):text.index("Since 1.41.0 it also reports")]
    assert 'a quoted command word such as `npm "install" x`' not in stays_out
    assert "an `npx` that is not the first of its line" not in stays_out
