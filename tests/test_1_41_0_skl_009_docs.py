"""Engine 1.41.0: the CHANGELOG and the README say what SW-SKL-009 reads newly (plain npm spellings) and what stays out, in plain
English (no em or en dash, no exclamation mark), and the rules version moved with it."""
from __future__ import annotations

import re
from pathlib import Path

from spellwarden_scan.version import RULES_VERSION

ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_changelog_s_1_41_0_entry_says_what_sw_skl_009_reads_newly():
    entry = CHANGELOG[CHANGELOG.index("## 1.41.0 (2026-12-20)"):CHANGELOG.index("## 1.40.0 (2026-12-20)")]
    for needle in ("### SW-SKL-009", "`npm --silent install left-pad`", "`npx left-pad@`", "`npm install pad@npm:left-pad`",
                   '`npm "install" left-pad`', "`npx a@1 && npx left-pad`",
                   "`npm install left-pad@>log`", "a name after a redirection",
                   "every finding 1.40.0 gives keeps its rule, severity, place and fingerprint", "never push an old finding out",
                   f"The rules version moves to {RULES_VERSION}"):
        assert needle in flat(entry), needle
    assert not re.search("[\u2013\u2014!]", entry)


def test_the_readme_says_what_the_rule_reads_since_1_41_0_and_what_stays_out():
    text = flat(README)
    for needle in ("Since 1.41.0 it also reports the plain spellings", "`npm --silent install x`", "`npm install a@npm:@scope/x`",
                   "every finding 1.40.0 gives keeps its rule, severity, place and fingerprint", "`x@latest`, `x@^1.0.0`",
                   "an option that takes a value and is not in the list above", "`npm install x@>log`",
                   "a name after a redirection"):
        assert needle in text, needle
    assert ('It also reads a quoted command word (`npm "install" x`, `"npm" install x`) and an `npx` that is not the first of its line '
            "(`npx a@1 && npx x`), which the older readings did not read.") in text
    section = text[text.index("The added reading does not read:"):]
    assert 'quoted command word' not in section[:section.index(". ")] and "not the first of its line" not in section[:section.index(". ")]
    assert "an alias such as `a@npm:@scope/pkg`" not in text and "more than one space, a tab or an option" not in text
