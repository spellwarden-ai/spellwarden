"""1.48.0: the README and the CHANGELOG say what changed, in the words of the code."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
ENTRY = CHANGELOG[CHANGELOG.index("## 1.48.0 (2026-12-26)\n"):CHANGELOG.index("## 1.47.0 (2026-12-25)\n")]


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_changelog_entry_names_each_change():
    entry = flat(ENTRY)
    for needle in ("rules version moves to 2026.12.26", "80+ rules", "SW-A2A-007 reports a card whose every security requirement is empty",
                   "no longer keep a URL with a backslash before its path", "`a2a_balancer_span_id`", "`kong.a2a.error`", "`consumer_group_consumers`",
                   "3.9.5 refuses the file", "no `acl` plugin and no group", "`org_rules_skipped`", "with its fingerprint and severity",
                   "for `skill_source_uri` and for `a2a_route`", "where it was `unset` or `ok`", "has no identity.** It is never matched",
                   "`SW-REG-003` with the reason `unresolved`", "the notice `a2a_card_not_checked` names it", 'headed "Callers"',
                   "for a section or for a rule", "needs a newer scanner", "`--probe` sends nothing to such an address", "An address is judged as URL readers read it",
                   "show such a server without an address", "The fix of SW-A2A-024"):
        assert needle in entry, needle
    assert not re.search("[\u2013\u2014!]", ENTRY)
    assert "already kept no such URI" not in entry


def test_the_readme_names_each_new_behaviour():
    text = flat(README)
    for needle in ("**Requirements that ask for nothing.**", "Since 1.48.0 a card whose every entry is empty, on the card and on its skills, is `SW-A2A-007`",
                   "since 1.48.0 a URL, a server address or a route with a backslash before its path is not kept",
                   "Since 1.48.0 it also has `a2a_balancer_span_id`", "Since 1.48.0 the error Kong names (`kong.a2a.error`",
                   "A section of the pack this scanner cannot read", "says nothing about these rules and keeps the status of its exit code",
                   "the address of a server or an agent with a backslash before its path, query or fragment",
                   "a card of the repository has an address with a backslash before its path, so that address was not compared",
                   "Since 1.48.0 nothing is sent to an address with a backslash before its path, query or fragment"):
        assert needle in text, needle
    assert "marks the scan incomplete" not in text
