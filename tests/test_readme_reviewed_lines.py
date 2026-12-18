"""Reviewed lines (spec 2026-12-07 section 11): the README says what an entry is, the key and the plain-line rule, the cap rule,
what the reports show, the three ways off, connected mode's declines, that organisation and malicious-indicator rules are never
reviewed, the list number, that uploads are judged by the server, how to ask for an entry and how one is withdrawn; the CHANGELOG
entry, CONTRIBUTING, the community guide and the form say it too. Plain English, and no line of another publisher."""
from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
HEADING = "### Reviewed lines"


def flat(text: str) -> str:
    return " ".join(text.split())


def section() -> str:
    start = README.index(HEADING)
    return README[start:README.index("\n### ", start + len(HEADING))]


def entry() -> str:
    start = CHANGELOG.index("## 1.32.0 (")
    return CHANGELOG[start:CHANGELOG.index("\n## 1.31.1", start)]


def test_the_section_follows_the_baseline_and_says_what_the_spec_lists():
    assert README.index("### The baseline file") < README.index(HEADING) < README.index("### Reports")
    text = flat(section())
    for needle in ("two independent model reviews judged each line harmless", "no person's judgement is claimed",
                   "(reviewed line, Spellwarden: RL-0001)", "`reviewed lines list N (K entries)`",
                   "the SHA-256 of one exact line", "SW-SKL-001 in this release",
                   "SW-SKL-004, SW-SKL-008, SW-SKL-032, SW-CFG-006, SW-CFG-007, SW-DEP-002", "an organisation rule (`SW-ORG-`)",
                   "one changed byte, a space added at the end or the line split in two is another line",
                   "nothing that Unicode compatibility normalisation (NFKC) would change", "the one-character ellipsis",
                   "A finding found only by reading through a normalised view of the text is never marked",
                   "Every copy of a listed line is marked", "no finding of that skill is marked",
                   "A baseline entry for the same finding wins", "`spellwarden baseline add --all` skips reviewed lines",
                   "`--no-reviewed`, `SPELLWARDEN_REVIEWED=false` or `reviewed: false`",
                   "A scanner older than 1.32.0 refuses a settings file with `reviewed`", "`reviewed_declined`",
                   "A pull request from a fork runs without the organisation's session",
                   "the server accepts it by review only from its own copy of the list", "`reviewed: false`",
                   "open a false positive issue", "withdrawn in a release", "its id is never used again",
                   "https://spellwarden.ai/docs/reviewed-lines?utm_source=github&utm_medium=readme&utm_campaign=reviewed-lines"):
        assert needle in text, needle


def test_the_other_sections_name_it():
    text = flat(README)
    for needle in ("[--reviewed | --no-reviewed]", "reviewed: true", "since 1.32.0 a reviewed line shows",
                   "a reviewed line accepted with the state `false_positive`",
                   "may instead become a [reviewed line](#reviewed-lines)",
                   "Since 1.32.0 a finding of a reviewed line is sent open with two more fields, `fingerprint` and `path`",
                   "Since 1.32.0 a finding may hold `reviewed`",
                   "A change to what any rule detects, or to the reviewed lines, bumps both the rules version and the package minor "
                   "version", '"rules_version": "2026.12.11"'):
        assert needle in text or needle in text.lower(), needle


def test_the_changelog_entry_is_complete_and_follows_1_31_1():
    # on top until the next entry lands (1.32.1); the entry itself never changes
    assert CHANGELOG.index("## 1.32.0 (2026-12-07)") < CHANGELOG.index("## 1.31.1 (")
    text = flat(entry())
    for needle in ("Rules version 2026.12.6 (70 rules)", "RL-0001", "RL-0002", "`--reviewed`", "`--no-reviewed`",
                   "`SPELLWARDEN_REVIEWED`", "settings key `reviewed`", "JSON key `reviewed`", "`report.reviewed`",
                   "`fingerprint` and `path`", "`reviewed_declined`", "`reviewed_marks`", "`Reviewed`", "`REVIEW_ACCEPTOR`",
                   "`scan_skill_package(..., reviewed=True)`"):
        assert needle in text, needle


def test_contributing_the_community_guide_and_the_form():
    contributing = flat((ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8"))
    assert "may end as a reviewed line instead of a corpus case" in contributing
    assert "So does a change to the reviewed lines" in contributing
    guide = flat((ROOT / "fixtures" / "community" / "README.md").read_text(encoding="utf-8"))
    assert "may instead end as a reviewed line" in guide
    form = yaml.safe_load((ROOT / ".github" / "ISSUE_TEMPLATE" / "false-positive.yml").read_text(encoding="utf-8"))
    blocks = [element["attributes"]["value"] for element in form["body"] if element["type"] == "markdown"]
    assert "reviewed line" in flat(blocks[1])
    source = next(element for element in form["body"] if element.get("id") == "source")
    assert source["attributes"]["label"] == "Public link, if there is one"
    assert "published skill" in source["attributes"]["description"]


def test_the_new_text_is_plain_and_quotes_no_reviewed_line():
    from spellwarden_scan import reviewed

    new = section() + entry()
    for character in ("—", "–", "!"):
        assert character not in new, character
    hashes = {e.line_sha256 for e in reviewed.shipped().entries}
    for text in (README, CHANGELOG):
        assert not any(reviewed.line_sha256(line) in hashes for line in text.splitlines())
