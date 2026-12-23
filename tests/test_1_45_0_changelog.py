"""Engine 1.45.0: the CHANGELOG says what the release adds for signed attestations in CI, that no rule changes, and the two outputs that
change without a new option, in plain English (no em or en dash, no exclamation mark)."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
HEAD = "## 1.45.0 (2026-12-23)\n"
NEXT = "\n## 1.44.0 (2026-12-22)\n"


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def entry() -> str:
    return CHANGELOG[CHANGELOG.index(HEAD):CHANGELOG.index(NEXT)]


def part(title: str) -> str:
    """The text under one `###` title of the entry."""
    return flat(entry().split(f"### {title}\n", 1)[1].split("\n### ", 1)[0])


def test_the_changelog_has_the_1_45_0_section_first_and_says_what_changed():
    assert CHANGELOG.index("\n## 1.45.1 (2026-12-23)\n") < CHANGELOG.index(HEAD)  # 1.45.1 sits above it
    assert NEXT + "\nThe embedded key list trusts Spellwarden's signing key and its standby. No other change:" in CHANGELOG
    added = part("Added")
    for needle in ("`attestation-predicate`", "`attestation-type`", "`attestation-subjects`", "`predicate-path`", "`predicate-type`",
                   "`subject-checksums`", "`scan-incomplete/v1`", "refused with `--user` and `--staged`", "more than 1,000 items",
                   "`spellwarden scan --save-attestations DIR`", "`attestation_not_available`", "`attestations_not_saved`",
                   "`attestations_inside_content`", "never replaces what it finds in `DIR`",
                   "saves nothing when `DIR` is a symbolic link or is reached through one in the checkout", "It needs connected mode: a run with no credential ends with `connected_config` and exit 2",
                   "a pull or merge request from a fork or by Dependabot, and a run that fell back to free mode, scan as before",
                   "`SW_ATTEST`", "`SW_SAVE_ATTESTATIONS`", "`spellwarden-scan.intoto.json`",
                   "`archive_not_read`", "the JSON report, the terminal, Markdown and HTML, `scan --user` and the scan statement",
                   "never an error, a finding or an exit code", "`archive_not_opened`"):
        assert needle in added, needle
    changed = part("Changed")
    for needle in ("`spellwarden scan --s` no longer abbreviates `--staged`", "Write `--staged`", "`--st` still works",
                   "removes the file that was at `FILE`", "`attestation_file_removed`"):
        assert needle in changed, needle
    fixed = part("Fixed")
    for needle in ("could be made to pass without reading anything", "`No agent content found`", "without relying on the version of git",
                   "A scan of the whole repository, the default, always read them", "The names are now cleared first"):
        assert needle in fixed, needle
    for needle in ("`spellwarden verify` on a skill's own folder", "answered `missing`", "now answers `changed`",
                   "Both answers are exit 3", "no answer becomes a pass"):
        assert needle in fixed, needle
    for needle in ("`plugin-dir:.`", "the SHA-256 of no content", "No check passed wrongly", "Scan and sign such a folder again"):
        assert needle in fixed, needle


def test_the_entry_promises_no_rule_change_and_names_each_exception():
    opening = flat(entry().split("\n### ", 1)[0])
    for needle in ("No rule changes: the rules version stays 2026.12.20", "70+ rules",
                   "No existing output or exit code changes for a run that uses none of the new options, with these exceptions",
                   "Update if you scan a folder below the top of a repository", "`--s` is no longer short for `--staged`",
                   "removes an earlier file at its output path",
                   "`archive_not_read`", "`spellwarden verify` on a skill's own folder",
                   "is itself a local plugin names the digest of that plugin's files"):
        assert needle in opening, needle


def test_the_entry_has_no_dash_character_and_no_exclamation_mark():
    assert not re.search("[\u2013\u2014!]", entry())
