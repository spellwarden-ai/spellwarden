"""1.49.0: the README and the CHANGELOG say what changed, in the words and with the numbers of the code."""
from __future__ import annotations

import re
from pathlib import Path

from spellwarden_cli import dependency_folders
from spellwarden_scan.rules import loaders

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
ENTRY = re.sub(r"\s+", " ", CHANGELOG[CHANGELOG.index("## 1.49.0 ("):CHANGELOG.index("## 1.48.0 (2026-12-26)\n")])


def test_the_changelog_entry_names_each_change():
    for needle in ("rules version moves to 2026.12.27", "80+ rules", "SW-SKL-004 follows a payload over several lines",
                   "shell scripts and shell code blocks", "`dependency_folder`", "as soon as the skill is installed", "`vendored`",
                   "What the new reading does not follow", "SW-A2A-004", "`address_unreadable`", "`host_read_two_ways`"):
        assert needle in ENTRY, needle


def test_the_numbers_are_the_codes():
    for text in (ENTRY, README):
        assert f"at least {loaders._ENOUGH} characters" in text
        assert f"more than {dependency_folders.MAX_ENTRIES:,} files and folders" in text
        assert f"{dependency_folders.MAX_BYTES // 2**30} GiB of scripts" in text
        assert f"a script over {dependency_folders.FILE_MAX // 2**20} MiB" in text
    assert all(f"`{name}`" in README for name in dependency_folders.NAMES)
