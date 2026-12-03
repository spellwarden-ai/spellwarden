"""Roadmap P6-6: the README points a visitor to the three issue forms, private reporting and the answer time.

The section must stay plain English (no em dash, no en dash, no exclamation mark) and its link to spellwarden.ai carries campaign tags.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _section() -> str:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    match = re.search(r"^## Report a miss or a false alarm\n(.*?)(?=^## )", text, re.S | re.M)
    assert match, "README.md has no section 'Report a miss or a false alarm'"
    return match.group(1)


def test_section_points_to_forms_private_reporting_and_answer_time() -> None:
    section = _section()
    assert "https://github.com/spellwarden-ai/spellwarden/issues/new/choose" in section
    assert "https://github.com/spellwarden-ai/spellwarden/security/advisories/new" in section
    assert "within five working days" in section
    assert "(CONTRIBUTING.md#report-a-miss-a-false-alarm-or-a-new-pattern)" in section
    assert "(fixtures/community/README.md)" in section


def test_section_is_plain_and_its_site_link_is_tagged() -> None:
    section = _section()
    for banned in ("—", "–", "!"):
        assert banned not in section
    links = re.findall(r"https://spellwarden\.ai/[^)\s]*", section)
    assert links
    for link in links:
        assert re.search(r"utm_source=[a-z0-9._-]+&utm_medium=[a-z0-9._-]+&utm_campaign=[a-z0-9._-]+", link), link


def test_contributing_anchor_exists() -> None:
    assert "## Report a miss, a false alarm or a new pattern" in (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
