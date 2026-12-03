"""Engine 1.30.0 (spec 5.20; claims C39, C40): skills whose `SKILL.md` bytes are identical (one skill copied for several agent
clients) get one SW-LINT-004 note per group instead of an overlap note on every pair. `SkillMeta.digest` is optional: without it
the lint behaves as in 1.29.1, and `to_dict` leaves the key out. The lint never changes an exit code."""
from __future__ import annotations

import hashlib
import json

from spellwarden_scan import lint
from spellwarden_scan.model import SkillMeta

SAME = 'Deploys the web service to staging. Use when asked to "deploy web".'
DIGEST = hashlib.sha256(b"---\nname: deploy\n---\n").hexdigest()


def _four() -> list[SkillMeta]:
    copies = [SkillMeta(path, "deploy", SAME, DIGEST) for path in (".claude/skills/deploy", ".codex/skills/deploy", "skills/deploy")]
    near = SkillMeta("skills/deploy-fast", "deploy-fast", 'Deploys the web service to staging fast. Use when asked to "deploy web".',
                     hashlib.sha256(b"other").hexdigest())
    return [*copies, near]


def test_c39_identical_skills_get_one_note_and_no_overlap_pair():
    notes = [note for note in lint.check(_four()) if note.id == "SW-LINT-004"]
    group = [note for note in notes if "identical SKILL.md" in note.message]
    assert [(note.path, note.other_path) for note in group] == [(".claude/skills/deploy", ".codex/skills/deploy")]
    assert group[0].message == ("These 3 folders hold the same skill (identical SKILL.md): .claude/skills/deploy, "
                                ".codex/skills/deploy, skills/deploy. An agent that loads more than one copy sees the same "
                                "description several times: keep one copy for each agent client, or say what sets each apart.")
    overlap = {(note.path, note.other_path) for note in notes if "overlaps" in note.message}
    copies = {".claude/skills/deploy", ".codex/skills/deploy", "skills/deploy"}
    assert not {pair for pair in overlap if set(pair) <= copies}
    assert {(copy, "skills/deploy-fast") for copy in copies} <= overlap
    assert {("skills/deploy-fast", copy) for copy in copies} <= overlap


def test_c39_a_large_group_names_ten_folders_and_counts_the_rest():
    skills = [SkillMeta(f"s{index:02d}", "s", SAME, DIGEST) for index in range(13)]
    note = next(note for note in lint.check(skills) if "identical SKILL.md" in note.message)
    assert note.message.startswith("These 13 folders hold the same skill (identical SKILL.md): s00, s01,")
    assert "s09 and 3 more. An agent" in note.message and "s10" not in note.message
    assert not [note for note in lint.check(skills) if "overlaps" in note.message]


def test_c40_without_a_digest_the_lint_is_as_in_1_29_1():
    plain = [SkillMeta(meta.path, meta.name, meta.description) for meta in _four()]
    notes = lint.check(plain)
    assert not [note for note in notes if "identical SKILL.md" in note.message]
    assert len([note for note in notes if note.id == "SW-LINT-004"]) == 4 * 3
    assert SkillMeta("s", "s", "d").to_dict() == {"path": "s", "name": "s", "description": "d"}
    assert SkillMeta("s", "s", "d", DIGEST).to_dict() == {"path": "s", "name": "s", "description": "d", "digest": DIGEST}
    assert json.dumps(SkillMeta("s", "s", "d").to_dict())


def test_c40_a_group_note_counts_toward_the_cap():
    skills = [SkillMeta(f"s{index:02d}", "s", SAME, DIGEST) for index in range(3)] + [
        SkillMeta(f"o{index:02d}", "o", SAME) for index in range(25)]
    notes, left_out = lint.counted(skills)
    assert len([note for note in notes if note.path == "o00"]) == lint.MAX_NOTES_PER_SKILL
    assert left_out["o00"] > 0
