"""Engine 1.30.0 (spec 5.20; claims C39, C40 at the command): a repository that holds one skill in three client folders gets one
SW-LINT-004 note naming the three, not an overlap note on each pair; the report keeps its schema and the exit code is unchanged."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
SKILL = ('---\nname: deploy\ndescription: Deploys the web service to staging. Use when asked to "deploy web".\nversion: 1.0.0\n'
         "license: Apache-2.0\n---\n\nDo the task.\n")
COPIES = (".claude/skills/deploy", ".codex/skills/deploy", ".agents/skills/deploy")


def test_identical_skills_get_one_group_note_in_the_json_report(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {f"{folder}/SKILL.md": SKILL for folder in COPIES})
    out = tmp_path / "r.json"
    code, _, err = run_cli(["scan", str(repo), "--no-telemetry", "--quiet", "--format", "json", "--output", str(out)])
    assert code == 0, err
    report = json.loads(out.read_text(encoding="utf-8"))
    jsonschema.validate(report, SCHEMA)
    notes = [(entry["skill"], note) for entry in report["lint"] for note in entry["notes"] if note["id"] == "SW-LINT-004"]
    assert [(skill, note["other_path"]) for skill, note in notes] == [(".agents/skills/deploy", ".claude/skills/deploy")]
    assert notes[0][1]["message"].startswith("These 3 folders hold the same skill (identical SKILL.md): .agents/skills/deploy, "
                                             ".claude/skills/deploy, .codex/skills/deploy.")
