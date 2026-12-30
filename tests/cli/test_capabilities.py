"""Scanner 2.0.0: `scan --capabilities`, the `capabilities` block of the lock file, and what a changed skill can do that it could not
before, compared with the base revision's lock on a pull request."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from conftest import git, write_tree
from test_base_revision import commit, pull_request, scan, two_commits

SCHEMAS = Path(__file__).resolve().parents[2] / "schemas"
PATH = ".claude/skills/rep"
FIRST = "---\nname: rep\ndescription: Writes the report.\nallowed-tools: Read, Bash(git:*)\n---\n# Report\n```bash\ngit log\n```\n"
SECOND = FIRST + "\n```bash\ndocker run --rm report https://api.example.com/v1\n```\n"
FILE = f"{PATH}/SKILL.md"
LOCK = ".spellwarden/lock.json"


def valid(report: dict) -> dict:
    jsonschema.validate(report, json.loads((SCHEMAS / "report.schema.json").read_text(encoding="utf-8")))
    return report


def added(report: dict) -> list[tuple[str, str]]:
    return [(entry["kind"], entry["name"]) for change in report["capability_changes"] for entry in change["added"]]


def locked(run_cli, repo) -> dict:
    assert run_cli(["lock", str(repo)])[0] == 0
    document = json.loads((repo / LOCK).read_text(encoding="utf-8"))
    jsonschema.validate(document, json.loads((SCHEMAS / "lock.schema.json").read_text(encoding="utf-8")))
    return document


def test_a_skill_that_gains_a_host_and_a_program_shows_exactly_those(tmp_path, make_repo, run_cli):
    repo = make_repo(tmp_path / "repo", {FILE: FIRST})
    assert locked(run_cli, repo)["capabilities"] == {"reader": 1, "skills": {PATH: {"program": ["git"], "tool": ["Bash(git:*)", "Read"]}}}
    code, report = scan(run_cli, repo)
    assert "capability_changes" not in valid(report) and "capabilities" not in report
    write_tree(repo, {FILE: SECOND})
    now, report = scan(run_cli, repo)
    assert added(valid(report)) == [("program", "docker"), ("host", "api.example.com")] and now == code
    (change,) = report["capability_changes"]
    assert (change["skill"], change["compared_with"], change["new_skill"], change["same_reader"], change["removed"], change["uncertain"]) == (PATH, "lock", False, True, [], [])
    for form, text in (("text", "new: starts `docker`, reaches `api.example.com`"), ("markdown", f"- `{PATH}`: new: starts `docker`, reaches `api.example.com`"),
                       ("html", "new: starts docker, reaches api.example.com")):
        assert text in run_cli(["scan", str(repo), "--format", form, "--no-telemetry"])[1]


def test_the_option_the_variable_and_the_key_add_the_summary(tmp_path, make_repo, run_cli):
    repo = make_repo(tmp_path / "repo", {FILE: SECOND})
    for env, extra in ((None, ["--capabilities"]), ({"SPELLWARDEN_CAPABILITIES": "true"}, [])):
        code, report = scan(run_cli, repo, env, *extra)
        (entry,) = valid(report)["capabilities"]
        assert entry["skill"] == PATH and {(item["kind"], item["name"], item["path"], item["line"]) for item in entry["items"]} >= {("program", "docker", FILE, 12), ("host", "api.example.com", FILE, 12)}
        assert entry["notes"] == ["allowed-tools grants only git, and the skill's instructions also start docker"] and code == 0
    write_tree(repo, {".spellwarden/config.yml": "version: 1\ncapabilities: true\n"})
    assert "capabilities" in scan(run_cli, repo)[1] and "capabilities" not in scan(run_cli, repo, None, "--no-capabilities")[1]
    bill = json.loads(run_cli(["scan", str(repo), "--format", "cyclonedx", "--no-telemetry"])[1])
    properties = [(entry["name"], entry["value"]) for component in bill["components"] for entry in component.get("properties", [])]
    assert ("spellwarden:capability:program", "docker") in properties and ("spellwarden:capability:host", "api.example.com") in properties
    assert "<summary>What each skill can do (facts, not findings)</summary>" in run_cli(["scan", str(repo), "--format", "markdown", "--no-telemetry"])[1]


def test_a_request_is_compared_with_the_lock_of_its_base(tmp_path, make_repo, run_cli):
    """A request that writes its own lock file cannot say that nothing is new."""
    first = make_repo(tmp_path / "first", {FILE: FIRST})
    locked(run_cli, first)
    second = make_repo(tmp_path / "second", {FILE: SECOND})
    locked(run_cli, second)
    repo, base = two_commits(make_repo, tmp_path, {FILE: FIRST, LOCK: (first / LOCK).read_text(encoding="utf-8")},
                             {FILE: SECOND, LOCK: (second / LOCK).read_text(encoding="utf-8"), ".claude/skills/new/SKILL.md": FIRST.replace("rep", "new")})
    assert "capability_changes" in scan(run_cli, repo)[1]  # locally: the new skill alone, which the lock in the tree does not have
    _code, report = scan(run_cli, repo, pull_request(tmp_path, base), "--locked")
    changes = {change["skill"]: change for change in valid(report)["capability_changes"]}
    assert set(changes) == {PATH, ".claude/skills/new"} and {change["compared_with"] for change in changes.values()} == {"base"}
    assert [entry["name"] for entry in changes[PATH]["added"]] == ["docker", "api.example.com"]
    assert changes[".claude/skills/new"]["new_skill"] and not changes[PATH]["new_skill"]
    text = run_cli(["scan", str(repo), "--format", "markdown", "--no-telemetry"], env=pull_request(tmp_path, base))[1]
    assert "since the lock file of the base branch" in text and "`.claude/skills/new` (new skill)" in text


def test_a_base_without_a_lock_or_without_the_block_says_nothing(tmp_path, make_repo, run_cli):
    repo, base = two_commits(make_repo, tmp_path, {FILE: FIRST}, {FILE: SECOND})
    assert "capability_changes" not in scan(run_cli, repo, pull_request(tmp_path, base))[1]
    old = locked(run_cli, repo)
    del old["capabilities"]
    write_tree(repo, {LOCK: json.dumps(old), FILE: FIRST})
    assert "capability_changes" not in scan(run_cli, repo)[1]


@pytest.mark.parametrize("block", [[], "x", {"skills": []}, {"skills": {PATH: "x"}}, {"skills": {PATH: {"program": "git"}}, "reader": 9}])
def test_a_block_of_another_shape_ends_no_scan(tmp_path, make_repo, run_cli, block):
    repo = make_repo(tmp_path / "repo", {FILE: FIRST})
    document = locked(run_cli, repo)
    document["capabilities"] = block
    write_tree(repo, {LOCK: json.dumps(document), FILE: SECOND})
    code, report = scan(run_cli, repo)
    assert code == 0 and not report["errors"]
    if block == {"skills": {PATH: {"program": "git"}}, "reader": 9}:
        assert "reads capabilities another way" in run_cli(["scan", str(repo), "--no-telemetry"])[1]


def test_the_block_takes_no_part_in_the_comparison_of_the_lock(tmp_path, make_repo, run_cli):
    repo = make_repo(tmp_path / "repo", {FILE: FIRST})
    document = locked(run_cli, repo)
    document["capabilities"]["skills"] = {}
    write_tree(repo, {LOCK: json.dumps(document)})
    assert run_cli(["lock", str(repo), "--check"])[0] == 0 and scan(run_cli, repo, None, "--locked")[0] == 0


def test_the_block_gives_way_when_the_lock_would_be_too_large(tmp_path, make_repo, run_cli, monkeypatch):
    from spellwarden_cli import lockread

    repo = make_repo(tmp_path / "repo", {FILE: FIRST})
    monkeypatch.setattr(lockread, "LOCK_MAX_BYTES", 400)
    code, _out, err = run_cli(["lock", str(repo)])
    assert code == 0 and "holds no capabilities" in err and "capabilities" not in json.loads((repo / LOCK).read_text(encoding="utf-8"))


def test_names_from_a_skill_are_shown_as_text(tmp_path, make_repo, run_cli):
    repo = make_repo(tmp_path / "repo", {FILE: SECOND + "\n```bash\ncurl https://x.example.com\ncat '~/a|b`c' \"~/<img src=x>\"\n```\n"})
    commit(repo, {"README.md": "x"})
    assert git(repo, "status", "--porcelain") == ""
    page = run_cli(["scan", str(repo), "--capabilities", "--format", "html", "--no-telemetry"])[1]
    assert "<img src=x>" not in page


def test_the_settings_schema_has_every_key_the_reader_takes():
    from spellwarden_cli import settings

    schema = json.loads((SCHEMAS / "settings.schema.json").read_text(encoding="utf-8"))
    assert set(schema["properties"]) == set(settings._KEYS)
    jsonschema.validate({"version": 1, "capabilities": True, "model_hosts": ["llm.example.com"]}, schema)
