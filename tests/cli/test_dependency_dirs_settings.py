"""The switch that has the dependency folders read: `--dependency-folders`, `SPELLWARDEN_DEPENDENCY_FOLDERS` and the settings key
`dependency_folders`, which of them wins, and the commands that take it, refuse it or never use it."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from conftest import git, scan_json, write_tree
from homes import isolate, make_home
from test_base_revision import MCP, merge_request, pull_request, two_commits

from spellwarden_cli import files
from spellwarden_cli.settings import Flags, SettingsError, load_settings

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "settings.schema.json"
CONFIG = ".spellwarden/config.yml"
VARIABLE = "SPELLWARDEN_DEPENDENCY_FOLDERS"
ON, OFF = "version: 1\ndependency_folders: true\n", "version: 1\ndependency_folders: false\n"
SKILL = {"skills/rep/SKILL.md": "---\nname: rep\ndescription: Writes the report.\n---\n# Report\n"}


def load(root: Path, key: str | None = None, variable: str | None = None, flag: bool | None = None) -> bool:
    if key is not None:
        write_tree(root, {CONFIG: key})
    env = {} if variable is None else {VARIABLE: variable}
    return load_settings(str(root), config=None, flags=Flags(dependency_folders=flag), env=env).dependency_folders


@pytest.fixture
def listed_with(monkeypatch) -> list[bool]:
    """The value of the setting in each listing a command makes, in order."""
    seen: list[bool] = []
    real = files.list_files

    def spy(root, settings, **more):
        seen.append(settings.dependency_folders)
        return real(root, settings, **more)

    monkeypatch.setattr(files, "list_files", spy)
    return seen


def test_the_flag_wins_over_the_variable_and_the_variable_over_the_key(tmp_path):
    assert load(tmp_path) is False
    assert load(tmp_path, flag=True) is True and load(tmp_path, flag=False) is False
    assert load(tmp_path, variable="true") is True
    assert load(tmp_path, ON) is True
    assert load(tmp_path, ON, "false") is False
    assert load(tmp_path, ON, "true", flag=False) is False
    assert load(tmp_path, OFF) is False
    assert load(tmp_path, OFF, "true") is True
    assert load(tmp_path, OFF, "false", flag=True) is True


def test_the_flags_reach_the_listing_and_exclude_each_other(tmp_path, make_repo, run_cli, listed_with):
    repo = make_repo(tmp_path / "repo", SKILL)
    for flags in ([], ["--dependency-folders"], ["--no-dependency-folders"]):
        assert scan_json(run_cli, repo, None, *flags)[0] == 0
    assert scan_json(run_cli, repo, {VARIABLE: "true"}, "--no-dependency-folders")[0] == 0
    assert listed_with == [False, True, False, False]
    code, out, err = run_cli(["scan", str(repo), "--dependency-folders", "--no-dependency-folders"])
    assert code == 2 and out == "" and "not allowed with argument" in err


def test_the_variable_takes_the_words_of_the_other_switches(tmp_path):
    assert [load(tmp_path, OFF, word) for word in ("1", "true", "YES", "On")] == [True] * 4
    assert [load(tmp_path, ON, word) for word in ("0", "False", "no", "OFF")] == [False] * 4


def test_a_value_that_is_no_boolean_is_an_error(tmp_path, make_repo, run_cli):
    with pytest.raises(SettingsError, match=VARIABLE):
        load(tmp_path, variable="maybe")
    for value in ("yes please", "1", "[true]"):
        with pytest.raises(SettingsError, match="`dependency_folders` must be true or false"):
            load(tmp_path, f"version: 1\ndependency_folders: {value}\n")
    repo = make_repo(tmp_path / "repo", {**SKILL, CONFIG: "version: 1\ndependency_folders: yes please\n"})
    code, report, _out, _err = scan_json(run_cli, repo)
    assert code == 2 and [error["code"] for error in report["errors"]] == ["settings_invalid"]
    assert "`dependency_folders` must be true or false" in report["errors"][0]["message"]
    write_tree(repo, {CONFIG: ON})
    code, report, _out, _err = scan_json(run_cli, repo, {VARIABLE: "maybe"})
    assert code == 2 and [error["code"] for error in report["errors"]] == ["settings_invalid"]
    assert VARIABLE in report["errors"][0]["message"]


@pytest.mark.parametrize("base, head, expected", [(ON, OFF, True), (None, ON, False)])
def test_a_request_reads_the_key_from_its_base(tmp_path, make_repo, run_cli, listed_with, base, head, expected):
    repo, sha = two_commits(make_repo, tmp_path, {**SKILL, **({CONFIG: base} if base else {})}, {CONFIG: head})
    for env in (pull_request(tmp_path, sha), merge_request(sha)):
        assert scan_json(run_cli, repo, env)[0] == 0
    assert listed_with == [expected, expected]
    assert scan_json(run_cli, repo)[0] == 0 and listed_with[-1] is not expected  # locally the file in the tree counts


def test_the_schema_takes_the_key():
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    for value in (True, False):
        jsonschema.validate({"version": 1, "dependency_folders": value}, schema)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({"version": 1, "dependency_folders": "yes"}, schema)
    description = schema["properties"]["dependency_folders"]["description"]
    assert description.startswith("Needs scanner 2.3.0 or later; older scanners refuse the file.")
    for name in (VARIABLE, "--dependency-folders", "--no-dependency-folders", "base revision"):
        assert name in description


def test_a_workstation_scan_refuses_the_option_and_does_not_read_the_variable(tmp_path, run_cli, monkeypatch):
    from spellwarden_cli import workstation

    env = isolate(monkeypatch, make_home(tmp_path, "linux"), "linux")
    with monkeypatch.context() as patch:
        patch.setattr(workstation, "cmd_user", lambda *_: pytest.fail("the scan started"))
        code, out, err = run_cli(["scan", "--user", "--dependency-folders"], env=env)
    assert (code, out) == (2, "")
    assert "--user scans the home directory and cannot be used with --dependency-folders" in err
    command = ["scan", "--user", "--format", "json", "--as-of", "2026-12-01"]
    plain = run_cli(command, env=env)
    assert json.loads(plain[1])["items"]
    assert run_cli([*command, "--no-dependency-folders"], env=env)[:2] == plain[:2]
    for word in ("true", "maybe"):
        assert run_cli(command, env={**env, VARIABLE: word})[:2] == plain[:2]


def test_a_staged_scan_accepts_the_option(tmp_path, make_repo, run_cli):
    repo = make_repo(tmp_path / "repo", SKILL)
    code, plain, _out, _err = scan_json(run_cli, repo, None, "--staged")
    assert code == 0 and plain["items"]
    code, report, _out, _err = scan_json(run_cli, repo, None, "--staged", "--dependency-folders")
    assert code == 0 and report == plain
    write_tree(repo, {CONFIG: ON})
    git(repo, "add", "--", CONFIG)
    code, report, _out, _err = scan_json(run_cli, repo, None, "--staged")
    assert code == 0 and report["errors"] == [] and report["items"] == plain["items"]


def test_verify_never_reads_these_folders(tmp_path):
    from spellwarden_cli.verify import settings_of

    def of(env: dict[str, str]) -> bool:
        return settings_of(str(tmp_path), env, probe=False, online=False).dependency_folders

    assert of({VARIABLE: "true"}) is False
    write_tree(tmp_path, {CONFIG: ON})
    assert of({}) is False and of({VARIABLE: "true"}) is False


def test_lock_and_baseline_take_the_key_and_no_flag(tmp_path, make_repo, run_cli, listed_with):
    repo = make_repo(tmp_path / "repo", {**SKILL, ".mcp.json": MCP, CONFIG: ON})
    commands = (["lock", str(repo)], ["baseline", "add", str(repo), "--all", "--reason", "ours"], ["baseline", "prune", str(repo)])
    for command in commands:
        listed_with.clear()
        run_cli(command)
        run_cli(command, env={VARIABLE: "false"})
        assert listed_with == [True, False], command
    for command in (*commands, ["hash", str(repo / "skills" / "rep")]):
        code, _out, err = run_cli([*command, "--dependency-folders"])
        assert code == 2 and "unrecognized arguments: --dependency-folders" in err


def test_the_help_says_what_the_option_reads(run_cli):
    code, out, _err = run_cli(["scan", "--help"], env={"COLUMNS": "400"})
    assert code == 0
    assert ("read the dependency folders (node_modules, .venv, venv) that the listing leaves out, as ordinary folders, and judge "
            "what is in them (off by default)") in out
