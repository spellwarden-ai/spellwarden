"""The form of the model-assisted review: the flag `--analyze-form`, the variable `SPELLWARDEN_ANALYZE_FORM` and the key
`analyze_form`, which of them counts, and what each of them refuses."""
from __future__ import annotations

import dataclasses
import json
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest
from conftest import clean_env, write_tree
from test_analyze_command import GOOD_SKILL
from test_base_revision import merge_request, pull_request, push, two_commits

from spellwarden_cli import analysis, run
from spellwarden_cli.settings import ANALYZE_FORMS, Flags, Settings, SettingsError, load_settings
from spellwarden_scan import analyzer

CONFIG = ".spellwarden/config.yml"
VARIABLE = "SPELLWARDEN_ANALYZE_FORM"
SHORT = "version: 1\nanalyze_form: short\n"
NORMAL = "version: 1\nanalyze_form: normal\n"
SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "settings.schema.json"
MODEL = ("--model-endpoint", "https://a.example/v1", "--model", "m")


def _load(tmp_path, text=None, *, flag=None, env=None):
    if text is not None:
        write_tree(tmp_path, {CONFIG: text})
    return load_settings(str(tmp_path), config=None, flags=Flags(analyze_form=flag), env=env or {}).analyze_form


@pytest.fixture
def handed(monkeypatch):
    """The `ScanOptions` of each run, as `run.scan` is given them; the scan itself goes on."""
    seen: list[run.ScanOptions] = []
    scan = run.scan
    monkeypatch.setattr(run, "scan", lambda options: (seen.append(options), scan(options))[1])
    return seen


# --- the flag ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("argv, words", [
    (["--analyze-form", "short"], "--analyze-form needs --analyze"),
    (["--analyze-form", "normal"], "--analyze-form needs --analyze"),
    (["--analyze-form", "short", "--opinions", *MODEL], "--analyze-form needs --analyze"),
    (["--analyze-form", "long", "--analyze", *MODEL], "argument --analyze-form: invalid choice: 'long'"),
])
def test_the_flag_and_its_refusals(run_cli, tmp_path, argv, words):
    code, out, err = run_cli(["scan", str(tmp_path), *argv])
    assert (code, out) == (2, "") and words in err


def test_the_flag_of_a_scan_wins_over_its_settings_file(run_cli, tmp_path, handed):
    write_tree(tmp_path, {CONFIG: SHORT})
    code, _, err = run_cli(["scan", str(tmp_path), "--no-telemetry", "--analyze", "--analyze-form", "normal", *MODEL])
    assert code == 0 and handed[0].settings.analyze_form == "normal", err


def test_the_forms_are_the_analyzers():
    assert ANALYZE_FORMS == analyzer.FORMS


# --- the key and the variable --------------------------------------------------------------------------------------------

def test_the_key_and_its_refusals(run_cli, tmp_path):
    assert _load(tmp_path) == Settings().analyze_form == "normal"
    assert _load(tmp_path, "version: 1\n") == "normal"
    assert [_load(tmp_path, text) for text in (NORMAL, SHORT)] == ["normal", "short"]
    for value in ("long", "Short", "true", "1", "[short]", "{form: short}", ""):
        with pytest.raises(SettingsError, match="`analyze_form` must be one of normal, short"):
            _load(tmp_path, f"version: 1\nanalyze_form: {value}\n")
    code, out, _ = run_cli(["scan", str(tmp_path), "--no-telemetry", "--format", "json"])
    (error,) = json.loads(out)["errors"]
    assert (code, error["code"]) == (2, "settings_invalid")
    assert "`analyze_form` must be one of normal, short" in error["message"]


def test_the_schema_takes_what_the_reader_takes():
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    for form in ANALYZE_FORMS:
        jsonschema.validate({"version": 1, "analyze_form": form}, schema)
    for value in ("long", True, 1, ["short"], None):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({"version": 1, "analyze_form": value}, schema)
    assert schema["properties"]["analyze_form"]["description"].startswith(
        "Needs scanner 2.3.0 or later; older scanners refuse the file. ")


def test_the_variable(run_cli, tmp_path):
    for value, form in (("short", "short"), (" short\n", "short"), ("normal", "normal"), ("", "normal"), (" \t", "normal")):
        assert _load(tmp_path, env={VARIABLE: value}) == form
    assert _load(tmp_path, SHORT, env={VARIABLE: " "}) == "short"  # unset, so the file speaks
    with pytest.raises(SettingsError) as caught:
        _load(tmp_path, env={VARIABLE: "long"})
    assert str(caught.value) == f"{VARIABLE}: 'long' is not one of normal, short"
    code, out, _ = run_cli(["scan", str(tmp_path), "--no-telemetry", "--format", "json"], env={VARIABLE: "long"})
    assert code == 2 and [error["code"] for error in json.loads(out)["errors"]] == ["settings_invalid"]


@pytest.mark.parametrize("flag, variable, text, form", [
    ("normal", "short", SHORT, "normal"),
    ("short", "normal", NORMAL, "short"),
    ("normal", None, SHORT, "normal"),
    ("short", "long", None, "short"),  # with the flag the variable is not read
    (None, "normal", SHORT, "normal"),
    (None, "short", NORMAL, "short"),
    (None, None, SHORT, "short"),
    (None, None, None, "normal"),
])
def test_the_order_of_the_sources(tmp_path, flag, variable, text, form):
    assert _load(tmp_path, text, flag=flag, env={} if variable is None else {VARIABLE: variable}) == form


@pytest.mark.parametrize("base, head, at_base, at_head", [
    ({}, {CONFIG: SHORT}, "normal", "short"),
    ({CONFIG: SHORT}, {CONFIG: NORMAL}, "short", "normal"),
])
def test_a_request_cannot_choose_the_form(make_repo, run_cli, tmp_path, handed, base, head, at_base, at_head):
    repo, sha = two_commits(make_repo, tmp_path, base, head)
    own = tmp_path / "own.yml"
    own.write_text(head[CONFIG], encoding="utf-8")
    runs = ((pull_request(tmp_path, sha), (), at_base), (merge_request(sha), (), at_base),
            (push(tmp_path), (), at_head), (None, (), at_head),
            (pull_request(tmp_path, sha), ("--config", str(own)), at_head))  # named by whoever runs the scan
    for env, more, form in runs:
        code, _, err = run_cli(["scan", str(repo), "--no-telemetry", "--quiet", *more], env=env)
        assert code == 0, err
        assert handed[-1].settings.analyze_form == form
    assert len(handed) == len(runs)


# --- what the form is given to --------------------------------------------------------------------------------------------

def test_the_key_alone_changes_nothing(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {".claude/skills/deploy/SKILL.md": GOOD_SKILL, CONFIG: "version: 1\n"})
    argv = ["scan", str(repo), "--no-telemetry", "--as-of", "2026-12-01", "--format", "json"]
    plain = run_cli(argv)
    assert plain[0] == 0 and run_cli(argv, env={VARIABLE: "short"}) == plain
    write_tree(repo, {CONFIG: SHORT})
    assert run_cli(argv) == plain
    program = ("import sys\nfrom spellwarden_cli.main import main\n"
               f"code = main({[*argv, '--output', str(tmp_path / 'r.json')]!r})\n"
               "print(code, [name for name in ('analysis', 'analysis_short', 'model_client') if f'spellwarden_cli.{name}' in sys.modules])\n")
    done = subprocess.run([sys.executable, "-c", program], capture_output=True, text=True, env=clean_env(), cwd=tmp_path,
                          timeout=120)
    assert done.stdout.strip() == "0 []", done.stderr


@pytest.mark.parametrize("flags, analyze, opinions", [
    (("--analyze",), "short", None), (("--opinions",), None, "normal"), (("--analyze", "--opinions"), "short", "normal"),
    (("--analyze", "--opinions", "--analyze-form", "normal"), "normal", "normal")])
def test_the_opinions_do_not_take_the_form(run_cli, tmp_path, monkeypatch, flags, analyze, opinions):
    write_tree(tmp_path, {CONFIG: SHORT})
    formed = dataclasses.make_dataclass("Formed", [("form", str, "normal")], bases=(analysis.AnalyzeOptions,), frozen=True)
    monkeypatch.setattr(analysis, "AnalyzeOptions", formed)
    seen: list[run.ScanOptions] = []

    def stop(options):
        seen.append(options)
        raise RuntimeError("no scan is needed here")

    monkeypatch.setattr(run, "scan", stop)
    run_cli(["scan", str(tmp_path), "--no-telemetry", *flags, *MODEL])
    (options,) = seen
    assert [given and given.form for given in (options.analyze, options.opinions)] == [analyze, opinions]
