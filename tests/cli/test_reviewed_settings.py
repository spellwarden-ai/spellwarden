"""Reviewed lines (spec 2026-12-07 section 5.5; claims C21 and C24): `--reviewed` and `--no-reviewed`, `SPELLWARDEN_REVIEWED` and
the settings key `reviewed`, flag over environment over file over the default True; the file is read through the base revision's
reader like every key; `spellwarden version` prints the list's number on a second line."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from reviewed_lines_helpers import LINE, use

from spellwarden_scan import RULES_VERSION, __version__
from spellwarden_cli import main
from spellwarden_cli.settings import Flags, SettingsError, load_settings, reviewed_setting

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "settings.schema.json"


def settings_file(tmp_path: Path, body: str) -> Path:
    (tmp_path / ".spellwarden").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".spellwarden" / "config.yml").write_text(f"version: 1\n{body}", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(("flag", "env", "body", "expected"), [
    (None, {}, "", True),
    (None, {}, "reviewed: false\n", False),
    (None, {"SPELLWARDEN_REVIEWED": "false"}, "reviewed: true\n", False),
    (None, {"SPELLWARDEN_REVIEWED": "on"}, "reviewed: false\n", True),
    (True, {"SPELLWARDEN_REVIEWED": "false"}, "reviewed: false\n", True),
    (False, {"SPELLWARDEN_REVIEWED": "true"}, "", False),
])
def test_c21_flag_over_environment_over_file_over_true(tmp_path, flag, env, body, expected):
    root = settings_file(tmp_path, body)
    assert load_settings(str(root), config=None, flags=Flags(reviewed=flag), env=env).reviewed is expected


def test_c21_the_file_is_read_through_the_reader_a_request_gives(tmp_path):
    settings_file(tmp_path, "reviewed: true\n")  # the working tree's file says true; the base revision's says false

    def base(relative: str, _max_bytes: int) -> bytes:
        assert relative == ".spellwarden/config.yml"
        return b"version: 1\nreviewed: false\n"

    assert load_settings(str(tmp_path), config=None, flags=Flags(), env={}, read=base).reviewed is False


def test_a_bad_key_value_and_a_bad_variable_are_settings_errors(tmp_path):
    with pytest.raises(SettingsError, match="`reviewed` must be true or false"):
        load_settings(str(settings_file(tmp_path, "reviewed: maybe\n")), config=None, flags=Flags(), env={})
    with pytest.raises(SettingsError, match="SPELLWARDEN_REVIEWED"):
        load_settings(str(tmp_path / "none"), config=None, flags=Flags(), env={"SPELLWARDEN_REVIEWED": "perhaps"})


def test_reviewed_setting_of_scan_user_reads_the_flag_then_the_variable():
    assert reviewed_setting(None, {}) is True
    assert reviewed_setting(None, {"SPELLWARDEN_REVIEWED": "0"}) is False
    assert reviewed_setting(True, {"SPELLWARDEN_REVIEWED": "0"}) is True
    with pytest.raises(SettingsError):
        reviewed_setting(None, {"SPELLWARDEN_REVIEWED": "perhaps"})


def test_the_flags_are_a_mutually_exclusive_pair():
    parser = main.build_parser()
    assert parser.parse_args(["scan"]).reviewed is None
    assert parser.parse_args(["scan", "--reviewed"]).reviewed is True
    assert parser.parse_args(["scan", "--no-reviewed"]).reviewed is False
    with pytest.raises(SystemExit):
        parser.parse_args(["scan", "--reviewed", "--no-reviewed"])


def test_the_settings_schema_has_the_key():
    prop = json.loads(SCHEMA.read_text(encoding="utf-8"))["properties"]["reviewed"]
    assert prop["type"] == "boolean" and "1.32.0" in prop["description"]


def test_c24_version_prints_the_first_line_unchanged_and_the_list(run_cli, monkeypatch):
    use(monkeypatch, LINE, number=7)
    assert run_cli(["version"]) == (0, f"spellwarden {__version__} (rules {RULES_VERSION})\nreviewed lines list 7 (1 entry)\n", "")
    use(monkeypatch, LINE, LINE + " Two.", number=8)
    assert run_cli(["version"])[1].endswith("\nreviewed lines list 8 (2 entries)\n")
