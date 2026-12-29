"""Engine 1.34.0 (engine 1.34.0 spec 5, claim C-A4 for the setting `package_sources`): the flag `--package-source` (repeatable), the
variable `SPELLWARDEN_PACKAGE_SOURCES` (comma separated) and the key `package_sources` of `.spellwarden/config.yml` (at most 100
entries) name the sources a SW-SKL-040 finding is not reported for; the first that is given wins; an entry that is not `https://host`
or `https://host/path-prefix` is a usage error (exit 2); the notice `package_sources_accepted` shows what the list accepted."""
from __future__ import annotations

import json

import pytest
from conftest import scan_json, write_tree

from spellwarden_cli.settings import MAX_SOURCES, Flags, SettingsError, load_settings

pytestmark = pytest.mark.usefixtures("fails_at_high")

SKILL = "---\nname: setup\ndescription: Installs the build tools.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\n# setup\n\nRun the script.\n"
SCRIPT = "#!/bin/sh\npip install --index-url https://mirror.corp.example.io/simple requests==2.32.3\n"
TREE = {"SKILL.md": SKILL, "scripts/setup.sh": SCRIPT}


def rules_of(report: dict) -> list[str]:
    return [finding["rule_id"] for finding in report["findings"]]


def test_the_source_is_reported_without_the_setting(tmp_path, run_cli):
    write_tree(tmp_path, TREE)
    code, report, _out, _err = scan_json(run_cli, tmp_path)
    assert "SW-SKL-040" in rules_of(report) and code == 0  # medium: below the default fail-on


def test_the_flag_accepts_the_host_and_the_report_names_it_in_a_notice(tmp_path, run_cli):
    write_tree(tmp_path, TREE)
    code, report, _out, _err = scan_json(run_cli, tmp_path, None, "--package-source", "https://mirror.corp.example.io")
    assert "SW-SKL-040" not in rules_of(report) and code == 0
    (notice,) = [n for n in report["notices"] if n["code"] == "package_sources_accepted"]
    assert "mirror.corp.example.io (1)" in notice["message"]


def test_the_variable_is_comma_separated_and_the_flag_wins_over_it(tmp_path, run_cli):
    write_tree(tmp_path, TREE)
    _code, report, _o, _e = scan_json(run_cli, tmp_path, {"SPELLWARDEN_PACKAGE_SOURCES": "https://a.example.io, https://mirror.corp.example.io"})
    assert "SW-SKL-040" not in rules_of(report)
    _code, report, _o, _e = scan_json(run_cli, tmp_path, {"SPELLWARDEN_PACKAGE_SOURCES": "https://mirror.corp.example.io"},
                                      "--package-source", "https://other.example.io")
    assert "SW-SKL-040" in rules_of(report)


def test_the_key_of_the_config_file_is_read_and_the_variable_wins_over_it(tmp_path, run_cli):
    write_tree(tmp_path, {**TREE, ".spellwarden/config.yml": "version: 1\npackage_sources:\n  - https://mirror.corp.example.io/simple\n"})
    _code, report, _o, _e = scan_json(run_cli, tmp_path)
    assert "SW-SKL-040" not in rules_of(report)
    _code, report, _o, _e = scan_json(run_cli, tmp_path, {"SPELLWARDEN_PACKAGE_SOURCES": "https://other.example.io"})
    assert "SW-SKL-040" in rules_of(report)


@pytest.mark.parametrize("entry", ["http://m.example.io", "m.example.io", "https://u:p@m.example.io", "https://m.example.io/a?b=1", "https://m.example.io#f"])
def test_an_entry_that_is_not_https_host_or_host_path_is_a_usage_error_with_exit_2(tmp_path, run_cli, entry):
    write_tree(tmp_path, TREE)
    code, report, _out, _err = scan_json(run_cli, tmp_path, None, f"--package-source={entry}")
    assert code == 2 and [e["code"] for e in report["errors"]] == ["settings_invalid"]
    assert "--package-source" in report["errors"][0]["message"]
    with pytest.raises(SettingsError):
        load_settings(str(tmp_path), config=None, flags=Flags(package_sources=(entry,)), env={})


def test_a_config_file_with_a_bad_entry_or_more_than_100_entries_is_settings_invalid(tmp_path, run_cli):
    for text in ("version: 1\npackage_sources: https://a.example.io\n", "version: 1\npackage_sources:\n  - http://a.example.io\n",
                 "version: 1\npackage_sources:\n" + "".join(f"  - https://h{i}.example.io\n" for i in range(MAX_SOURCES + 1))):
        write_tree(tmp_path, {**TREE, ".spellwarden/config.yml": text})
        code, report, _out, _err = scan_json(run_cli, tmp_path)
        assert code == 2 and [e["code"] for e in report["errors"]] == ["settings_invalid"], text


def test_exactly_100_entries_are_accepted(tmp_path):
    entries = tuple(f"https://h{i}.example.io" for i in range(MAX_SOURCES))
    assert load_settings(str(tmp_path), config=None, flags=Flags(package_sources=entries), env={}).package_sources == entries


def test_the_settings_schema_knows_the_key():
    from pathlib import Path

    schema = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "settings.schema.json").read_text(encoding="utf-8"))
    entry = schema["properties"]["package_sources"]
    assert entry["type"] == "array" and entry["maxItems"] == 100 and entry["items"]["type"] == "string"


def test_scan_user_passes_no_package_sources_to_the_engine():
    """`scan --user` has no settings file and no organisation: its call of `engine_findings` leaves `package_sources` at its default
    (the empty tuple), so a package source is never accepted on the workstation."""
    import inspect

    from spellwarden_cli import run, userscan

    assert inspect.signature(run.engine_findings).parameters["package_sources"].default == ()
    assert "package_sources" not in inspect.getsource(userscan)
