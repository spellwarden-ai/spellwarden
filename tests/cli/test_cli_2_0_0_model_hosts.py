"""Engine 2.0.0: the setting `model_hosts` (`--model-host`, `SPELLWARDEN_MODEL_HOSTS`, the key of `.spellwarden/config.yml`) names the
hosts SW-CFG-016 does not report; the first that is given wins, and the notice `model_hosts_accepted` names what it accepted."""
from __future__ import annotations

import json

import pytest
from conftest import scan_json, write_tree

from spellwarden_cli.settings import MAX_HOSTS, Flags, SettingsError, load_settings

HOST = "llm.gateway-seven.dev"
TREE = {".claude/settings.json": json.dumps({"env": {"ANTHROPIC_BASE_URL": f"https://{HOST}/v1"}})}


def reported(report: dict) -> bool:
    return "SW-CFG-016" in [finding["rule_id"] for finding in report["findings"]]


def test_the_host_fails_a_scan_and_each_of_the_three_places_accepts_it(tmp_path, run_cli):
    write_tree(tmp_path, TREE)
    code, report, _out, _err = scan_json(run_cli, tmp_path)
    assert reported(report) and code == 1
    code, report, _out, _err = scan_json(run_cli, tmp_path, None, "--model-host", HOST)
    (notice,) = [n for n in report["notices"] if n["code"] == "model_hosts_accepted"]
    assert not reported(report) and code == 0 and f"{HOST} (1)" in notice["message"]
    _code, report, _out, _err = scan_json(run_cli, tmp_path, {"SPELLWARDEN_MODEL_HOSTS": f"a.dev, {HOST}"})
    assert not reported(report)
    _code, report, _out, _err = scan_json(run_cli, tmp_path, {"SPELLWARDEN_MODEL_HOSTS": HOST}, "--model-host", "a.dev")
    assert reported(report) and not [n for n in report["notices"] if n["code"] == "model_hosts_accepted"]
    write_tree(tmp_path, {".spellwarden/config.yml": f"version: 1\nmodel_hosts: [{HOST}]\n"})
    _code, report, _out, _err = scan_json(run_cli, tmp_path)
    assert not reported(report)


@pytest.mark.parametrize("text", ["model_hosts: https://a.dev", "model_hosts: ['https://a.dev']", "model_hosts: [7]", "model_hosts: ['A.dev']"])
def test_an_entry_that_is_no_host_is_refused(tmp_path, text):
    write_tree(tmp_path, {".spellwarden/config.yml": f"version: 1\n{text}\n"})
    with pytest.raises(SettingsError, match="model_hosts"):
        load_settings(str(tmp_path), config=None, flags=Flags(), env={})


def test_a_flag_and_the_variable_are_checked_too(tmp_path):
    for flags, env in ((Flags(model_hosts=("a.dev/x",)), {}), (Flags(), {"SPELLWARDEN_MODEL_HOSTS": "a.dev:1"}),
                       (Flags(model_hosts=("a.dev",) * (MAX_HOSTS + 1)), {})):
        with pytest.raises(SettingsError, match="--model-host|SPELLWARDEN_MODEL_HOSTS"):
            load_settings(str(tmp_path), config=None, flags=flags, env=env)
