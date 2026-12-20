"""Engine 1.41.0, AWS AgentCore Policy export: the four files, the README, the permit and the template the planner writes."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess

import pytest
from agentcore_support import ARN, BUILT, MIXED_NAMES, load_planner, pack_without_gw_006, plan, written

from spellwarden_scan.exports.agentcore import PERMIT, PERMIT_PATH, PLANNER_PATH, agentcore_files
from spellwarden_scan.packs import baseline_pack


def readme(files) -> str:
    return files["SPELLWARDEN-README.md"].decode("ascii")


def test_the_export_holds_four_files_and_the_sums_verify():
    files = agentcore_files(baseline_pack(), built_at=BUILT)
    assert sorted(files) == ["SHA256SUMS", "SPELLWARDEN-README.md", "agentcore/allow-everything-else.cedar", "agentcore/spellwarden_agentcore.py"]
    lines = files["SHA256SUMS"].decode("ascii").splitlines()
    assert [line.split("  ", 1)[1] for line in lines] == sorted(path for path in files if path != "SHA256SUMS")
    assert all(line.split("  ", 1)[0] == hashlib.sha256(files[line.split("  ", 1)[1]]).hexdigest() for line in lines)
    assert all(content.isascii() and b"\r" not in content for content in files.values())
    assert files == agentcore_files(baseline_pack(), built_at=BUILT)


def test_the_permit_file_says_what_it_does_and_is_one_cedar_policy():
    assert PERMIT.decode().splitlines()[-1] == "permit(principal, action, resource is AgentCore::Gateway);"
    assert PERMIT.decode().startswith("// Permits every tool call") and agentcore_files(baseline_pack(), built_at=BUILT)[PERMIT_PATH] == PERMIT
    import cedarpy

    assert len(re.findall(r"^permit\b", cedarpy.format_policies(PERMIT.decode()), re.MULTILINE)) == 1


def test_the_planner_carries_the_build_time_the_pack_and_the_verbs_only_while_sw_gw_006_is_on():
    on = agentcore_files(baseline_pack(), built_at=BUILT)[PLANNER_PATH].decode()
    off = agentcore_files(pack_without_gw_006(), built_at=BUILT)[PLANNER_PATH].decode()
    assert "BUILT = '2026-12-20T10:00:00Z'" in on and "PACK = 'Spellwarden Baseline for Agents'" in on and "VERSION = '1.0'" in on
    assert "VERBS = ['delete', 'drop', 'destroy', 'remove', 'purge', 'truncate', 'terminate', 'wipe', 'reset', 'force']" in on
    assert "VERBS = []" in off and on.replace("VERBS = []", "") != off


def test_the_readme_lists_each_enabled_rule_once_gives_the_seven_steps_and_the_limits_and_ends_with_the_guide():
    text = readme(agentcore_files(baseline_pack(), built_at=BUILT))
    assert "- Target: AWS AgentCore Policy" in text and "- SW-GW-006 (denied: the gateway cannot ask a person):" in text
    assert re.findall(r"^\d+\. ", text, re.MULTILINE) == [f"{n}. " for n in range(1, 8)]
    for needle in ("python3 -I agentcore/spellwarden_agentcore.py fetch --url", "Create a policy engine if you have none.",
                   "aws cloudformation deploy --template-file spellwarden-agentcore-out/template.yaml",
                   "Set the policy engine's mode on the gateway to ENFORCE. Until you do, nothing in this export is enforced.",
                   "AgentCore Policy names each tool exactly; it cannot deny tools by a pattern.",
                   "`fetch` does not support gateways with AWS IAM (SigV4) inbound authorisation",
                   "Checked against AgentCore Policy as documented on 20 December 2026. A later change at AWS may need a later Spellwarden engine release."):
        assert needle in text, needle
    assert text.rstrip().endswith("utm_campaign=policy-export") and not re.search(r"[\u2013\u2014!]", text)
    assert "on a gateway on" not in text
    rules = re.findall(r"^- (SW-[A-Z]+-\d+)", text, re.MULTILINE)
    assert sorted(rules) == sorted(set(rules)) and len(rules) == 8


def test_with_sw_gw_006_off_the_limits_start_with_nothing_is_enforced():
    text = readme(agentcore_files(pack_without_gw_006(), built_at=BUILT))
    assert "## Limits\n\n- Nothing is enforced: SW-GW-006 is off in this pack.\n- AgentCore Policy names each tool exactly" in text
    assert "SW-GW-006: Destructive tool verbs require human approval" in text.split("## Not included")[1].split("## Install")[0]


@pytest.fixture
def template(tmp_path):
    plan(load_planner(), tmp_path, MIXED_NAMES)
    return json.loads((tmp_path / "out" / "template.yaml").read_text(encoding="ascii")), tmp_path / "out"


def test_the_template_is_json_with_three_parameters_the_permit_under_a_condition_and_the_placeholder(template):
    document, folder = template
    assert document["Parameters"]["EnforcementMode"] == {"Type": "String", "Default": "ACTIVE", "AllowedValues": ["ACTIVE", "LOG_ONLY"]}
    assert document["Parameters"]["AllowEverythingElse"]["Default"] == "false"
    assert "covers every gateway the policy engine serves" in document["Parameters"]["AllowEverythingElse"]["Description"]
    assert document["Parameters"]["PolicyEngineId"]["AllowedPattern"] == r"^[A-Za-z][A-Za-z0-9_]*-[a-z0-9_]{10}$"
    assert set(document["Parameters"]) == {"PolicyEngineId", "EnforcementMode", "AllowEverythingElse"}
    assert document["Resources"]["SwAllowRest"]["Condition"] == "AllowEverythingElseOn"
    assert [k for k, v in document["Resources"].items() if "Condition" not in v and v["Type"] != "AWS::CloudFormation::WaitConditionHandle"]
    assert document["Resources"]["SpellwardenPlan"] == {"Type": "AWS::CloudFormation::WaitConditionHandle"}
    assert set(document["Outputs"]) == {"Pack", "PackVersion", "DeniedTools", "EnforcementMode", "Enforcing"}
    assert document["Outputs"]["DeniedTools"]["Value"] == "18" and document["Outputs"]["PackVersion"]["Value"] == "1.0"
    [key] = [key for key in document["Resources"] if key.startswith("SwGw006P")]
    policy = document["Resources"][key]["Properties"]
    # AWS changes everything of a policy but its name and its engine in place, and refuses that once a tool it names is gone: so the mode is
    # in the name, and nothing else of a policy can differ between two templates
    [file] = (folder / "policies").iterdir()
    assert policy["Name"] == {"Fn::If": ["LogOnly", file.stem + "L", file.stem]} and len(file.stem) == 47
    assert policy["Definition"] == {"Cedar": {"Statement": file.read_text().rstrip("\n")}}
    assert policy["Description"] == "Spellwarden: deny destructive tools (SW-GW-006)" and policy["ValidationMode"] == "IGNORE_ALL_FINDINGS"
    assert set(policy) == {"Name", "Description", "PolicyEngineId", "EnforcementMode", "ValidationMode", "Definition"}
    text = (folder / "template.yaml").read_text(encoding="ascii")
    assert text == json.dumps(document, ensure_ascii=True, sort_keys=True, indent=2) + "\n"


def test_a_plan_with_no_denial_writes_a_template_whose_only_unconditional_resource_is_the_placeholder(tmp_path):
    plan(load_planner(), tmp_path, ["A___read"])
    document = json.loads((tmp_path / "out" / "template.yaml").read_text(encoding="ascii"))
    assert [k for k, v in document["Resources"].items() if "Condition" not in v] == ["SpellwardenPlan"]
    assert document["Outputs"]["DeniedTools"]["Value"] == "0"


def test_the_same_plan_from_a_newer_pack_version_changes_the_version_output_and_no_resource(tmp_path):
    import dataclasses

    older = dataclasses.replace(baseline_pack(), version="1.0")
    newer = dataclasses.replace(baseline_pack(), version="1.1")
    plan(load_planner(older), tmp_path, MIXED_NAMES, out="one")
    plan(load_planner(newer), tmp_path, MIXED_NAMES, out="two")
    one = json.loads((tmp_path / "one" / "template.yaml").read_text(encoding="ascii"))
    two = json.loads((tmp_path / "two" / "template.yaml").read_text(encoding="ascii"))
    assert one["Resources"] == two["Resources"] and one["Outputs"]["PackVersion"]["Value"] == "1.0" and two["Outputs"]["PackVersion"]["Value"] == "1.1"
    assert written(tmp_path / "one")["version"] == "1.0"


def test_the_template_is_the_same_bytes_for_the_same_inputs(tmp_path):
    plan(load_planner(), tmp_path, MIXED_NAMES, out="one")
    plan(load_planner(), tmp_path, list(reversed(MIXED_NAMES)), out="two")
    assert (tmp_path / "one" / "template.yaml").read_bytes() == (tmp_path / "two" / "template.yaml").read_bytes()


@pytest.mark.skipif(shutil.which("python3.8") is None, reason="no Python 3.8 on this machine")
def test_the_planner_runs_on_python_3_8(tmp_path):
    from agentcore_support import planner_source, tools_file

    (tmp_path / "planner.py").write_text(planner_source(), encoding="ascii")
    tools_file(tmp_path / "tools.json", MIXED_NAMES)
    done = subprocess.run([shutil.which("python3.8"), "-I", str(tmp_path / "planner.py"), "plan", "--first-plan", "--gateway-arn", ARN, "--tools",
                           str(tmp_path / "tools.json"), "--out", str(tmp_path / "out")], capture_output=True, text=True, encoding="utf-8")
    assert done.returncode == 0 and "18 denied" in done.stdout
