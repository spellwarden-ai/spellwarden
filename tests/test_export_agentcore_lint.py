"""Engine 1.41.0, AWS AgentCore Policy export: the CloudFormation template the planner writes is accepted by cfn-lint, which knows
`AWS::BedrockAgentCore::Policy`, and a template with a wrong property is not (so the test can fail)."""
from __future__ import annotations

import json
import subprocess
import sys

from agentcore_support import MIXED_NAMES, load_planner, plan


def lint(path):
    # cfn-lint's console script is `cfnlint.runner:main`; one region keeps its output to what the template says
    code = "import sys; from cfnlint.runner import main; sys.argv[0] = 'cfn-lint'; sys.exit(main())"
    return subprocess.run([sys.executable, "-c", code, str(path), "--regions", "eu-central-1"], capture_output=True, text=True,
                          encoding="utf-8")


def test_cfn_lint_passes_the_template_with_and_without_denials(tmp_path):
    plan(load_planner(), tmp_path, MIXED_NAMES, out="with")
    plan(load_planner(), tmp_path, ["A___read"], out="without")
    for folder in ("with", "without"):
        done = lint(tmp_path / folder / "template.yaml")
        assert done.returncode == 0, done.stdout + done.stderr


def test_cfn_lint_fails_a_template_with_a_wrong_property_so_the_test_can_fail(tmp_path):
    document = json.loads((plan(load_planner(), tmp_path, MIXED_NAMES), (tmp_path / "out" / "template.yaml").read_text())[1])
    [key] = [key for key in document["Resources"] if key.startswith("SwGw006P")]
    document["Resources"][key]["Properties"]["Definition"] = {"Cedarx": {"Statement": "x"}}
    (tmp_path / "bad.json").write_text(json.dumps(document), encoding="utf-8")
    assert lint(tmp_path / "bad.json").returncode != 0
