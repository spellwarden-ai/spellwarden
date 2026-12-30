"""Engine 1.34.0 (text reading model spec 11, D70; claim C-F5): the CI workflow requires Python 3.14 and runs the 3.15 pre-release in
a job that may fail, on Linux only, with every action pinned to a commit."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8"))


def test_c_f5_python_3_14_is_in_the_required_matrix_and_3_15_is_a_job_that_may_fail():
    for name in ("check", "check-part"):  # the suite runs in `check-part`, whose results `check` sums up
        assert WORKFLOW["jobs"][name]["strategy"]["matrix"]["python"] == ["3.11", "3.12", "3.13", "3.14"]
    job = WORKFLOW["jobs"]["test-3-15"]
    assert job["runs-on"] == "ubuntu-latest" and job["continue-on-error"] is True
    setup = next(step for step in job["steps"] if str(step.get("uses", "")).startswith("actions/setup-python@"))
    assert setup["with"] == {"python-version": "3.15", "allow-prereleases": True}
    commands = " ".join(str(step.get("run", "")) for step in job["steps"])
    assert "pytest" in commands and "sys.modules['cryptography'] = None" in commands


def test_the_3_15_job_loads_the_four_grammars_before_the_suite_runs():
    """Text reading model spec 3.1, D70: the grammars are wheels that may be missing for a pre-release; the job says so first."""
    steps = WORKFLOW["jobs"]["test-3-15"]["steps"]
    named = [index for index, step in enumerate(steps) if "grammars load" in str(step.get("name", ""))]
    suite = [index for index, step in enumerate(steps) if "pytest" in str(step.get("run", ""))]
    assert len(named) == 1 and named[0] < suite[0]
    assert "textparse.language(grammar) for grammar in textparse.GRAMMARS" in " ".join(str(steps[named[0]]["run"]).split())


def test_c_f5_every_action_is_pinned_and_no_job_runs_on_macos():
    for name, job in WORKFLOW["jobs"].items():
        for step in job["steps"]:
            if "uses" in step:
                assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", step["uses"]), (name, step["uses"])
        runners = str(job.get("runs-on", "")) + str(job.get("strategy", {}).get("matrix", {}).get("os", ""))
        assert "macos" not in runners, name
