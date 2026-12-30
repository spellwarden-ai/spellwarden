"""Engine 1.38.1 (final review of 1.38.0, finding 1): with a baseline that accepted the first 100 SW-SKL-019 findings of a skill,
a new prose line that only names the fetch tool, added above them, fails `--fail-on medium` at medium, as it did in 1.37.0. 1.38.0
showed it low, moved it behind the rule's other findings, the per-rule cap of 100 cut it, and the scan passed."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("_spellwarden_tests_cli_conftest_1_38_1", Path(__file__).with_name("conftest.py"))
_cli_conftest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_cli_conftest)
make_repo = _cli_conftest.make_repo
run_cli = _cli_conftest.run_cli
_hermetic_git = _cli_conftest._hermetic_git

FRONT = "---\nname: demo\ndescription: A demo skill.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\n# Steps\n\n"
STEPS = "".join(f"Step {number}: the helper calls requests.get(source_{number}) for the data.\n\n" for number in range(120))


@pytest.mark.usefixtures("weighed_as_1_49_0")  # 2.0.0 lowered some severities (tests/weights_1_49_0.py)
def test_a_new_marker_above_100_accepted_findings_still_fails(tmp_path, make_repo, run_cli):
    repo = make_repo(tmp_path / "repo", {"skills/demo/SKILL.md": FRONT + STEPS})
    code, _out, err = run_cli(["baseline", "add", str(repo), "--all", "--reason", "Reviewed.", "--as-of", "2026-12-18"])
    assert code == 0, err
    make_repo(tmp_path / "repo", {"skills/demo/SKILL.md": FRONT + "Use WebFetch for the docs.\n\n" + STEPS})
    code, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry", "--fail-on", "medium",
                              "--as-of", "2026-12-18"])
    assert code == 1, err
    findings = json.loads(out)["findings"]
    (marker,) = [f for f in findings if f["rule_id"] == "SW-SKL-019" and f["location"]["line"] == 10]
    assert (marker["severity"], marker.get("lowered_from"), bool(marker.get("suppressed"))) == ("medium", None, False)
