"""Engine 1.38.1 (final review of 1.38.0): the precision pass of 1.38.0 is withdrawn, and the scanner reads every rule as 1.37.0
did. Two review rounds after the release each found a line 1.37.0 judged that 1.38.0 missed: SW-SKL-009 lines behind a command
that runs its arguments or after an unpinned install, and fetch-tool markers that the per-rule cap and a baseline let pass
`--fail-on`. The source of the rules, the scan and the report is 1.37.0's; only the version and the rules version moved.
Synthetic lines only."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from conftest import as_of_1_41_0, clean_md, make_package

from spellwarden_scan import RuleSet, scan_skill_package

RULES = RuleSet.baseline()
ROOT = Path(__file__).resolve().parents[1]
# the source of the rules, the scan and the report, the fixture 1.38.0 re-recorded and the golden records 1.38.0 extended
SAME_AS_1_37_0 = ("src/spellwarden_scan/rules/skill.py", "src/spellwarden_scan/scan.py", "src/spellwarden_cli/report.py",
                  "fixtures/skills/SW-SKL-019/positive/expected.json", "tests/golden/fixture_reports.py", "tests/golden_1_29_0.py",
                  "tests/test_golden_as_version.py", "tests/test_1_29_1_negation_governs.py")


@pytest.mark.parametrize("path", SAME_AS_1_37_0)
def test_the_file_is_1_37_0s(path):
    try:
        old = subprocess.run(["git", "show", f"v1.37.0:{path}"], capture_output=True, check=True, cwd=ROOT).stdout
        old = as_of_1_41_0(path, old.decode("utf-8")).encode("utf-8")  # 1.39.0, 1.40.0 and 1.41.0: what changed since 1.37.0
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("the v1.37.0 tag is not in this checkout")
    assert (ROOT / path).read_bytes().replace(b"\r\n", b"\n") == old.replace(b"\r\n", b"\n")


def test_a_prose_line_that_only_names_the_fetch_tool_is_medium_again():
    result = scan_skill_package(make_package({"SKILL.md": clean_md() + "Use WebFetch for the docs.\n"}), RULES)
    assert [(f.severity, f.lowered_from) for f in result.findings if f.rule_id == "SW-SKL-019"] == [("medium", None)]
