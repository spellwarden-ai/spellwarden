"""The chart of the README, the tables of `docs/test-report.md` and the shares both pages name all come from `benchmarks/comparison.json`."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "comparison_report.py"
if not SCRIPT.exists() or not (ROOT / "benchmarks" / "comparison.json").exists():
    pytest.skip("scripts/ and benchmarks/ are not part of this checkout", allow_module_level=True)
spec = importlib.util.spec_from_file_location("comparison_report", SCRIPT)
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)
SETS = json.loads(script.DATA.read_text(encoding="utf-8"))["none"]


def test_the_chart_and_the_tables_are_what_the_script_writes():
    for path, text in script.texts().items():
        assert path.read_text(encoding="utf-8").replace("\r\n", "\n") == text, path.name


def test_the_readme_names_the_shares_of_the_chart():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    said = re.search(r'alt="(Malicious skills found[^"]*)"', readme)[1]
    for one in SETS.values():
        for row in script.shown(one):
            found, flagged = script.share(row[3], one["malicious"]), script.share(row[4], one["harmless"])
            assert f"{script.NAMES[row[0]]} {found:.1f}% and {flagged:.1f}%" in said


@pytest.mark.parametrize("page", ["README.md", "docs/test-report.md"])
def test_the_levels_to_choose_from_have_their_measured_shares(page):
    text, one = (ROOT / page).read_text(encoding="utf-8").replace("**", ""), SETS["msb-test"]
    for level, name in (("judged high+", "`high`"), ("recommended", "`recommended`"), ("judged medium+", "`medium`")):
        row = next(row for row in one["rows"] if row[0] == "ours" and row[2] == level)
        shares = f"| {script.share(row[3], one['malicious']):.1f}% | {script.share(row[4], one['harmless']):.1f}% |"
        assert any(line.startswith(f"| {name}") and shares in line for line in text.splitlines()), (page, level)
