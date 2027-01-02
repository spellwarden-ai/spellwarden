"""Phase 3 batch 2a spec 11.5 and T-8: a repository scan without `--format cyclonedx` gives the reports 1.13.0 gave, byte for
byte, apart from the scanner version each report names (recorded by tests/golden/record_1_13_0.py at 1.13.0)."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from conftest import _RUNNER_VARIABLES
from golden_fix import without_fix_guidance
from golden_lint import without_lint
from golden_new_rules import without_new_rules
from rule_facts import ADDED_SINCE_2_0_0
from weights_1_49_0 import as_1_49_0_weighed  # noqa: F401

from spellwarden_scan import RULES_VERSION, __version__

# 2.0.0 lowered the severity of some of these findings and changed nothing else of them (tests/weights_1_49_0.py)
pytestmark = pytest.mark.usefixtures("as_1_49_0_weighed")

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "tests" / "golden" / "1.13.0"
_spec = importlib.util.spec_from_file_location("record_1_13_0", ROOT / "tests" / "golden" / "record_1_13_0.py")
record = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(record)


@pytest.fixture(scope="module")
def fresh(tmp_path_factory):
    base = tmp_path_factory.mktemp("golden-1-13-0")
    out = base / "out"
    out.mkdir()
    with pytest.MonkeyPatch.context() as patch:  # the scan must read the golden repository's own baseline, as a local run
        for name in _RUNNER_VARIABLES:
            patch.delenv(name, raising=False)
        code = record.scan(record.build_repo(base / "repo"), out)
    return code, out


def test_the_scan_still_fails_on_its_findings(fresh):
    code, _ = fresh
    assert code == 1


@pytest.mark.parametrize("fmt, name", record.OUTPUTS)
def test_each_report_is_the_1_13_0_report_byte_for_byte(fresh, fmt, name):
    _, out = fresh
    # 1.17.0: the description lint is the one addition (Phase 4 batch B spec 11.4); taken out, every byte is 1.13.0's
    # 1.21.0: so is the fix guidance, with the rule links set back as 1.20.0 wrote them (golden_fix.py, E-7)
    produced = without_lint(name, without_fix_guidance(name, (out / name).read_bytes().decode("utf-8")))
    # 1.29.0 (engine 1.29.0 false-positives spec 5.15, T15b): SW-CFG-009's evidence names the ref, `ref=(none)` here; 1.13.0 wrote none
    produced = produced.replace(" ref=(none) (no declared commit pin)", " (no declared commit pin)")
    recorded = (GOLDEN / "out" / name).read_bytes().decode("utf-8")
    if name == "report.sarif":
        produced = record.sarif_as_recorded(without_new_rules(name, produced, ADDED_SINCE_2_0_0))
    assert record.as_recorded(produced, __version__, RULES_VERSION) == recorded, f"the {fmt} report changed"
