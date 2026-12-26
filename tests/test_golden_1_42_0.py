"""Engine 1.43.0: a run that does not ask for the attestation format writes the bytes and exits with the code 1.42.0 did, for
every fixture repository and all seven report formats. `tests/golden/record_1_42_0.py` recorded the digests on the tree of
1.42.0; this computes them on the tree it runs in."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import pytest
from weights_1_49_0 import as_1_49_0_weighed  # noqa: F401

# 2.0.0 lowered the severity of some of these findings and changed nothing else of them (tests/weights_1_49_0.py)
pytestmark = pytest.mark.usefixtures("as_1_49_0_weighed")

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = json.loads((ROOT / "tests" / "golden" / "1.42.0" / "digests.json").read_text(encoding="utf-8"))


def _recorder():
    spec = importlib.util.spec_from_file_location("record_1_42_0", ROOT / "tests" / "golden" / "record_1_42_0.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RECORDER = _recorder()


def test_the_record_is_1_42_0s_and_covers_every_fixture_repository():
    assert GOLDEN["recorded_with"] == "1.42.0"
    assert sorted(GOLDEN["reports"]) == sorted(RECORDER.roots())
    assert len(GOLDEN["reports"]) >= 15


def test_every_report_of_every_fixture_repository_is_1_42_0s():
    assert RECORDER.report_digests() == GOLDEN["reports"]
