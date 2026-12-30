"""Engine 1.40.0: every report that has none of the shapes the release changes is 1.39.0's, but for the scanner version and the
rules version. `tests/golden/record_1_39_0.py` recorded the digests on the tree of 1.39.0; this computes them on the tree it runs
in. A server read well on 1.39.0 gives the same probe result and the same requests, a fixture the same findings, a repository the
same reports."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from weights_1_49_0 import as_1_49_0_weighed  # noqa: F401

from spellwarden_scan import ProbeResult

# 2.0.0 lowered the severity of some of these findings and changed nothing else of them (tests/weights_1_49_0.py)
pytestmark = pytest.mark.usefixtures("as_1_49_0_weighed")

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = json.loads((ROOT / "tests" / "golden" / "1.39.0" / "digests.json").read_text(encoding="utf-8"))


def _recorder():
    spec = importlib.util.spec_from_file_location("record_1_39_0", ROOT / "tests" / "golden" / "record_1_39_0.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RECORDER = _recorder()


def test_the_record_is_1_39_0s_and_holds_every_recorded_exchange():
    assert GOLDEN["recorded_with"] == "1.39.0"
    assert sorted(GOLDEN["probes"]) == sorted(path.stem for path in (ROOT / "tests" / "recorded").glob("probe_*.json"))


def test_every_finding_of_every_fixture_is_1_39_0s():
    assert RECORDER.finding_digest() == GOLDEN["findings"]


@pytest.mark.parametrize("name", sorted(GOLDEN["probes"]))
def test_every_recorded_exchange_gives_the_result_and_the_requests_of_1_39_0(name, monkeypatch):
    if name == "probe_redirect":  # 1.40.0 says that the answers were redirects; nothing else of the result differs
        whole = ProbeResult.to_dict

        def before(self):
            return {name: value for name, value in whole(self).items()
                    if (name, value) not in (("tools_partial", "redirected"), ("capabilities_unread", "redirected"))}

        monkeypatch.setattr(ProbeResult, "to_dict", before)
    assert RECORDER.probe_digests()[name] == GOLDEN["probes"][name]


def test_the_reports_of_the_fixture_repositories_are_1_39_0s_but_for_the_two_versions():
    assert RECORDER.report_digests() == GOLDEN["reports"]
