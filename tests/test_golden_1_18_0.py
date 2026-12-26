"""1.19.0: a scan without `--staged` writes, for every fixture root, the reports the released 1.18.0 writes, byte for byte
in its seven formats, once the scanner's version is set back to 1.18.0 where a report prints it (and a CycloneDX document's
`serialNumber`, a digest of the whole document, is left out), with the same exit code. tests/golden/record_release_1_18_0.py
recorded the digests from the tag v1.18.0; this test runs offline on Linux and Windows."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from golden_fix import before_fix_guidance
from weights_1_49_0 import as_1_49_0_weighed  # noqa: F401

from spellwarden_scan import __version__

# 2.0.0 lowered the severity of some of these findings and changed nothing else of them (tests/weights_1_49_0.py)
pytestmark = pytest.mark.usefixtures("as_1_49_0_weighed")

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("record_release_1_18_0", ROOT / "tests" / "golden" / "record_release_1_18_0.py")
record = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(record)
RECORDED_PATH = record.GOLDEN / "outputs.json"


def _recorded() -> dict:
    return json.loads(RECORDED_PATH.read_text(encoding="utf-8"))


def _roots() -> list[str]:
    # Engine 1.20.0 (C40a): the fixture homes whose files 1.20.0 changes are skipped; the record keeps them
    if not RECORDED_PATH.exists():
        return ["(not recorded)"]
    # 1.22.0 (P6-4 spec 6.9): and the fixture whose reports normalisation changes
    return sorted(set(_recorded()["roots"]) - set(record.reports.FIXTURES_CHANGED_IN_1_20_0)
                  - set(record.reports.FIXTURES_CHANGED_IN_1_22_0)
                  - set(record.reports.FIXTURES_CHANGED_IN_2_0_0) - set(record.reports.FIXTURES_CHANGED_IN_1_29_0)
                  - set(record.reports.FIXTURES_CHANGED_IN_1_30_0)  # 1.30.0 (spec 5.20, D1)
                  - set(record.reports.FIXTURES_CHANGED_IN_1_34_0))  # 1.34.0 (spec 7.1)


def test_the_record_is_the_release_and_covers_every_fixture_root():
    recorded = _recorded()
    assert (recorded["scanner_version"], recorded["release_tag"], recorded["as_of"]) == ("1.18.0", "v1.18.0", record.reports.AS_OF)
    assert set(recorded["roots"]) == set(record.scan_roots()) - set(record.ADDED_AFTER_1_18_0)
    assert {"fixtures/html-escape", "fixtures/presets", "fixtures/repos/preset/repo"} <= set(recorded["roots"])
    formats = {fmt for fmt, _ in record.reports.ALL_FORMATS}
    assert all(set(entry["outputs"]) == formats for entry in recorded["roots"].values())


@pytest.mark.parametrize("root", _roots())
def test_without_staged_every_report_is_the_1_18_0_report_but_for_the_version(root, tmp_path):
    expected = _recorded()["roots"][root]
    code, outputs = record.reports.render(record.reports.build_repo(root, tmp_path / "repo"), tmp_path / "out",
                                          formats=record.reports.ALL_FORMATS)
    got = {fmt: record.digest(record.reports.as_version(fmt, before_fix_guidance(fmt, data), __version__, record.RECORDED_VERSION))
           for fmt, data in outputs.items()}
    assert code == expected["exit_code"]
    assert got == expected["outputs"]
