"""P6-7: a scan without `--analyze` writes what 1.35.0 wrote, in every format, on a repository that holds each thing the analyzer
reads since 1.37.0 (recorded on the tree before the change by `tests/cli/analyzer_repo.py`)."""
from __future__ import annotations

import pytest
from analyzer_repo import FILES, FORMATS, GOLDEN, scan, settled, wire

pytestmark = pytest.mark.usefixtures("fails_at_high")


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_scan_without_analyze_is_byte_identical_to_the_one_before(make_repo, run_cli, tmp_path, monkeypatch, fmt):
    wire(monkeypatch.setattr)
    repo = make_repo(tmp_path / "repo", FILES)
    code, reports, err = scan(run_cli, repo, tmp_path / "out", formats=(fmt,))
    assert code == 1, err
    assert settled(fmt, reports[fmt]).encode("utf-8") == (GOLDEN / f"report.{fmt}").read_bytes().replace(b"\r\n", b"\n")
