"""Engine 1.31.0 (spec section 10, claims B1 to B8; roadmap P6-13 "Done when"): for each framework and language a fixture project
under `fixtures/frameworks/<case>/repo/` that connects to a plain-HTTP server and to a server launched from an unpinned package
gets both findings at the source file and line, and a computed declaration is the notice `framework_declaration_computed`. Each
case's `expected.json` holds the complete finding set, the computed declarations and the errors of a scan of a git repository
made from the case's files."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from conftest import scan_json

CASES = Path(__file__).resolve().parents[2] / "fixtures" / "frameworks"
NAMES = sorted(path.name for path in CASES.iterdir() if path.is_dir())
COMPUTED = re.compile(r"(.+):(\d+) (\w+): not judged, computed at run time \(a variable, a call or a parameter\): (.+)")


def files_of(case: str) -> dict[str, bytes]:
    root = CASES / case / "repo"
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


def test_there_is_a_case_for_each_framework_and_language():
    assert NAMES == ["computed", "langchain-js", "langchain-python", "notebook", "openai-js", "openai-python"]


@pytest.mark.parametrize("case", NAMES)
def test_the_scan_of_each_case_gives_exactly_its_expected_findings_notices_and_errors(case, make_repo, tmp_path, run_cli):
    expected = json.loads((CASES / case / "expected.json").read_text(encoding="utf-8"))
    code, report, _, err = scan_json(run_cli, make_repo(tmp_path / "repo", files_of(case)))
    assert report is not None, err
    assert code == expected["exit_code"], err
    assert sorted([f["rule_id"], f["location"]["path"], f["location"]["line"], f["item"]] for f in report["findings"]) == \
        expected["findings"]
    computed = [list(COMPUTED.fullmatch(notice["message"]).groups()) for notice in report["notices"]
                if notice["code"] == "framework_declaration_computed"]
    assert [[path, int(line), form, fields] for path, line, form, fields in computed] == expected["computed"]
    assert [[error["code"], error["path"]] for error in report["errors"]] == expected["errors"]


@pytest.mark.parametrize("case", ["langchain-python", "langchain-js", "openai-python", "openai-js", "notebook"])
def test_each_framework_case_holds_a_plain_http_finding_and_an_unpinned_launch_finding(case):
    rules = {finding[0] for finding in json.loads((CASES / case / "expected.json").read_text(encoding="utf-8"))["findings"]}
    assert {"SW-CFG-001", "SW-CFG-003"} <= rules
