"""Agent telemetry normalised by 1.46.0 stays as it was: every shared vector and every fixture body of that release gives the
bytes 1.46.0 gave, with content and without. `tests/golden/record_otel_1_46_0.py` recorded the digests from the source of
1.46.0; this computes them on the tree it runs in."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

GOLDEN_DIR = Path(__file__).resolve().parents[1] / "golden"
RECORDER_PATH = GOLDEN_DIR / "record_otel_1_46_0.py"
RECORD_PATH = GOLDEN_DIR / "1.46.0" / "otel-records.json"
RECORD = json.loads(RECORD_PATH.read_text(encoding="utf-8"))


def _recorder():
    spec = importlib.util.spec_from_file_location("record_otel_1_46_0", RECORDER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RECORDER = _recorder()


def test_the_record_is_1_46_0s_and_whole():
    assert RECORD["recorded_with"] == "1.46.0"
    assert len(RECORD["records"]) == 428


def test_every_recorded_case_gives_the_same_bytes():
    """A vector or a body added after 1.46.0 is not in the record and is not compared; one that is gone is a failure."""
    now = RECORDER.case_digests()
    gone = [case for case in RECORD["records"] if case not in now]
    changed = [case for case, digest in RECORD["records"].items() if case in now and now[case] != digest]
    assert (gone, changed) == ([], []), "\n".join([*(f"gone: {case}" for case in gone), *(f"changed: {case}" for case in changed)])


def _refusal(root: Path) -> str:
    """The one line the recorder prints on stderr when it refuses `root`; the record must stay as it was."""
    helpers = root / "tests" / "otel"
    helpers.mkdir(parents=True)
    (helpers / "otel_support.py").write_text("raise RuntimeError('imported before the checks')\n", encoding="utf-8")
    before = RECORD_PATH.read_bytes()
    done = subprocess.run([sys.executable, str(RECORDER_PATH), str(root)], capture_output=True, text=True, check=False)
    assert RECORD_PATH.read_bytes() == before
    assert done.returncode == 1, done.stderr
    lines = done.stderr.splitlines()
    assert len(lines) == 1 and lines[0].startswith("refused: "), done.stderr
    return lines[0]


def test_the_recorder_refuses_another_tree(tmp_path):
    """The folder holds no scanner, so the one that is imported is this checkout's."""
    assert "does not lie under" in _refusal(tmp_path)


@pytest.mark.parametrize(("version", "dialects", "says"), [
    ("1.45.0", ("claude_code", "claude_platform", "openinference", "genai_legacy", "genai", "mcp"), "version"),
    ("1.46.0", ("claude_code", "claude_platform", "openinference", "genai_legacy", "genai", "mcp", "later"), "dialects"),
])
def test_the_recorder_refuses_a_scanner_that_is_not_1_46_0s(tmp_path, version, dialects, says):
    package = tmp_path / "src" / "spellwarden_scan"
    (package / "otel").mkdir(parents=True)
    (package / "__init__.py").write_text(f"__version__ = {version!r}\n", encoding="utf-8")
    (package / "otel" / "__init__.py").write_text(f"DIALECTS = {dialects!r}\n", encoding="utf-8")
    assert says in _refusal(tmp_path)
