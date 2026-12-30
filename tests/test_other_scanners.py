"""`scripts/other_scanners.py`: totals only, a root that could not be scanned is counted and never flagged, and no network."""
import importlib.util
import json
import stat
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "other_scanners.py"
if not SCRIPT.exists():
    pytest.skip("scripts/ is not part of this checkout", allow_module_level=True)
spec = importlib.util.spec_from_file_location("other_scanners", SCRIPT)
script = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = script
spec.loader.exec_module(script)


def rows(*samples):
    return [{"id": name, "label": label, "path": name, **({"unit": unit} if unit else {})} for name, label, unit in samples]


def test_a_skill_counts_once_at_its_worst_root_and_a_failed_root_is_said():
    answers = {"a.1": {"high": False}, "a.2": {"high": True}, "b": None, "c": {"high": True}, "d": {"high": False}}
    table = script.totals(rows(("a.1", "malicious", "a"), ("a.2", "malicious", "a"), ("b", "malicious", None), ("c", "benign", None),
                               ("d", "benign", None)), lambda sample: answers[sample["id"]], 2)
    assert table == {"malicious": {"skills": 2, "not_scanned": 1, "flagged": {"high": 1}},
                     "benign": {"skills": 2, "not_scanned": 0, "flagged": {"high": 1}}}


@pytest.mark.parametrize("name, report, flagged", [
    ("skillspector", {"risk_assessment": {"score": 22, "recommendation": "CAUTION"}, "issues": [{"severity": "HIGH"}],
                      "analysis_completeness": {"is_complete": True}},
     {"finding at medium or above", "finding at high or above", "score above 20", "not SAFE"}),
    ("cisco-skill-scanner", {"findings": [{"severity": "MEDIUM"}, {"severity": "INFO"}]}, {"finding at medium or above"}),
    ("cisco-skill-scanner", {"findings": []}, set()),
])
def test_the_levels_of_each_scanner(name, report, flagged):
    assert {level for level, hit in script.SCANNERS[name].levels(report).items() if hit} == flagged


def test_the_vulnerability_archives_reach_the_scanner_that_reads_them(tmp_path):
    assert "SKILLSPECTOR_OSV_DB_PATH" not in script.quiet_environment("/h")
    assert script.quiet_environment("/h", tmp_path)["SKILLSPECTOR_OSV_DB_PATH"] == str(tmp_path)


@pytest.mark.skipif(sys.platform != "linux", reason="the script needs Linux")
def test_the_command_line_checks_the_version_and_prints_no_sample(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("SECRET_KEY_OF_THE_USER", "x")
    fake = tmp_path / "scanner"
    fake.write_text("#!/bin/sh\n[ \"$1\" = --version ] && echo 'scanner 1.2.3' && exit\n[ -z \"$SECRET_KEY_OF_THE_USER\" ] || exit 1\n"
                    "echo '{\"findings\": [{\"severity\": \"HIGH\"}]}'\n")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    unshare = tmp_path / "bin" / "unshare"
    unshare.parent.mkdir()
    unshare.write_text("#!/bin/sh\n[ \"$1\" = -rn ] || exit 1\nshift\nexec \"$@\"\n")
    unshare.chmod(0o755)
    monkeypatch.setenv("PATH", f"{unshare.parent}:/usr/bin:/bin")
    (tmp_path / "s" / "secret-name").mkdir(parents=True)
    manifest = tmp_path / "s.json"
    manifest.write_text(json.dumps({"set": "x", "benchmark_manifest_sha256": "0", "samples": rows(("secret-name", "malicious", None))}))
    argv = ["cisco-skill-scanner", "--program", str(fake), "--samples", str(tmp_path / "s"), "--manifest", str(manifest)]
    assert script.main([*argv, "--version", "9.9.9"]) == 2
    assert script.main([*argv, "--version", "1.2.3", "--osv-db", str(tmp_path)]) == 2
    assert script.main(["skillspector", *argv[1:], "--version", "1.2.3"]) == 2
    assert script.main([*argv, "--version", "1.2.3", "--out", str(tmp_path / "out.json")]) == 0
    said = capsys.readouterr().out + (tmp_path / "out.json").read_text()
    assert "secret-name" not in said and json.loads((tmp_path / "out.json").read_text())["malicious"]["flagged"][
        "finding at high or above"] == 1
