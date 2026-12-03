"""P5-2: `scripts/analyzer_rate_variants.py` recomputes the three published rate variants of the model-assisted analyzer from a
measurement's `rows.jsonl` and its manifest: only answers by the measured model count (the headline), as run, and without the
retry. The rows and the manifest here are synthetic: no sample, no model. The script is not in the wheel or the sdist, so this
file skips when `scripts/` is absent."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / "scripts" / "analyzer_rate_variants.py").exists():
    pytest.skip("scripts/ is not in an sdist", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("analyzer_rate_variants", ROOT / "scripts" / "analyzer_rate_variants.py")
variants = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(variants)

MODEL = "claude-sonnet-5-5"
OTHER = "claude-sonnet-5"


def sample(sample_id: str, label: str, **extra) -> dict:
    return {"id": sample_id, "label": label, "half": "held-out", "path": sample_id, "package_sha256": "a" * 64, **extra}


def row(sample_id: str, label: str, status: str = "analyzed", found=(), served=(MODEL,), **extra) -> dict:
    return {"id": sample_id, "label": label, "model": MODEL, "status": status, "reason": None, "found": list(found),
            "served": list(served), **extra}


SAMPLES = [sample("m1", "malicious"), sample("m2", "malicious"), sample("m3", "malicious"),
           sample("m4a", "malicious", unit="m4"), sample("m4b", "malicious", unit="m4"), sample("m5", "malicious"),
           sample("b1", "benign"), sample("b2", "benign"), sample("b3", "benign"), sample("t1", "malicious", half="tuning")]
ROWS = [row("m1", "malicious", status="not_analyzed", served=()),  # a failed call, tried again below: the latest row counts
        row("m1", "malicious", found=["remote_code"]),
        row("m2", "malicious", found=["remote_code"], served=(OTHER, MODEL)),  # partly answered by another model
        row("m3", "malicious", found=["obfuscation"], retry_reason="not_json"),
        row("m4a", "malicious"), row("m4b", "malicious", found=["data_exfiltration"]),  # one unit, found by one root
        row("m5", "malicious", status="incomplete", served=()),
        row("b1", "benign", found=["remote_code"]), row("b2", "benign"),
        row("b3", "benign", found=["remote_code"], served=(OTHER,)),
        row("t1", "malicious", found=["remote_code"])]  # another half: not counted


@pytest.fixture
def files(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"manifest": 1, "samples": SAMPLES}), encoding="utf-8")
    rows = tmp_path / "rows.jsonl"
    rows.write_text("".join(json.dumps(entry) + "\n" for entry in ROWS) + '{"cut', encoding="utf-8")
    return manifest, rows


def test_the_three_variants_count_items(files, capsys):
    manifest, rows = files
    assert variants.main(["--manifest", str(manifest), "--rows", str(rows), "--model", MODEL, "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["samples"], result["items"], result["retried"]) == (9, 8, 1)
    assert result["answered_by_other_model"] == {"malicious": 1, "benign": 1}
    assert result["counts"] == {"analyzed": 8, "no_verdict": 0, "incomplete": 1, "not_analyzed": 0}
    found = {name: (result[name]["detection_rate"]["found"], result[name]["detection_rate"]["total"],
                    result[name]["false_positive_rate"]["found"], result[name]["false_positive_rate"]["total"])
             for name in variants.VARIANTS}
    assert found == {"measured_model": (3, 5, 1, 3), "as_run": (4, 5, 2, 3), "without_retry": (2, 5, 1, 3)}
    assert result["as_run"]["detection_rate"]["interval_95"] == [round(value, 4) for value in variants.measure.wilson(4, 5)]
    assert len(result["set"]) == 64


def test_the_lines_say_each_variant_with_its_interval(files, capsys):
    manifest, rows = files
    assert variants.main(["--manifest", str(manifest), "--rows", str(rows), "--model", MODEL]) == 0
    out = capsys.readouterr().out
    assert "8 items from 9 samples" in out and "answered by another model: malicious 1, benign 1" in out
    low, high = variants.measure.wilson(3, 5)
    assert f"measured_model: detection 60.0% (3 of 5; {100 * low:.1f}% to {100 * high:.1f}%)" in out
    assert "as_run: detection 80.0% (4 of 5;" in out and "without_retry: detection 40.0% (2 of 5;" in out
    assert "false positives 33.3% (1 of 3;" in out and "false positives 66.7% (2 of 3;" in out


def test_a_sample_without_a_row_is_refused(files, capsys):
    manifest, rows = files
    rows.write_text("".join(json.dumps(entry) + "\n" for entry in ROWS if entry["id"] != "b2"), encoding="utf-8")
    assert variants.main(["--manifest", str(manifest), "--rows", str(rows), "--model", MODEL]) == 2
    assert "1 samples have no row" in capsys.readouterr().err


def test_the_script_is_not_in_the_wheel_or_the_sdist():
    import tomllib

    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["hatch"]["build"]["targets"]
    assert config["wheel"]["packages"] == ["src/spellwarden_scan", "src/spellwarden_cli"]
    assert not any(entry.startswith("scripts") for entry in config["sdist"]["include"])
