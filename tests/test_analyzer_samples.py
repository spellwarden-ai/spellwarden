"""P5-2: `scripts/analyzer_samples.py` writes one set of the rule benchmark as skill directories and a manifest that
`scripts/measure_analyzer.py` accepts: one sample per skill root, the samples of an item with several roots joined by `unit`,
the stratum's label, the given half and the root's package hash, files of mode 0600 and nothing outside `--samples`. Every
sample here is a tiny harmless skill written by the test; no benchmark object is fetched. The script is not in the wheel or the
sdist, so this file skips when `scripts/` is absent."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / "scripts" / "analyzer_samples.py").exists():
    pytest.skip("scripts/ is not in an sdist", allow_module_level=True)


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


samples_script = _load("analyzer_samples", ROOT / "scripts" / "analyzer_samples.py")
measure = _load("measure_analyzer_for_samples", ROOT / "scripts" / "measure_analyzer.py")

ONE = {"SKILL.md": b"---\nname: one\ndescription: d\n---\n\nFormats code.\n", "scripts/run.sh": b"echo hi\n"}
TWO = {"SKILL.md": b"---\nname: two\ndescription: d\n---\n\nLists files.\n"}
THREE = {"SKILL.md": b"---\nname: three\ndescription: d\n---\n\nReads notes.\n"}


def fake_benchmark():
    roots = {"single": [ONE], "double": [TWO, THREE], "elsewhere": [ONE]}
    items = [{"id": item_id, "set": "elsewhere-set" if item_id == "elsewhere" else "test-set",
              "stratum": "good" if item_id == "single" else "bad",
              "roots": [{"package_sha256": measure.sample_hash(files)} for files in roots[item_id]]} for item_id in roots]
    strata = {"good": {"label": "benign"}, "bad": {"label": "malicious"}}
    manifest = SimpleNamespace(sets={"test-set": {"role": "test", "strata": strata},
                                     "tuning-set": {"role": "tuning", "strata": strata}},
                               items=items, sha256="f" * 64)
    return manifest, lambda item, _objects: roots[item["id"]]


def test_one_sample_per_root_joined_by_unit_with_the_stratum_s_label_and_the_half():
    manifest, rebuild = fake_benchmark()
    pairs = samples_script.samples_of(manifest, None, rebuild, "test-set", "held-out")
    assert [sample for sample, _ in pairs] == [
        {"id": "single", "label": "benign", "half": "held-out", "path": "single/1", "package_sha256": measure.sample_hash(ONE),
         "stratum": "good"},
        {"id": "double.1", "label": "malicious", "half": "held-out", "path": "double/1", "package_sha256": measure.sample_hash(TWO),
         "stratum": "bad", "unit": "double"},
        {"id": "double.2", "label": "malicious", "half": "held-out", "path": "double/2",
         "package_sha256": measure.sample_hash(THREE), "stratum": "bad", "unit": "double"}]
    with pytest.raises(ValueError):
        samples_script.samples_of(manifest, None, rebuild, "no-such-set", "tuning")


def test_the_half_follows_the_set_s_role_and_a_mismatch_is_refused():
    """Review B4: a set of role `test` is the half `held-out`, a set of role `tuning` the half `tuning`. Without `--half` the
    half is the role's; a `--half` that disagrees is refused, so a test set is never written as a tuning half."""
    assert samples_script.ROLE_HALF == {"tuning": "tuning", "test": "held-out"}
    manifest, rebuild = fake_benchmark()
    assert {sample["half"] for sample, _ in samples_script.samples_of(manifest, None, rebuild, "test-set", None)} == {"held-out"}
    manifest.items.append({"id": "tuned", "set": "tuning-set", "stratum": "good",
                           "roots": [{"package_sha256": measure.sample_hash(ONE)}]})
    rebuild_tuned = lambda item, objects: [ONE] if item["id"] == "tuned" else rebuild(item, objects)  # noqa: E731
    tuned = samples_script.samples_of(manifest, None, rebuild_tuned, "tuning-set", None)
    assert [(sample["id"], sample["half"]) for sample, _ in tuned] == [("tuned", "tuning")]
    with pytest.raises(ValueError, match="role test"):
        samples_script.samples_of(manifest, None, rebuild, "test-set", "tuning")
    with pytest.raises(ValueError, match="role tuning"):
        samples_script.samples_of(manifest, None, rebuild_tuned, "tuning-set", "held-out")


def test_the_written_samples_and_manifest_are_accepted_by_measure_analyzer(tmp_path):
    manifest, rebuild = fake_benchmark()
    pairs = samples_script.samples_of(manifest, None, rebuild, "test-set", None)
    for sample, files in pairs:
        samples_script.write_sample(tmp_path / "samples" / sample["path"], files)
    (tmp_path / "manifest.json").write_text(json.dumps({"manifest": 1, "set": "test-set",
                                                        "samples": [sample for sample, _ in pairs]}), encoding="utf-8")
    accepted = measure.load_manifest(tmp_path / "manifest.json")
    assert len(accepted) == 3
    for sample in accepted:
        files, executable = measure.checked_sample(sample, tmp_path / "samples")
        assert executable == frozenset()
    if os.name != "nt":
        assert (tmp_path / "samples" / "single" / "1" / "scripts" / "run.sh").stat().st_mode & 0o777 == 0o600


def test_a_path_that_leaves_the_sample_directory_is_refused(tmp_path):
    with pytest.raises(ValueError):
        samples_script.write_sample(tmp_path / "sample", {"../escape.md": b"x"})
    assert not (tmp_path / "escape.md").exists()


def test_samples_and_manifest_inside_the_repository_or_a_full_directory_are_refused(tmp_path, capsys):
    common = ["--set", "tuning", "--half", "tuning"]
    assert samples_script.main([*common, "--samples", str(ROOT / "never"), "--manifest-out", str(tmp_path / "m.json")]) == 2
    assert samples_script.main([*common, "--samples", str(tmp_path / "s"), "--manifest-out", str(ROOT / "m.json")]) == 2
    full = tmp_path / "full"
    full.mkdir()
    (full / "x").write_text("x", encoding="utf-8")
    assert samples_script.main([*common, "--samples", str(full), "--manifest-out", str(tmp_path / "m.json")]) == 2
    err = capsys.readouterr().err
    assert "outside this repository" in err and "new or empty directory" in err
    assert not (ROOT / "never").exists() and not (ROOT / "m.json").exists()

