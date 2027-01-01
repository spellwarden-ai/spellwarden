"""1.36.0: the Windows suite runs in parts, since 2.1.0 the Linux suites too (`.github/workflows/check.yml`, `tests/conftest.py`). No test may fall between the parts,
and the check that branch protection requires keeps its name and passes only when every part passed."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from conftest import SHARD_VARIABLE, read_shard, shard_of

ROOT = Path(__file__).resolve().parents[1]
JOBS = yaml.safe_load((ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8"))["jobs"]
PINNED = [2, 2, 3, 2, 3, 1]  # the CRC-32 of the ids, so a change of the hash (or a salted one) shows
SUITE = "def test_a(): pass\ndef test_b(): pass\nimport pytest\n@pytest.mark.parametrize('n', range(40))\ndef test_c(n): pass\n"


@pytest.mark.parametrize(("name", "runner"), [("check-os-part", "windows-latest"), ("check-part", "ubuntu-latest")])
def test_the_parts_are_all_there_and_each_runs_the_whole_suites_share(name, runner):
    job = JOBS[name]
    parts = job["strategy"]["matrix"]["part"]
    assert not {"include", "exclude"} & set(job["strategy"]["matrix"]) and "continue-on-error" not in job
    assert job["runs-on"] == runner and job["strategy"]["fail-fast"] is False and job["timeout-minutes"] <= 110
    assert parts == list(range(1, len(parts) + 1))
    (step,) = [step for step in job["steps"] if "pytest" in step.get("run", "")]
    assert step["env"] == {SHARD_VARIABLE: "${{ matrix.part }}/" + str(len(parts))} and "if" not in step
    assert not re.search(r" (-k|-m|--ignore|--deselect|tests/)", step["run"])
    assert job["name"].endswith(f"of {len(parts)})")
    runs = [(step.get("if"), step["run"]) for step in job["steps"] if "run" in step]
    assert ("matrix.part == 1", "uv run --locked ruff check src tests benchmarks") in runs and ("matrix.part == 1", "uv build") in runs


def test_the_parts_of_the_python_pre_release_are_all_there():
    """Nothing sums this job up, because it may fail: a part too few would show nowhere."""
    job = JOBS["test-3-15"]
    parts = job["strategy"]["matrix"]["part"]
    assert parts == list(range(1, len(parts) + 1)) and job["strategy"] == {"fail-fast": False, "matrix": {"part": parts}}
    (step,) = [step for step in job["steps"] if "pytest" in step.get("run", "")]
    assert step["env"] == {SHARD_VARIABLE: "${{ matrix.part }}/" + str(len(parts))} and "if" not in step
    assert step["run"] == 'uv run --locked pytest -q -m "not slow"' and job["name"] == f"test-3-15 (${{{{ matrix.part }}}} of {len(parts)})"


@pytest.mark.parametrize("name", ["check-os", "check"])
def test_the_required_checks_keep_their_names_and_pass_only_when_every_part_passed(name):
    job = JOBS[name]
    if name == "check":  # GitHub names a job of a matrix without a name of its own `check (3.11)`
        assert "name" not in job and job["strategy"]["matrix"] == {"python": JOBS["check-part"]["strategy"]["matrix"]["python"]}
    else:
        assert job["name"] == "check-os (windows-latest)"
    assert job["needs"] == f"{name}-part"
    assert job["if"] == "${{ always() }}"  # a skipped required check counts as passed, so a failed part must not skip it
    (step,) = job["steps"]
    assert step["env"] == {"RESULT": f"${{{{ needs.{name}-part.result }}}}"} and step["run"].rstrip().endswith('[ "$RESULT" = success ]')


def _pytest(directory: Path, shard: str | None, *extra: str) -> tuple[int, list[str], str]:
    environment = {name: value for name, value in os.environ.items() if name != SHARD_VARIABLE and name != "PYTEST_ADDOPTS"}
    if shard is not None:
        environment[SHARD_VARIABLE] = shard
    done = subprocess.run([sys.executable, "-m", "pytest", "-q", *extra, "-p", "no:cacheprovider", "--rootdir", str(directory),
                           str(directory)], capture_output=True, text=True, env=environment, timeout=120)
    return done.returncode, [line for line in done.stdout.splitlines() if "::" in line], done.stdout + done.stderr


def test_every_test_is_in_exactly_one_part(tmp_path):
    (tmp_path / "conftest.py").write_text((ROOT / "tests" / "conftest.py").read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "test_sample.py").write_text(SUITE, encoding="utf-8")
    _code, whole, _ = _pytest(tmp_path, None, "--collect-only")
    parts = [_pytest(tmp_path, f"{part}/3", "--collect-only") for part in (1, 2, 3)]
    assert len(whole) == 42 and sorted(line for _, lines, _ in parts for line in lines) == sorted(whole)
    assert all(code == 0 and lines for code, lines, _ in parts)
    assert f"part 2 of 3: {len(parts[1][1])} of the suite's 42 tests" in parts[1][2]
    code, _, output = _pytest(tmp_path, "4/3")  # a malformed part stops the run: no test is run, none passes
    assert code == 4 and "passed" not in output and SHARD_VARIABLE in output


@pytest.mark.parametrize("value", ["", "0/3", "4/3", "1", "a/b", "1/3 ", "1/0"])
def test_a_malformed_part_is_refused(value):
    with pytest.raises(pytest.UsageError):
        read_shard(value)


def test_the_part_of_a_test_is_fixed():
    assert [shard_of(f"tests/test_a.py::test_{name}", 3) for name in "abcdef"] == PINNED
    assert {shard_of(f"tests/test_a.py::test_c[{number}]", 3) for number in range(50)} == {1, 2, 3}
