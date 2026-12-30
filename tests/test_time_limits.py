"""The three attempts of a missed time limit (tests/conftest.py), each case in a pytest of its own."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import SHARD_VARIABLE, forget_answers

from spellwarden_scan.rules import remembered

TESTS = Path(__file__).resolve().parent
START = """import time
from pathlib import Path

ASKED = Path(__file__).with_name("asked")


def attempt():
    with ASKED.open("a") as out:
        out.write("x")
    return len(ASKED.read_text())

"""


def run(folder: Path, body: str) -> tuple[int, str, int]:
    """The exit code, the output, and how often the test ran."""
    (folder / "test_case.py").write_text(START + body, encoding="utf-8")
    path = os.pathsep.join([str(TESTS), str(TESTS.parent / "src")])
    outer = {name: value for name, value in os.environ.items() if name not in (SHARD_VARIABLE, "PYTEST_ADDOPTS")}
    done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "conftest", "-p", "no:cacheprovider", "--rootdir", str(folder),
                           "test_case.py"], cwd=folder, env={**outer, "PYTHONPATH": path}, capture_output=True, text=True,
                          timeout=120, check=False)
    asked = folder / "asked"
    return done.returncode, done.stdout + done.stderr, len(asked.read_text()) if asked.exists() else 0


@pytest.mark.parametrize("slow", [1, 2])
def test_a_limit_missed_by_a_pause_of_the_machine_holds_at_a_later_attempt_and_is_named(tmp_path, slow):
    code, said, times = run(tmp_path, f"""
def test_it(tmp_path):
    started = time.monotonic()
    time.sleep(1.2 if attempt() <= {slow} else 0)
    assert time.monotonic() - started < 1
""")
    assert (code, times) == (0, slow + 1), said
    assert "time limits measured again" in said and f"test_it: held at attempt {slow + 1}" in said


def test_a_limit_missed_every_time_fails_after_three_attempts(tmp_path):
    code, said, times = run(tmp_path, """
def test_it():
    started = time.monotonic()
    attempt()
    time.sleep(0.1)
    assert (
        time.monotonic() - started
        < 0.05
    )
""")
    assert (code, times) == (1, 3), said
    assert "1 failed" in said and "measured again" not in said


@pytest.mark.parametrize("line", [
    "assert attempt() == 2",
    "assert attempt() > 1",
    "if attempt() == 1: raise ValueError('wrong')",
])
def test_every_other_failure_stands_at_once(tmp_path, line):
    code, said, times = run(tmp_path, f"""
def test_it():
    time.monotonic()
    {line}
""")
    assert (code, times) == (1, 1), said


def test_a_bound_in_a_file_without_a_clock_stands_at_once(tmp_path):
    code, said, times = run(tmp_path, """
def test_it():
    assert 3 - attempt() < 2
""")
    assert (code, times) == (1, 1), said


def test_a_later_attempt_that_is_wrong_in_another_way_does_not_hide_the_first(tmp_path):
    code, said, times = run(tmp_path, """
def test_it():
    now = attempt()
    assert now < 2 and now < 1, "too slow"
    raise ValueError("wrong") if time.monotonic() else None
""")
    assert (code, times) == (1, 3) and "too slow" in said, said


def test_nothing_remembered_makes_a_later_attempt_quick():
    asked = []
    ask = remembered.remembered(lambda text: asked.append(text) or len(text))
    assert (ask("a text"), ask("a text"), len(asked)) == (6, 6, 1)
    from spellwarden_scan.rules import skill

    cached = [value for value in vars(skill).values() if callable(getattr(value, "cache_clear", None))]
    assert cached
    forget_answers()
    assert (ask("a text"), len(asked)) == (6, 2)
    assert all(value.cache_info().currsize == 0 for value in cached)


@pytest.mark.parametrize(("clock", "left"), [("time.monotonic()", "0"), ("None", "1")])
def test_what_an_earlier_test_left_is_cleared_away_before_a_test_that_reads_a_clock(tmp_path, clock, left):
    code, said, _times = run(tmp_path, f"""
import gc
import weakref

LEFT = []


class Ring:
    pass


def test_a():
    gc.disable()
    ring = Ring()
    ring.itself = ring
    LEFT.append(weakref.ref(ring))


def test_b():
    {clock}
    assert sum(ref() is not None for ref in LEFT) == {left}
""")
    assert code == 0, said
