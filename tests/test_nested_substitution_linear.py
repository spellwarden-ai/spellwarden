"""Engine 1.35.0 (spec 6, claim C-D1): nested shell forms are read in linear time. The bound is relative to a baseline of work in
the same process (best of three, an 8 times range: linear 8, quadratic 64, cubic 512), never an absolute budget."""
from __future__ import annotations

import gc
import time

import pytest
from conftest import make_package

from spellwarden_scan import RuleSet, scan_skill_package

RULES = RuleSet.baseline()
SMALL, LARGE, RATIO = 200, 1600, 24
QUADRATIC = 64  # (LARGE / SMALL) ** 2
PAUSE = 2.0  # seconds that a single run may take on a shared runner whatever its base: the arithmetic base is 3 ms, and one run beside it
# took 0.5 s twice on Python 3.11 late in the suite. The red run takes about 100 s.


def _scan(name: str, text: str) -> float:
    package = make_package({"SKILL.md": "---\nname: demo\ndescription: A demo skill for the tests.\n---\n\n# demo\n\nRun it.\n",
                            name: text})
    collecting = gc.isenabled()
    gc.disable()  # late in the suite one collection walks the objects of 20,000 tests, which is no time of the scan
    try:
        start = time.perf_counter()
        scan_skill_package(package, RULES)
        return time.perf_counter() - start
    finally:
        if collecting:
            gc.enable()


def _best(name: str, text: str, runs: int = 3) -> float:
    return min(_scan(name, text) for _ in range(runs))


def _assert_linear(name: str, make) -> None:
    base = _best(name, make(SMALL))
    # The red run on 1.34.0 takes about 100 s: one run over the quadratic shape stops at once. A single run is never held to RATIO:
    # on a shared runner one cold run of a 20 ms base measured 28 times (Python 3.11, PR 109), so RATIO judges the best of three.
    first = _scan(name, make(LARGE))
    assert first <= max(QUADRATIC * base, PAUSE), f"{LARGE} levels took {first:.2f} s, {first / base:.0f} times the {SMALL}-level {base:.3f} s"
    big = min(first, _best(name, make(LARGE), 2))
    assert big <= RATIO * base, f"{LARGE} levels took {big:.2f} s, {big / base:.0f} times the {SMALL}-level {base:.3f} s"


def _opened(opener: str, n: int) -> str:
    """`opener` n times, a backslash-newline after every 50: a line over `LINE_MAX` goes to the floor and builds no deep tree."""
    return "".join(opener + ("\\\n" if i % 50 == 49 else "") for i in range(n))


SHAPES = {
    "substitution": ("a.sh", lambda n: _opened("$(echo ", n) + "env" + ")" * n + "\n"),
    "parameter": ("a.sh", lambda n: 'x="' + _opened("${a:-", n) + "env" + "}" * n + '"\n'),
    "arithmetic": ("a.sh", lambda n: "x=$(( " + "( " * n + "1" + " )" * n + " ))\n"),
    "chain": ("a.sh", lambda n: 'bash -c "bash -c \\"bash -c \'env\'\\"" \n' * n),
}


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_nested_shell_forms_are_read_in_linear_time(shape):
    name, make = SHAPES[shape]
    _assert_linear(name, make)
