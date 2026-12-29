"""Engine 1.33.0, plan revision 4 (structural change S-A): the regression lock of the skill recall plan. Each case under
`tests/fixtures/skill_recall_regressions/` is a reproducer from a review round with the verdict the spec and the owner decisions
give for it (rule, severity, exit code, errors); this test runs the real command, `spellwarden scan`, on each. A later change
that undoes an earlier fix fails here by name. The case format is described in `tests/skill_recall_regression_cases.py`."""
from __future__ import annotations

import json
import os
import time

import pytest

from skill_recall_builders import BUILDERS
from skill_recall_regression_cases import GIT_ENV, SCAN_FLAGS, USER_SCAN_FLAGS, USER_VARIABLES, load, materialise, matches, show, verdict
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

pytestmark = pytest.mark.usefixtures("fails_at_high")

CASES = load()
SPEED = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


def test_the_lock_holds_every_round():
    groups = {case.group for case in CASES}
    assert {"release-census", "verification-r9", "verification-r8", "verification-r7", "verification-r5", "verification-r4", "verification-r3",
            "verification-r2", "review-r1", "security", "fuzz"} <= groups
    # the floor is the container and bytecode lock of plan revision 6 (206 cases of revision 5-split, owner decision D49: the
    # text rules' cases move with SW-SKL-039 and SW-SKL-040 to 1.34.0; 69 added by fold 6): a case may be added, never taken away
    # verification r7 AA19: the floor follows the cases (366 after verification r7; 388 after verification r8, AB1 to AB6;
    # 396 after verification r9, AC1 and AC2; then the cases of patch round 5, the release census)
    assert len(CASES) >= 412
    assert len({case.id for case in CASES}) == len(CASES)
    assert all(case.id.startswith("bc-") for case in CASES)


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("case", CASES, ids=[case.id for case in CASES])
def test_regression_case(case, tmp_path, monkeypatch):
    from spellwarden_cli.main import main

    repo, home = materialise(case, tmp_path, BUILDERS)
    for name, value in GIT_ENV.items():  # the command's own git calls read no global or system configuration either
        monkeypatch.setenv(name, value)
    for name in USER_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    for name, value in case.env:
        monkeypatch.setenv(name, value)
    report = tmp_path / "report.json"
    monkeypatch.chdir(repo)
    if home is not None:
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        argv = ["scan", "--user", *USER_SCAN_FLAGS, "--output", str(report), *case.args]
    else:
        argv = ["scan", str(repo), *SCAN_FLAGS, "--output", str(report), *case.args]
    if case.within is not None and "--time-limit" in argv and "time_limit" not in case.errors:
        at = argv.index("--time-limit") + 1  # a scan that must end in time gets the slower machine's room, as its bound below does
        argv[at] = str(int(float(argv[at]) * SPEED))
    start = time.monotonic()
    code = main(argv)
    seconds = time.monotonic() - start
    got = verdict(json.loads(report.read_text(encoding="utf-8")), case.watched)
    assert got[0] == code
    assert matches(case, got), f"{case.id} ({case.source}): expected {show_expected(case)}, got {show(got)}"
    if case.within is not None:
        assert seconds <= case.within * SPEED, f"{case.id}: {seconds:.1f} s, bound {case.within * SPEED:.1f} s"


def show_expected(case) -> str:
    parts = [f"exit {case.exit}", *(f"{r} {s}" + (f" [{why}]" if why else "") for r, s, why in case.findings),
             *(f"error {e}" for e in case.errors),
             *(f"notice {n}" for n in case.notices), *(f"no notice {n}" for n in case.absent)]
    return "; ".join(parts) if case.findings else "; ".join([*parts, "none"])
