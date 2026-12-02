"""Engine 1.29.1 (review finding r0:F1): the CLI tests of this release pass whatever order pytest is given the paths in.
`tests/` and `tests/cli/` have no `__init__.py`; when the arguments go `tests/cli` -> `tests/` -> `tests/cli` again, pytest
builds a second Directory node for `tests/cli`, and the fixtures of `tests/cli/conftest.py` stay with the first one
("fixture 'make_repo' not found"). The CLI test of this release therefore holds its fixtures at module level."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_the_cli_test_of_this_release_collects_after_a_visit_to_tests_and_back():
    order = ["tests/cli/test_presets.py", "tests/test_context.py", "tests/cli/test_1_29_1_lowered_fail_on_cli.py"]
    done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *order],
                          cwd=ROOT, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-1000:]
