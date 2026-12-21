"""The golden recorders' `__main__` blocks: `import conftest` there must still find `tests/cli/conftest.py` (which has `_make_repo` and
`_run_cli`), not `tests/conftest.py`, once `tests/` is on the path for `golden_dashboard`. Each block is run with `record()` swapped for a
check, so no golden file is written."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

CLI = Path(__file__).resolve().parent / "cli"

DRIVER = """
import sys
from pathlib import Path
path = Path(sys.argv[1])
source = path.read_text(encoding="utf-8")
head, tail = source.rsplit("    record()", 1)
assert tail.strip() == "", tail
code = compile(head + "    import conftest\\n    print(conftest.__file__)\\n", str(path), "exec")
sys.path[:] = [str(path.parent)] + [p for p in sys.path if p]  # as `python path` starts, with the script's folder first
exec(code, {"__name__": "__main__", "__file__": str(path)})
"""


@pytest.mark.parametrize("script", ["analyzer_repo.py", "advisory_repo.py"])
def test_the_recorder_finds_the_cli_conftest(script):
    done = subprocess.run([sys.executable, "-c", DRIVER, str(CLI / script)], capture_output=True, text=True, check=True)
    assert Path(done.stdout.strip()) == CLI / "conftest.py"
