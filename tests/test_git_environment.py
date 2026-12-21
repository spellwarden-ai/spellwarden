"""The suite never acts on a repository that git's environment names (tests/conftest.py)."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from conftest import GIT_REPOSITORY_VARIABLES, SHARD_VARIABLE


def test_git_repository_variables_are_removed():
    assert not [name for name in GIT_REPOSITORY_VARIABLES if name in os.environ]


def test_a_test_repository_stays_apart_from_the_one_git_dir_names(tmp_path, monkeypatch):
    outer = tmp_path / "outer"
    subprocess.run(["git", "init", "-q", str(outer)], check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(outer), "commit", "-q", "--allow-empty", "-m", "base"], check=True)
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import subprocess, sys\n"
        "def test_commit(tmp_path):\n"
        "    git = ['git', '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-C', str(tmp_path)]\n"
        "    subprocess.run(['git', 'init', '-q', str(tmp_path)], check=True)\n"
        "    subprocess.run(git + ['commit', '-q', '--allow-empty', '-m', 'inner'], check=True)\n"
    )
    tests = Path(__file__).resolve().parent
    # The probe is the one test of the inner run, so a part of the outer run's shard (SPELLWARDEN_TEST_SHARD) that does not hold it would
    # deselect it and end the run with code 5: the inner run takes no shard. One of the two parts below holds the probe, the other does not.
    for shard in ("1/2", "2/2"):
        monkeypatch.setenv(SHARD_VARIABLE, shard)  # as when this test runs in a part of a sharded suite
        env = {key: value for key, value in os.environ.items() if key != SHARD_VARIABLE}
        env["GIT_DIR"] = str(outer / ".git")
        run = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", str(tests), "-c", os.devnull,
                              "--confcutdir", str(tests), "-o", f"pythonpath={tests}", "-p", "conftest", str(probe)],
                             env=env, cwd=tests, capture_output=True, text=True)
        assert run.returncode == 0, run.stdout[-2000:] + run.stderr[-2000:]
    count = subprocess.run(["git", "-C", str(outer), "rev-list", "--count", "HEAD"], env={k: v for k, v in os.environ.items()}, capture_output=True, text=True, check=True)
    assert count.stdout.strip() == "1"
