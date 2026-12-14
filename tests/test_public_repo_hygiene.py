"""The public repository holds no internal plan and no private path (finding r0:F2).

Claim: the task forbids copying the private `code` repository's spec into this
public repository; internal plans stay in `code`. A tracked file that carries a
workstation path, the private worktree names or the sealed held-out names would
be published with the branch.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# Assembled from parts so this file does not contain the markers it searches for.
MARKERS = (
    "/home/" + "marius",
    ".worktrees/" + "code-",
    "infra_ops" + "_answers",
    "overlap" + "_allow",
    "infra-ops-40" + ".json",
)


def _tracked() -> list[str]:
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True
    ).stdout.decode()
    return [p for p in out.split("\0") if p]


def test_no_internal_plan_is_tracked() -> None:
    plans = [p for p in _tracked() if p.startswith("docs/plans/")]
    assert plans == []


def test_no_tracked_text_file_names_a_private_path() -> None:
    hits: list[str] = []
    for rel in _tracked():
        path = ROOT / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for marker in MARKERS:
            if marker in text:
                hits.append(f"{rel}: {marker}")
    assert hits == []
