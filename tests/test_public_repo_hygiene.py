"""The public repository holds no internal plan and no private path (findings r0:F2 and r1:F4).

Claim: the task forbids copying the private `code` repository's spec into this
public repository; internal plans stay in `code`. A tracked file that carries a
workstation path, the private worktree names or the sealed held-out names would
be published with the branch.

The markers are never written here, in any form: only the SHA-256 digest of each
and its length. Every tracked text file is cut into runs of the characters a
marker is made of; each run is hashed at each start a marker can have (the run's
start, a separator, or the character after one) for each marker length, and a
digest that matches is a hit. The check reads the files at HEAD's index
(`git ls-files`); the branch's history is rebuilt at release.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# (length, SHA-256 of the UTF-8 marker): a workstation path, a private worktree prefix and three sealed held-out names.
DIGESTS = frozenset({
    (12, "ad1d6e195f1e523b2d2f9ca40e5493397a473ceac34095a670b9fda93da563ae"),
    (16, "6cdf7ab0f62ab0ef452354b4b4624f371614c156307b1f001c5294006f66715a"),
    (17, "a8691676100130240679748f5dcd44afb1ac18013d84cffacac6f7ac2ed95a2c"),
    (13, "ebe2eec97db30906bea2ea3bcd9fb48d806742784ee56d92c348889bcb083417"),
    (17, "4b14c5304e70cf7b47d006381d0e1399431c8ed4dc40fdcedc0fbe07da1c305d"),
})
RUN = re.compile(r"[A-Za-z0-9_./-]+")  # every marker is made of these characters
SEPARATORS = frozenset("./_-")


def _hits(text: str, digests: frozenset[tuple[int, str]]) -> set[str]:
    """The digests of `digests` whose marker `text` holds at a start a marker can have."""
    lengths = sorted({length for length, _ in digests})
    wanted = {digest for _, digest in digests}
    found: set[str] = set()
    for match in RUN.finditer(text):
        run = match.group()
        if len(run) < lengths[0]:
            continue
        for start in range(len(run) - lengths[0] + 1):
            if start and run[start] not in SEPARATORS and run[start - 1] not in SEPARATORS:
                continue
            for length in lengths:
                if start + length > len(run):
                    break
                digest = hashlib.sha256(run[start:start + length].encode()).hexdigest()
                if digest in wanted:
                    found.add(digest)
    return found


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


def test_the_digest_search_finds_a_marker_at_each_kind_of_start() -> None:
    """The search itself: a stand-in marker (no private name) is found at a run's start, after a separator and at a separator,
    and not inside a word."""
    stand_in = "stand_in-marker"
    digests = frozenset({(len(stand_in), hashlib.sha256(stand_in.encode()).hexdigest())})
    for text in (f"{stand_in} x", f"a/{stand_in}.txt", f"see x.{stand_in}", f"x_{stand_in}"):
        assert _hits(text, digests), text
    assert not _hits(f"xy{stand_in}", digests) and not _hits("stand in-marker", digests)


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
        hits.extend(f"{rel}: marker {digest[:12]}" for digest in sorted(_hits(text, DIGESTS)))
    assert hits == []
