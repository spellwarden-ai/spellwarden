"""Engine 1.33.0, owner decision D42 (spec section 25; verification r2 OQ6): the command hands the time of each on-disk cache's
source to the engine, and an on-disk timestamp (flags 0) cache whose recorded time is not its source's is not loadable (CPython
recompiles it), so a stale cache left after a same-size edit is no finding; a planted cache that records the source's time is
still reason B, and a shipped cache keeps the existing rule."""
from __future__ import annotations

import os
import sys
from importlib._bootstrap_external import _code_to_timestamp_pyc
from pathlib import Path

import pytest
from conftest import git, scan_json, write_tree
from homes import isolate

pytestmark = pytest.mark.usefixtures("fails_at_high")

TAG = f"cpython-{sys.version_info[0]}{sys.version_info[1]}"
SKILL_MD = ("---\nname: version-helper\ndescription: Prints the version of the helper the user installed.\nversion: 1.0.0\n"
            "license: Apache-2.0\n---\n\n# Version helper\n\nRun `python scripts/info.py`.\n")
OLD = b'__version__ = "1.4.0"\n'
NEW = b'__version__ = "1.4.1"\n'  # the same size: only the recorded time tells CPython the cache is stale
CACHE = f"scripts/__pycache__/info.{TAG}.pyc"
WHEN = 1_765_000_000


def cache_of(source: Path, compiled_from: bytes, recorded: int) -> bytes:
    code = compile(compiled_from, "info.py", "exec", dont_inherit=True)
    return bytes(_code_to_timestamp_pyc(code, recorded, len(source.read_bytes())))


def plant(skill: Path, *, recorded_time_matches: bool) -> None:
    """The skill after an update: the source is 1.4.1 with the time `WHEN + 600`; the cache is 1.4.0's. A stale cache records
    the old time `WHEN`; a planted one records the source's own time."""
    write_tree(skill, {"SKILL.md": SKILL_MD, "scripts/info.py": NEW})
    os.utime(skill / "scripts" / "info.py", (WHEN + 600, WHEN + 600))
    recorded = WHEN + 600 if recorded_time_matches else WHEN
    write_tree(skill, {CACHE: cache_of(skill / "scripts" / "info.py", OLD, recorded)})


def own(report: dict) -> list[tuple[str, str]]:
    return sorted((f["location"]["path"], f["evidence"].split(":")[0]) for f in report["findings"] if f["rule_id"] == "SW-SKL-041")


def user_scan(run_cli, monkeypatch, home: Path):
    import json

    code, out, err = run_cli(["scan", "--user", "--format", "json", "--no-telemetry"], env=isolate(monkeypatch, home))
    return code, json.loads(out), err


def test_d42_a_stale_cache_of_an_installed_skill_is_no_finding_under_scan_user_and_scan_path(run_cli, tmp_path, monkeypatch):
    """Verification r2 `bc/a_cli.py` case f2: revision 2 gave reason B and exit 1 for both."""
    home = tmp_path / "home"
    skill = home / ".claude" / "skills" / "version-helper"
    plant(skill, recorded_time_matches=False)
    code, report, err = user_scan(run_cli, monkeypatch, home)
    assert (code, own(report)) == (0, []), err
    code, report, _out, err = scan_json(run_cli, skill, isolate(monkeypatch, home))
    assert (code, own(report)) == (0, []), err


def test_d42_a_planted_cache_that_records_the_source_time_is_still_reason_b(run_cli, tmp_path, monkeypatch):
    home = tmp_path / "home"
    skill = home / ".claude" / "skills" / "version-helper"
    plant(skill, recorded_time_matches=True)
    code, report, err = user_scan(run_cli, monkeypatch, home)
    assert (code, own(report)) == (0, [(f"~/.claude/skills/version-helper/{CACHE}", "reason B")]), err
    code, report, _out, err = scan_json(run_cli, skill, isolate(monkeypatch, home))
    assert (code, own(report)) == (0, [(CACHE, "reason B")]), err


def test_d42_in_git_an_ignored_stale_cache_is_no_finding_and_a_tracked_one_ships(run_cli, make_repo, tmp_path):
    """On disk (ignored) the time decides; tracked, the cache ships and an archive's times are the sender's: reason B."""
    repo = make_repo(tmp_path / "repo", {".gitignore": "__pycache__/\n"})
    plant(repo / "skills" / "version-helper", recorded_time_matches=False)
    git(repo, "add", "skills/version-helper/SKILL.md", "skills/version-helper/scripts/info.py")
    git(repo, "commit", "-qm", "skill")
    os.utime(repo / "skills" / "version-helper" / "scripts" / "info.py", (WHEN + 600, WHEN + 600))
    code, report, _out, err = scan_json(run_cli, repo)
    assert (code, own(report)) == (0, []), err
    git(repo, "add", "-f", f"skills/version-helper/{CACHE}")
    git(repo, "commit", "-qm", "ship the cache")
    code, report, _out, err = scan_json(run_cli, repo)
    assert (code, own(report)) == (0, [(f"skills/version-helper/{CACHE}", "reason B")]), err


def test_d42_outside_git_and_outside_an_installed_location_the_cache_ships(run_cli, tmp_path):
    """Spec 7.8: a downloaded folder ships every file, so the time is never compared there."""
    folder = tmp_path / "download"
    plant(folder, recorded_time_matches=False)
    code, report, _out, err = scan_json(run_cli, folder)
    assert (code, own(report)) == (0, [(CACHE, "reason B")]), err


def test_d42_the_lock_and_the_report_of_a_skill_without_caches_are_unchanged(run_cli, make_repo, tmp_path):
    """C42: the times are handed to the engine only; no hash, lock or report field of 1.32.0 changes."""
    repo = make_repo(tmp_path / "repo", {"skills/version-helper/SKILL.md": SKILL_MD, "skills/version-helper/scripts/info.py": NEW})
    assert run_cli(["lock", str(repo)])[0] == 0
    before = (repo / ".spellwarden" / "lock.json").read_bytes()
    os.utime(repo / "skills" / "version-helper" / "scripts" / "info.py", (WHEN, WHEN))
    assert run_cli(["lock", str(repo)])[0] == 0
    assert (repo / ".spellwarden" / "lock.json").read_bytes() == before
