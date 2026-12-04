"""Engine 1.31.0, the review of area `osv` (P6-8), items M1 to M7 and m1 to m7: each case is the review's reproduction, with
fictitious names and records (`tests/osv_records.py`) and no network (`fake_osv`)."""
from __future__ import annotations

import json
import time

import pytest
from conftest import write_tree
from fake_osv import Downloads, goog_hash, osv_zip
from osv_records import record, semver

from spellwarden_cli import manifest_files, osv_db

EVIL_NPM = record("MAL-2099-0010", "sw-fixture-evil", ranges=[semver(("introduced", "0"))], summary="Malicious code")
EVIL_PY = record("MAL-2099-0009", "sw-fixture-evilpy", ecosystem="PyPI", versions=["0.0.1"], summary="Malicious code")
EMPTY_LOCK = json.dumps({"lockfileVersion": 3, "packages": {}}).encode()


def scan(run_cli, root, *args):
    code, out, err = run_cli(["scan", str(root), "--format", "json", "--no-telemetry", "--as-of", "2026-12-03", *args])
    return code, (json.loads(out) if out.startswith("{") else None), err


@pytest.fixture
def database(tmp_path, monkeypatch):
    """An offline database of the malicious fixtures of both ecosystems, downloaded 2026-12-01."""
    bodies = {}
    for ecosystem, records in (("npm", (EVIL_NPM,)), ("PyPI", (EVIL_PY,))):
        body = osv_zip(*records)
        bodies[ecosystem] = (200, [("X-Goog-Hash", goog_hash(body))], body)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads(bodies))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "db", ["npm", "PyPI"])
    return tmp_path / "db"


def dep_rules(report):
    return sorted((f["rule_id"], f["location"]["path"]) for f in report["findings"] if f["rule_id"].startswith("SW-DEP"))


# --- M1: a workspace pattern is matched in linear time, compiled once, capped, under the deadline ------------------------------

def test_m1_a_pattern_with_many_stars_is_matched_in_linear_time():
    pattern = "*a" * 12 + "b"  # 1.31.0 before the fix: about 15 s at six stars, never ending at twelve
    files = {"package.json": json.dumps({"workspaces": [pattern]}).encode(), "package-lock.json": EMPTY_LOCK,
             "a" * 120 + "/package.json": b"{}", "a" * 119 + "b/package.json": b"{}"}
    started = time.monotonic()
    result = manifest_files.collect(set(files), files.get, set())
    assert time.monotonic() - started < 1.0
    assert result.lockless == ("a" * 120 + "/package.json",)  # the other one is a member: covered by the root lock


def test_m1_the_matcher_follows_the_workspace_grammar():
    match = manifest_files.workspace_matcher
    assert match(["packages/*"])("packages/app") and not match(["packages/*"])("packages/app/sub")
    assert match(["packages/**"])("packages/app/sub") and match(["**/app"])("app") and match(["**/app"])("x/y/app")
    assert match(["./packages/*/"])("packages/app") and match(["p?ck*/a*p"])("packages/app")
    assert not match(["packages/*", "!packages/app"])("packages/app") and match(["packages/*", "!packages/app"])("packages/b")
    assert match(["a*b*c"])("abbbc") and not match(["a*b*c"])("abbb") and match(["*"])("anything")
    assert not match(["[ab]"])("a") and match(["[ab]"])("[ab]")  # no bracket classes: as written


def test_m1_patterns_are_compiled_once_per_workspace_file(monkeypatch):
    compiled = []
    real = manifest_files.workspace_matcher
    monkeypatch.setattr(manifest_files, "workspace_matcher", lambda globs: compiled.append(1) or real(globs))
    files = {"package.json": json.dumps({"workspaces": [f"packages/p{i}" for i in range(500)]}).encode(),
             "package-lock.json": EMPTY_LOCK, **{f"apps/a{i}/package.json": b"{}" for i in range(200)}}
    started = time.monotonic()
    result = manifest_files.collect(set(files), files.get, set())
    assert time.monotonic() - started < 2.0 and len(compiled) == 1 and len(result.lockless) == 200


def test_m1_a_workspace_file_past_the_pattern_cap_covers_nothing(monkeypatch):
    monkeypatch.setattr(manifest_files, "MAX_WORKSPACE_PATTERNS", 3)
    files = {"package.json": json.dumps({"workspaces": ["packages/*", "a", "b", "c"]}).encode(),
             "package-lock.json": EMPTY_LOCK, "packages/app/package.json": b"{}"}
    assert manifest_files.collect(set(files), files.get, set()).lockless == ("packages/app/package.json",)
    files["package.json"] = json.dumps({"workspaces": ["packages/*", "a", "b"]}).encode()
    assert manifest_files.collect(set(files), files.get, set()).lockless == ()


def test_m1_collect_stops_at_the_deadline():
    from spellwarden_scan.deadline import Deadline

    files = {"package.json": json.dumps({"workspaces": ["packages/*"]}).encode(), "package-lock.json": EMPTY_LOCK,
             "packages/app/package.json": b"{}", "requirements.txt": b"x==1\n"}
    result = manifest_files.collect(set(files), files.get, set(), deadline=Deadline.after(0))
    assert [e.code for e in result.errors] == ["time_limit"] and result.files == () and result.unread >= 2


def test_m1_the_cli_scan_with_a_hostile_pattern_ends_promptly(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"package.json": json.dumps({"workspaces": ["*a" * 12 + "b"]}),
                                          "package-lock.json": EMPTY_LOCK, "a" * 120 + "/package.json": "{}"})
    started = time.monotonic()
    code, report, _err = scan(run_cli, root, "--osv-db", str(database), "--time-limit", "5")
    assert time.monotonic() - started < 10 and report["dependencies"]["complete"] is False and code == 0
