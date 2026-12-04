"""The oracle measurement tool `benchmarks/measure_oracle.py` (engine 1.31.0 spec 5.13): run on a tiny synthetic frame, offline,
with OSV.dev's answers faked. `benchmarks/` is not in an sdist, so this file skips there."""
from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
import zlib
from collections import Counter
from pathlib import Path

import pytest

from spellwarden_cli import osv_db
from spellwarden_scan import osv

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / "benchmarks" / "measure_oracle.py").exists():
    pytest.skip("benchmarks/ is not in an sdist", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("measure_oracle", ROOT / "benchmarks" / "measure_oracle.py")
mo = importlib.util.module_from_spec(_spec)
sys.modules["measure_oracle"] = mo
_spec.loader.exec_module(mo)
ms = mo.ms

RECORDS = [
    {"id": "GHSA-sw01-fixt-0001", "modified": "2026-12-01T00:00:00Z", "aliases": ["CVE-2026-0001"],
     "database_specific": {"severity": "HIGH"},
     "affected": [{"package": {"ecosystem": "npm", "name": "sw-fixture-left"},
                   "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]},
    {"id": "MAL-2026-0001", "modified": "2026-12-01T00:00:00Z",
     "affected": [{"package": {"ecosystem": "npm", "name": "sw-fixture-evil"}, "versions": ["1.0.0", "1.0.1"]}]},
    {"id": "MAL-2026-0002", "modified": "2026-12-01T00:00:00Z",
     "affected": [{"package": {"ecosystem": "PyPI", "name": "sw_fixture_bad"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]},
    {"id": "PYSEC-2026-1", "modified": "2026-12-01T00:00:00Z",
     "affected": [{"package": {"ecosystem": "PyPI", "name": "sw-fixture-py"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]},
]


def write_database(folder: Path) -> Path:
    """A database in `osv_db`'s format holding `RECORDS`."""
    folder.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(folder / osv_db.DATABASE)
    for statement in osv_db._SCHEMA:
        connection.execute(statement)
    connection.execute("INSERT INTO meta VALUES ('format', ?)", (osv_db.FORMAT,))
    for ecosystem in osv_db.ECOSYSTEMS:
        connection.execute("INSERT INTO sources VALUES (?, 'u', '2026-12-04T00:00:00Z', NULL, NULL, NULL, 1, 0, 0)", (ecosystem,))
    for raw in RECORDS:
        record = osv.parse_record(json.dumps(raw).encode("utf-8"))
        body = zlib.compress(json.dumps(record.to_dict(), sort_keys=True).encode("utf-8"))
        for entry in record.affected:
            connection.execute("INSERT INTO records VALUES (?, ?, ?, ?, ?)",
                               (entry.ecosystem, osv.normalise(entry.ecosystem, entry.name), record.id, record.modified, body))
    connection.commit()
    connection.close()
    return folder


# What the fake OSV.dev answers for an exact version: its own table, written apart from the engine's matcher.
ORACLE = {
    ("npm", "sw-fixture-left", "1.0.0"): ["GHSA-sw01-fixt-0001"],
    ("npm", "sw-fixture-evil", "1.0.0"): ["MAL-2026-0001"],
    ("PyPI", "sw-fixture-bad", "0.0.1"): ["MAL-2026-0002"],
    ("PyPI", "sw-fixture-py", "1.5"): ["PYSEC-2026-1", "GHSA-sw01-fixt-0009"],  # the second: newer than the database
}


class FakeOsv:
    def __init__(self, fail_first: int = 0, page: bool = False):
        self.calls = 0
        self.fail_first = fail_first
        self.page = page
        self.urls = set()

    def __call__(self, url, payload):
        self.urls.add(url)
        self.calls += 1
        if self.calls <= self.fail_first:
            raise OSError("down")
        results = []
        for query in payload["queries"]:
            key = (query["package"]["ecosystem"], query["package"]["name"], query["version"])
            ids = ORACLE.get(key, [])
            if self.page and len(ids) > 1 and "page_token" not in query:
                results.append({"vulns": [{"id": ids[0]}], "next_page_token": "t1"})
            elif self.page and len(ids) > 1:
                results.append({"vulns": [{"id": i} for i in ids[1:]]})
            else:
                results.append({"vulns": [{"id": i, "modified": "x"} for i in ids]} if ids else {})
        return {"results": results}


LOCK = json.dumps({"name": "x", "lockfileVersion": 3, "packages": {
    "": {"name": "x"},
    "node_modules/sw-fixture-left": {"version": "1.0.0"},
    "node_modules/sw-fixture-right": {"version": "2.0.0"},
}}).encode("utf-8")


def build_frame(tmp_path: Path) -> tuple[Path, Path]:
    frame, db_dir = tmp_path / "frame", write_database(tmp_path / "db")
    counts = Counter()
    lock_units = mo.lockfile_units("repo-a@c:package-lock.json", "owner-a", "package-lock.json", LOCK, counts)
    lock_units += mo.lockfile_units("repo-b@c:requirements/uv.lock", "owner-b", "uv.lock",
                                    b'version = 1\n\n[[package]]\nname = "sw-fixture-py"\nversion = "1.5"\n'
                                    b'source = { registry = "https://pypi.org/simple" }\n', counts)
    mo.write_rows(frame / mo.UNIT_FILES["lockfile"], mo._unique(lock_units))
    rows = [{"id": "e1", "entry": {"view": {"name": "s", "transport": "stdio", "command": "npx",
                                            "args": ["-y", "sw-fixture-evil@1.0.0"], "url": None, "env": []}}},
            {"id": "e2", "entry": {"view": {"name": "t", "transport": "stdio", "command": "npx",
                                            "args": ["-y", "sw-fixture-left"], "url": None, "env": []}}}]
    launches = mo.launch_units(rows, {"e1": "owner-c", "e2": "owner-d"}, counts)
    mo.write_rows(frame / mo.UNIT_FILES["launch"], launches)
    database = osv_db.OsvDatabase.open(db_dir)
    try:
        mo.write_rows(frame / mo.UNIT_FILES["malicious-record"], mo.record_units(mo.database_malicious(database), counts))
    finally:
        database.close()
    assert counts["launch_without_version"] == 1 and counts["entries"] == 2
    return frame, db_dir


def run_measure(frame: Path, db_dir: Path, fake, reuse: bool = False) -> dict:
    database = osv_db.OsvDatabase.open(db_dir)
    try:
        return mo.measure(frame, database, candidate_commit="b" * 40, frozen_at="2026-12-04", measured_on="2026-12-04",
                          collected="2026-12-04", database_files=[db_dir / osv_db.DATABASE], post=fake, pause=0.0,
                          sleep=lambda _s: None, reuse_answers=reuse)
    finally:
        database.close()


def test_a_tiny_frame_is_flagged_asked_and_scored_offline(tmp_path):
    frame, db_dir = build_frame(tmp_path)
    fake = FakeOsv()
    summary = run_measure(frame, db_dir, fake)
    assert fake.urls == {mo.QUERYBATCH}
    assert summary["units_by_kind"] == {"lockfile": 3, "launch": 1, "malicious-record": 3}
    first, second = summary["counts"]["SW-DEP-001"], summary["counts"]["SW-DEP-002"]
    # SW-DEP-001: the vulnerable lock entry and the PyPI one are flagged and OSV.dev agrees; the newer GHSA is a miss
    assert (first["flagged"], first["positive"], first["benign"], first["error"]) == (2, 2, 0, 0)
    assert (first["oracle_flagged"], first["oracle_reported"]) == (3, 2)
    assert (first["frame_units"], first["frame_components"]) == (4, 3)
    # SW-DEP-002: the launched malicious package and the two affected record units; the unlisted version is not flagged
    assert (second["flagged"], second["positive"], second["oracle_flagged"], second["oracle_reported"]) == (3, 3, 3, 3)
    # owner-c (the launch's owner) and the packages' own namespaces of the two flagged record-derived units
    assert second["flagged_components"] == 3
    assert summary["components_by_kind"] == {"lockfile": 2, "launch": 1, "malicious-record": 2}
    for rule, record in summary["records"].items():
        assert ms.check_record(rule, record) == [], rule
        assert record["status"] == "withdrawn" and record["reason"] == "g0_failed"
        assert ms.ORACLE_LIMIT in record["limits"] and record["recall"] is not None
    assert mo.LIMIT_NAMESPACE in summary["records"]["SW-DEP-002"]["limits"]
    assert mo.LIMIT_NAMESPACE not in summary["records"]["SW-DEP-001"]["limits"]
    assert mo.LIMIT_RECORD_ONLY not in summary["records"]["SW-DEP-002"]["limits"]  # a launch pins a malicious version here
    results = list(mo.read_rows(frame / mo.RESULTS))
    assert len(results) == 7 and all(row["answered"] for row in results)
    assert len(list(mo.read_rows(frame / mo.ANSWERS))) == summary["keys"]
    again = run_measure(frame, db_dir, FakeOsv())
    assert again["records"] == summary["records"]  # the same frame and answers give the same record and hash

    def never(_url, _payload):
        raise AssertionError("OSV.dev is not asked when the saved answers are scored again")

    assert run_measure(frame, db_dir, never, reuse=True)["records"] == summary["records"]


def test_a_component_is_the_owner_for_a_dependency_and_the_package_namespace_for_a_record_derived_unit(tmp_path):
    assert mo.namespace("npm", "@sw-scope/evil") == "npm:@sw-scope" and mo.namespace("npm", "sw-evil") == "npm:sw-evil"
    assert mo.namespace("PyPI", "Sw_Fixture.Bad") == "PyPI:sw-fixture-bad" != mo.namespace("npm", "sw-fixture-bad")
    scoped = [("npm", "@sw-scope/a", osv.parse_record(json.dumps({"id": "MAL-2026-0101", "affected": [
                  {"package": {"ecosystem": "npm", "name": "@sw-scope/a"}, "versions": ["1.0.0"]}]}).encode("utf-8"))),
              ("npm", "@sw-scope/b", osv.parse_record(json.dumps({"id": "MAL-2026-0102", "affected": [
                  {"package": {"ecosystem": "npm", "name": "@sw-scope/b"}, "versions": ["2.0.0"]}]}).encode("utf-8")))]
    units = mo.record_units(scoped, Counter())
    assert {unit["component"] for unit in units} == {"npm:@sw-scope"} and len(units) == 4  # two packages of one scope
    # A frame whose lock files and launches pin no malicious version: every flagged SW-DEP-002 unit is record-derived
    frame, db_dir = build_frame(tmp_path)
    mo.write_rows(frame / mo.UNIT_FILES["launch"], [])
    summary = run_measure(frame, db_dir, FakeOsv())
    record = summary["records"]["SW-DEP-002"]
    assert record["g0"]["components"] == 2 and mo.LIMIT_RECORD_ONLY in record["limits"]
    assert [ms.ORACLE_LIMIT, mo.LIMIT_NAMESPACE, mo.LIMIT_RECORD_ONLY] == [t for t in record["limits"] if t != mo.LIMIT_FRAME]
    assert mo.LIMIT_RECORD_ONLY not in summary["records"]["SW-DEP-001"]["limits"]


def test_a_request_that_fails_is_retried_and_a_key_never_answered_is_an_error(tmp_path):
    frame, db_dir = build_frame(tmp_path)
    summary = run_measure(frame, db_dir, FakeOsv(fail_first=2))
    assert summary["keys_unanswered"] == 0
    summary = run_measure(frame, db_dir, FakeOsv(fail_first=mo.ATTEMPTS))
    assert summary["keys_unanswered"] == summary["keys"]
    assert summary["counts"]["SW-DEP-001"]["error"] == 2 and summary["counts"]["SW-DEP-001"]["oracle_flagged"] == 0


def test_a_paged_answer_is_asked_again_with_its_token():
    keys = [("PyPI", "sw-fixture-py", "1.5"), ("npm", "sw-fixture-left", "1.0.0")]
    fake = FakeOsv(page=True)
    answers = mo.ask_osv(keys, post=fake, pause=0.0, sleep=lambda _s: None)
    assert answers[keys[0]] == {"PYSEC-2026-1", "GHSA-sw01-fixt-0009"} and answers[keys[1]] == {"GHSA-sw01-fixt-0001"}
    assert fake.calls == 2


def test_a_large_set_of_keys_is_asked_in_batches_of_at_most_1000():
    sizes = []

    def post(_url, payload):
        sizes.append(len(payload["queries"]))
        return {"results": [{} for _ in payload["queries"]]}

    keys = [("npm", f"p{index}", "1.0.0") for index in range(2500)]
    answers = mo.ask_osv(keys, post=post, pause=0.0, sleep=lambda _s: None)
    assert sizes == [1000, 1000, 500] and all(value == set() for value in answers.values())


def test_lock_entries_keep_regular_lock_files_outside_vendored_folders():
    listing = b"\0".join([
        b"100644 blob " + b"a" * 40 + b"     120\tpackage-lock.json",
        b"120000 blob " + b"b" * 40 + b"      12\tsub/yarn.lock",
        b"100644 blob " + b"c" * 40 + b"      12\tnode_modules/x/package-lock.json",
        b"100644 blob " + b"d" * 40 + b"      12\tREADME.md",
        b"100755 blob " + b"e" * 40 + b"      12\tpy/uv.lock",
    ]) + b"\0"
    assert mo.lock_entries(listing) == [("package-lock.json", "a" * 40, 120), ("py/uv.lock", "e" * 40, 12)]


def test_record_versions_are_one_affected_version_and_one_the_record_does_not_list():
    entry = osv.parse_record(json.dumps(RECORDS[1]).encode("utf-8")).affected[0]
    assert mo.affected_version("npm", entry) == "1.0.0" and mo.not_listed("npm", entry.versions) == "1.0.2"
    assert mo.not_listed("PyPI", ("1.0", "1.1")) == "1.2" and mo.not_listed("npm", ("not a version",)) is None
    ranged = osv.parse_record(json.dumps(RECORDS[2]).encode("utf-8")).affected[0]
    assert mo.affected_version("PyPI", ranged) == "0.0.1"


def test_a_frame_over_the_gate_and_the_bar_gives_a_measured_record_and_apply_writes_it(tmp_path):
    block = {"frame_units": 5000, "frame_components": 300, "flagged": 90, "positive": 85, "benign": 5, "ambiguous": 0,
             "error": 0, "flagged_components": 25, "oracle_flagged": 100, "oracle_reported": 85}
    records = {rule: mo.build_record(rule, block, collected="2026-12-04", measured_on="2026-12-04", frozen_at="2026-12-04",
                                     candidate_commit="b" * 40, frozen_hash="a" * 64) for rule in mo.RULE_KINDS}
    for rule, record in records.items():
        assert record["status"] == "measured" and ms.check_record(rule, record) == [], ms.check_record(rule, record)
    low = mo.build_record("SW-DEP-001", {**block, "positive": 60, "benign": 30}, collected="2026-12-04",
                          measured_on="2026-12-04", frozen_at="2026-12-04", candidate_commit="b" * 40, frozen_hash="a" * 64)
    assert low["reason"] == "precision_below_bar" and ms.check_record("SW-DEP-001", low) == []
    target = tmp_path / "measured_sets.json"
    target.write_text((ROOT / "benchmarks" / "measured_sets.json").read_text(encoding="utf-8"), encoding="utf-8")
    assert mo.apply({"records": records}, target, "SW-DEP-001") == []
    written = json.loads(target.read_text(encoding="utf-8"))
    before = json.loads((ROOT / "benchmarks" / "measured_sets.json").read_text(encoding="utf-8"))
    assert written["rules"]["SW-DEP-001"] == records["SW-DEP-001"] and written["rules"]["SW-DEP-002"] == before["rules"]["SW-DEP-002"]
    assert mo.apply({"records": records}, target) == []
    written = json.loads(target.read_text(encoding="utf-8"))
    assert written["rules"]["SW-DEP-002"] == records["SW-DEP-002"] and ms.check_document(written) == []
