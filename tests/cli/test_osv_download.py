"""Engine 1.31.0 (spec 5.11; claims A17, A18 at the database): `spellwarden osv download DIR` builds `DIR/osv.sqlite` from a
checked `all.zip` per ecosystem, drops withdrawn records, counts the ones that do not parse, records the download, refreshes only
the ecosystems asked for and leaves the old database byte-identical on any failure; `OsvDatabase.open` refuses what is no
database of format 1. The archives are built in the test from fictitious records (`tests/osv_records.py`); nothing is downloaded."""
from __future__ import annotations

import sqlite3

import pytest
from fake_osv import Downloads, goog_hash, osv_zip
from osv_records import EVIL, LEFT, record, semver

from spellwarden_cli import osv_db

WITHDRAWN = record("MAL-2099-0002", "sw-fixture-gone", ranges=[semver(("introduced", "0"))], withdrawn=True)
PYPI = record("PYSEC-2099-1", "SW_Fixture.Py", ecosystem="PyPI", versions=["1.0"])


@pytest.fixture
def clock(monkeypatch):
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")


def serve(monkeypatch, bodies: dict) -> Downloads:
    downloads = Downloads(bodies)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: downloads)
    return downloads


def ok(body: bytes, *, joined: bool = False, md5_first: bool = False) -> tuple[int, list[tuple[str, str]], bytes]:
    crc, md5 = goog_hash(body).split(",")
    if joined:
        return 200, [("X-Goog-Hash", f"{crc},{md5}"), ("Last-Modified", "Tue, 01 Dec 2026 09:00:00 GMT")], body
    lines = [("X-Goog-Hash", md5), ("X-Goog-Hash", crc)] if md5_first else [("X-Goog-Hash", crc), ("X-Goog-Hash", md5)]
    return 200, lines, body


@pytest.mark.usefixtures("clock")
@pytest.mark.parametrize("form", ["two lines", "md5 first", "one joined line"])
def test_download_builds_the_database_and_drops_withdrawn_records(tmp_path, monkeypatch, run_cli, form):
    npm = osv_zip(LEFT, EVIL, WITHDRAWN, b"{not json", names=["GHSA-sw00-test-0001.json", "MAL-2099-0001.json",
                                                              "MAL-2099-0002.json", "BROKEN-1.json"])
    pypi = osv_zip(PYPI)
    serve(monkeypatch, {"npm": ok(npm, joined=form == "one joined line", md5_first=form == "md5 first"), "PyPI": ok(pypi)})
    code, out, err = run_cli(["osv", "download", str(tmp_path / "db")])
    assert (code, err) == (0, "")
    assert out.splitlines() == ["npm: 2 records, 1 withdrawn dropped, 1 not parsed, downloaded 2026-12-01T10:00:00Z",
                                "PyPI: 1 records, 0 withdrawn dropped, 0 not parsed, downloaded 2026-12-01T10:00:00Z"]
    database = osv_db.OsvDatabase.open(tmp_path / "db")
    try:
        assert database.sources == {"npm": "2026-12-01T10:00:00Z", "PyPI": "2026-12-01T10:00:00Z"}
        assert [r.id for r in database.records("npm", "sw-fixture-left")] == ["GHSA-sw00-test-0001"]
        assert database.records("npm", "sw-fixture-gone") == []
        assert [r.id for r in database.records("PyPI", "sw-fixture-py")] == ["PYSEC-2099-1"]
    finally:
        database.close()
    assert sorted(path.name for path in (tmp_path / "db").iterdir()) == ["osv.sqlite"]  # no temporary file is left


def _build(tmp_path, monkeypatch) -> bytes:
    serve(monkeypatch, {"npm": ok(osv_zip(LEFT)), "PyPI": ok(osv_zip(PYPI))})
    osv_db.build(tmp_path / "db")
    return (tmp_path / "db" / "osv.sqlite").read_bytes()


@pytest.mark.parametrize("answer, message", [
    ((200, [("X-Goog-Hash", "crc32c=AAAAAA==,md5=AAAAAAAAAAAAAAAAAAAAAA==")], osv_zip(EVIL)), "differs from the one the server stated"),
    ((200, [("X-Goog-Hash", "crc32c=AAAAAA==")], osv_zip(EVIL)), "the server sent no MD5"),
    (ok(b"this is not a zip"), "is not a zip archive"),
    (ok(osv_zip(EVIL, names=["npm/MAL-2099-0001.json"])), "not a flat <ID>.json file"),
    ((404, [], b""), "answered 404"),
])
@pytest.mark.usefixtures("clock")
def test_a_failed_download_exits_2_and_leaves_the_old_database_as_it_was(tmp_path, monkeypatch, run_cli, answer, message):
    before = _build(tmp_path, monkeypatch)
    serve(monkeypatch, {"npm": answer, "PyPI": ok(osv_zip(PYPI))})
    code, out, err = run_cli(["osv", "download", str(tmp_path / "db")])
    assert code == 2 and out == "" and message in err and "was not changed" in err
    assert (tmp_path / "db" / "osv.sqlite").read_bytes() == before
    assert sorted(path.name for path in (tmp_path / "db").iterdir()) == ["osv.sqlite"]


@pytest.mark.usefixtures("clock")
def test_a_body_over_the_cap_fails(tmp_path, monkeypatch, run_cli):
    before = _build(tmp_path, monkeypatch)
    monkeypatch.setattr(osv_db, "DOWNLOAD_MAX", 10)
    serve(monkeypatch, {"npm": ok(osv_zip(EVIL)), "PyPI": ok(osv_zip(PYPI))})
    code, _out, err = run_cli(["osv", "download", str(tmp_path / "db")])
    assert code == 2 and "too_large" in err and (tmp_path / "db" / "osv.sqlite").read_bytes() == before


def test_one_ecosystem_is_refreshed_and_the_other_kept(tmp_path, monkeypatch, run_cli):
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    _build(tmp_path, monkeypatch)
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-02T08:00:00Z")
    downloads = serve(monkeypatch, {"npm": ok(osv_zip(EVIL))})
    code, out, _err = run_cli(["osv", "download", str(tmp_path / "db"), "--ecosystem", "npm"])
    assert code == 0 and out.startswith("npm: 1 records") and downloads.urls == [osv_db.SOURCE_URL.format("npm")]
    database = osv_db.OsvDatabase.open(tmp_path / "db")
    try:
        assert database.sources == {"npm": "2026-12-02T08:00:00Z", "PyPI": "2026-12-01T10:00:00Z"}
        assert database.records("npm", "sw-fixture-left") == [] and len(database.records("PyPI", "sw-fixture-py")) == 1
    finally:
        database.close()


@pytest.mark.usefixtures("clock")
def test_open_refuses_what_is_no_database_of_format_1(tmp_path, monkeypatch):
    with pytest.raises(osv_db.OsvDbUnusable, match="holds no OSV database of format 1"):
        osv_db.OsvDatabase.open(tmp_path / "missing")
    (tmp_path / "junk").mkdir()
    (tmp_path / "junk" / "osv.sqlite").write_bytes(b"not a database at all, just text" * 10)
    with pytest.raises(osv_db.OsvDbUnusable):
        osv_db.OsvDatabase.open(tmp_path / "junk")
    _build(tmp_path, monkeypatch)
    with sqlite3.connect(tmp_path / "db" / "osv.sqlite") as connection:
        connection.execute("UPDATE meta SET value = '2' WHERE key = 'format'")
    with pytest.raises(osv_db.OsvDbUnusable):
        osv_db.OsvDatabase.open(tmp_path / "db")


def test_the_stated_md5_is_read_from_any_of_the_comma_separated_values():
    assert osv_db.stated_md5("crc32c=AAAAAA==, md5=AAECAwQFBgcICQoLDA0ODw==") == bytes(range(16))
    assert osv_db.stated_md5("md5=not base64!") is None and osv_db.stated_md5(None) is None and osv_db.stated_md5("crc32c=x") is None
