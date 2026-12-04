"""Engine 1.31.0 (spec 5.6, 5.7; claims A4, A5 and A7 at the engine): OSV records reduced and matched, and the severity of each
record. Every record is written by `tests/osv_records.py` with fictitious ids and names."""
from __future__ import annotations

import pytest
from osv_records import EVIL, LEFT, ecosystem, record, semver

from spellwarden_scan import osv
from spellwarden_scan.model import Dependency


def dep(name: str, version: str | None, ecosystem_name: str = "npm") -> Dependency:
    return Dependency(ecosystem_name, name, version, "package-lock.json", 7, "lockfile")


# --- records ------------------------------------------------------------------------------------------------------------------

def test_a_record_is_reduced_and_round_trips():
    parsed = osv.parse_record(LEFT)
    assert (parsed.id, parsed.aliases, parsed.database_severity, parsed.withdrawn) == ("GHSA-sw00-test-0001", ("CVE-2099-0001",),
                                                                                         "HIGH", False)
    assert osv.OsvRecord.from_dict(parsed.to_dict()) == parsed
    long = osv.parse_record(record("GHSA-sw00-test-0002", "x", summary="s" * 500, aliases=["bad id/../", "CVE-2099-2"]))
    assert len(long.summary) == osv.SUMMARY_MAX and long.aliases == ("CVE-2099-2",)
    other = osv.parse_record(record("GHSA-sw00-test-0003", "x", ecosystem="Go", ranges=[semver(("introduced", "0"))]))
    assert other.affected == ()
    git = osv.parse_record(record("GHSA-sw00-test-0004", "x", ranges=[{"type": "GIT", "repo": "https://example.com",
                                                                       "events": [{"introduced": "0"}]}]))
    assert git.affected[0].ranges == ()


@pytest.mark.parametrize("content", [b"not json", b"[]", b'{"id": 5}', b'{"id": "../escape"}', b'{"summary": "x"}', b"\xff"])
def test_what_is_not_a_record_is_refused(content):
    with pytest.raises(osv.OsvRefused):
        osv.parse_record(content)


def test_a_stored_record_that_is_damaged_is_refused():
    with pytest.raises(osv.OsvRefused):
        osv.OsvRecord.from_dict({"id": "GHSA-x"})


def test_pypi_names_are_normalised_and_npm_names_are_not():
    assert osv.normalise("PyPI", "SW_Fixture.Left--Pkg") == "sw-fixture-left-pkg" and osv.normalise("npm", "SW_Fixture") == "SW_Fixture"


# --- matching (spec 5.6; claim A4's cases) --------------------------------------------------------------------------------

RANGED = osv.parse_record(record("GHSA-sw00-test-0010", "sw-fixture-ranged", ranges=[
    semver(("introduced", "1.0.0"), ("fixed", "1.2.1"), ("introduced", "2.0.0"), ("fixed", "2.0.5"))]))
LAST = osv.parse_record(record("GHSA-sw00-test-0011", "sw-fixture-last", ranges=[semver(("introduced", "0"), ("last_affected", "3.1.0"))]))
LIMITED = osv.parse_record(record("GHSA-sw00-test-0012", "sw-fixture-limited", ranges=[semver(("introduced", "1.0.0"), ("limit", "1.5.0"))]))
LISTED = osv.parse_record(record("PYSEC-2099-1", "sw_fixture.listed", ecosystem="PyPI", versions=["0.9", "1.0.post1", "weird-1"]))
PEP440 = osv.parse_record(record("PYSEC-2099-2", "sw-fixture-py", ecosystem="PyPI", ranges=[ecosystem(("introduced", "1.0"), ("fixed", "1.4.0"))]))
BROKEN = osv.parse_record(record("GHSA-sw00-test-0013", "sw-fixture-broken", ranges=[semver(("introduced", "x.y"), ("fixed", "2.0.0"))],
                                 versions=["1.5.0"]))


@pytest.mark.parametrize("parsed, dependency, expected", [
    (RANGED, dep("sw-fixture-ranged", "0.9.9"), None),
    (RANGED, dep("sw-fixture-ranged", "1.0.0"), "1.2.1"),
    (RANGED, dep("sw-fixture-ranged", "1.2.0"), "1.2.1"),
    (RANGED, dep("sw-fixture-ranged", "1.2.1"), None),
    (RANGED, dep("sw-fixture-ranged", "2.0.4"), "2.0.5"),
    (RANGED, dep("sw-fixture-ranged", "2.0.5"), None),
    (RANGED, dep("sw-fixture-ranged", "1.1.0-beta.1"), "1.2.1"),
    (LAST, dep("sw-fixture-last", "3.1.0"), "none"),
    (LAST, dep("sw-fixture-last", "3.1.1"), None),
    (LIMITED, dep("sw-fixture-limited", "1.4.9"), "none"),
    (LIMITED, dep("sw-fixture-limited", "1.5.0"), None),
    (LISTED, dep("SW-Fixture-Listed", "1.0.post1", "PyPI"), "none"),
    (LISTED, dep("sw-fixture-listed", "1.0", "PyPI"), None),
    (LISTED, dep("sw-fixture-listed", "weird-1", "PyPI"), "none"),
    (PEP440, dep("sw-fixture-py", "1.3", "PyPI"), "1.4.0"),
    (PEP440, dep("sw-fixture-py", "1.4", "PyPI"), None),
    (PEP440, dep("sw-fixture-py", "not-a-version", "PyPI"), None),
    (BROKEN, dep("sw-fixture-broken", "1.5.0"), "none"),
    (BROKEN, dep("sw-fixture-broken", "1.6.0"), None),
    (RANGED, dep("sw-fixture-other", "1.0.0"), None),
])
def test_affects_walks_the_events_and_the_listed_versions(parsed, dependency, expected):
    match = osv.affects(parsed, dependency)
    if expected is None:
        assert match is None
    else:
        assert match is not None and match.fixed == (None if expected == "none" else expected)


def test_every_version_records_and_withdrawn_records():
    evil = osv.parse_record(EVIL)
    assert osv.affects_every_version(evil, dep("sw-fixture-evil", None))
    assert osv.affects(evil, dep("sw-fixture-evil", "99.0.0")) is not None  # a version that does not exist
    assert not osv.affects_every_version(LISTED, dep("sw-fixture-listed", None, "PyPI"))
    assert not osv.affects_every_version(RANGED, dep("sw-fixture-ranged", None))
    withdrawn = osv.parse_record(record("MAL-2099-0002", "sw-fixture-evil", ranges=[semver(("introduced", "0"))], withdrawn=True))
    assert withdrawn.withdrawn and osv.affects(withdrawn, dep("sw-fixture-evil", "1.0.0")) is None
    assert not osv.affects_every_version(withdrawn, dep("sw-fixture-evil", None))


# --- severity (spec 5.7; claim A7) --------------------------------------------------------------------------------------------

def test_rate_takes_the_database_severity_then_cvss_then_medium():
    left = dep("sw-fixture-left", "1.2.0")
    assert osv.rate(osv.parse_record(LEFT), left) == ("high", "database", None)
    moderate = osv.parse_record(record("GHSA-sw00-test-0020", "sw-fixture-left", database_severity="MODERATE",
                                       severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]))
    assert osv.rate(moderate, left) == ("medium", "database", None)
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    scored = osv.parse_record(record("GHSA-sw00-test-0021", "sw-fixture-left", severity=[
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
        affected_severity=[{"type": "CVSS_V3", "score": vector}]))
    assert osv.rate(scored, left) == ("critical", "cvss_v3", vector)
    v4_only = osv.parse_record(record("GHSA-sw00-test-0022", "sw-fixture-left", severity=[
        {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]))
    assert osv.rate(v4_only, left) == ("medium", "unrated", None)
    assert osv.rate(osv.parse_record(EVIL), dep("sw-fixture-evil", None)) == ("medium", "unrated", None)
