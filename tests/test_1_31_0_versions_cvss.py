"""Engine 1.31.0 (spec 5.3, 5.5, 5.7; claims A7 and A8 in part, A26 in part): version ordering for the OSV matcher (PEP 440
through `packaging`, npm SemVer of the engine's own), CVSS v3.0 and v3.1 base scores from the public formula, and the data classes
of the dependency lookup, which serialise their new keys only when set."""
from __future__ import annotations

import pytest

from spellwarden_scan.cvss import band, cvss3_base_score, roundup_30, roundup_31
from spellwarden_scan.model import Advisory, Dependency, DependencyScanResult, Finding, Location, ManifestRead
from spellwarden_scan.versions import pep440_key, semver_key, version_key


# --- versions (spec 5.5) --------------------------------------------------------------------------------------------------------

def test_semver_precedence_follows_the_specification_example():
    ordered = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1",
               "1.0.0", "1.9.0", "1.10.0", "2.0.0"]
    keys = [semver_key(text) for text in ordered]
    assert all(a < b for a, b in zip(keys, keys[1:], strict=False))
    assert semver_key("1.0.0+build.5") == semver_key("1.0.0") and semver_key("v1.2.3") == semver_key("=1.2.3") == semver_key("1.2.3")
    assert semver_key("1.2") is None and semver_key("latest") is None and semver_key("1.2.3.4") is None
    assert semver_key("1" * 300 + ".0.0") is None


def test_pep440_uses_packaging_and_an_invalid_version_has_no_key():
    assert pep440_key("1.0") == pep440_key("1.0.0") and pep440_key("1.0rc1") < pep440_key("1.0") < pep440_key("1.0.post1")
    assert pep440_key("1!0.1") > pep440_key("9.9") and pep440_key("not a version") is None
    assert version_key("PyPI", "2.0") is not None and version_key("npm", "2.0") is None and version_key("Go", "1.0.0") is None


# --- CVSS v3 (spec 5.7; claims A7, A8) --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("vector, score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),   # the specification's example of CVE-2014-0160
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),   # CVE-2014-6271
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),   # CVE-2013-1937
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:P/RL:O/CR:H", 7.5),  # temporal and environmental metrics are ignored
])
def test_cvss3_base_scores(vector, score):
    assert cvss3_base_score(vector) == score


@pytest.mark.parametrize("vector", [
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N",            # A missing
    "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",   # AV twice
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",        # an unknown value
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/garbage",
    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "", None,
])
def test_a_malformed_vector_has_no_score(vector):
    assert cvss3_base_score(vector) is None


def test_the_two_roundups_and_the_bands():
    assert roundup_30(4.000000001) == 4.1 and roundup_31(4.000000001) == 4.0 and roundup_31(4.02) == 4.1
    assert [band(score) for score in (0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)] == [
        "low", "low", "low", "medium", "medium", "high", "high", "critical", "critical"]


# --- the data model (spec 5.3) ------------------------------------------------------------------------------------------------------

ADVISORY = Advisory(id="GHSA-sw00-test-0001", aliases=("CVE-2099-0001",), url="https://osv.dev/vulnerability/GHSA-sw00-test-0001",
                    summary="Fictitious flaw", ecosystem="npm", package="sw-fixture-left", version="1.2.0", fixed="1.2.1",
                    severity_source="database", cvss_vector=None, modified="2099-01-01T00:00:00Z", lookup="offline")


def test_a_finding_carries_its_advisory_and_round_trips():
    finding = Finding("SW-DEP-001", "high", "Dependency with a known vulnerability", Location("package-lock.json", 6), "e",
                      "a" * 64, advisory=ADVISORY)
    data = finding.to_dict()
    assert data["advisory"]["aliases"] == ["CVE-2099-0001"] and Finding.from_dict(data) == finding


def test_every_other_finding_serialises_without_the_key():
    finding = Finding("SW-CFG-001", "high", "t", Location("a.json", 1), "e", "b" * 64)
    assert "advisory" not in finding.to_dict() and Finding.from_dict(finding.to_dict()) == finding


def test_the_result_classes_round_trip():
    dependency = Dependency("PyPI", "sw-fixture-left", None, "requirements.txt", 3, "manifest")
    read = ManifestRead((dependency,), 1, 2, None, ("base.txt",))
    assert ManifestRead.from_dict(read.to_dict()) == read and read.to_dict()["includes"] == ["base.txt"]
    unread = ManifestRead((), 0, 0, None, (), ("[tool.poetry.dependencies]",))
    assert ManifestRead.from_dict(unread.to_dict()) == unread
    finding = Finding("SW-DEP-002", "critical", "Known malicious package", Location("a", 1), "e", "c" * 64, True, advisory=ADVISORY)
    result = DependencyScanResult((finding,), 0, "2026.12.4", "1.31.0")
    assert DependencyScanResult.from_dict(result.to_dict()) == result
