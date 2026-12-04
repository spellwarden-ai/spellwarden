"""Engine 1.31.0 (spec 8.4; claim A20 at the engine): the package URL of an npm or PyPI package and the CycloneDX vulnerability of
a SW-DEP finding, both pure helpers of `spellwarden_scan.cyclonedx`; a component without a purl is written as before, and a
document holding both kinds of vulnerability validates against the CycloneDX 1.7 schema."""
from __future__ import annotations

import pytest
from conftest import cyclonedx_problems

from spellwarden_scan import cyclonedx as cdx

ADVISORY = {"id": "GHSA-sw00-test-0001", "aliases": ["CVE-2099-0001"], "url": "https://osv.dev/vulnerability/GHSA-sw00-test-0001",
            "summary": "Fictitious flaw in sw-fixture-left", "ecosystem": "npm", "package": "sw-fixture-left", "version": "1.2.0",
            "fixed": "1.2.1", "severity_source": "cvss_v3", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "modified": "2099-01-01T00:00:00Z", "lookup": "offline"}


@pytest.mark.parametrize("ecosystem, name, version, purl", [
    ("npm", "sw-fixture-left", "1.2.0", "pkg:npm/sw-fixture-left@1.2.0"),
    ("npm", "@sw-fixture/scoped", "2.0.0-beta.1", "pkg:npm/%40sw-fixture/scoped@2.0.0-beta.1"),
    ("npm", "sw-fixture-left", None, "pkg:npm/sw-fixture-left"),
    ("PyPI", "SW_Fixture.Left", "1.0+local", "pkg:pypi/sw-fixture-left@1.0%2Blocal"),
])
def test_package_url(ecosystem, name, version, purl):
    assert cdx.package_url(ecosystem, name, version) == purl


def test_package_url_refuses_another_ecosystem():
    with pytest.raises(ValueError):
        cdx.package_url("Go", "x", "1.0.0")


def test_a_component_gains_a_purl_only_when_given():
    assert "purl" not in cdx.component(ref="skill:x", type="library", name="x")
    with_purl = cdx.component(ref="pkg:npm/x@1.0.0", type="library", name="x", version="1.0.0", purl="pkg:npm/x@1.0.0")
    assert list(with_purl) == ["bom-ref", "type", "name", "version", "purl"]


def test_the_advisory_vulnerability_names_the_record_its_aliases_its_rating_and_the_fixed_version():
    found = cdx.advisory_vulnerability(ref="finding:x", advisory=ADVISORY, severity="high", title="Dependency with a known vulnerability",
                                       affects=["pkg:npm/sw-fixture-left@1.2.0"], state="in_triage", fix="Update it.",
                                       properties=[cdx.prop("rule_id", "SW-DEP-001")])
    assert found["id"] == "GHSA-sw00-test-0001" and found["source"] == {"name": "OSV", "url": ADVISORY["url"]}
    assert found["references"] == [{"id": "CVE-2099-0001", "source": {"name": "OSV", "url": "https://osv.dev/vulnerability/CVE-2099-0001"}}]
    assert found["ratings"] == [{"source": found["source"], "severity": "high", "method": "CVSSv31", "vector": ADVISORY["cvss_vector"]}]
    assert found["description"] == "Fictitious flaw in sw-fixture-left" and found["recommendation"] == "Update sw-fixture-left to 1.2.1."
    assert found["affects"] == [{"ref": "pkg:npm/sw-fixture-left@1.2.0"}] and list(found)[0] == "bom-ref"
    unrated = cdx.advisory_vulnerability(ref="finding:y", advisory={**ADVISORY, "severity_source": "unrated", "cvss_vector": None,
                                                                    "fixed": None, "summary": None, "aliases": []},
                                         severity="medium", title="Dependency with a known vulnerability", affects=[],
                                         state="in_triage", fix="Update it.")
    assert unrated["ratings"][0]["method"] == "other" and "vector" not in unrated["ratings"][0]
    assert unrated["recommendation"] == "Update it." and unrated["description"] == "Dependency with a known vulnerability"
    assert "references" not in unrated and "affects" not in unrated
    v30 = cdx.advisory_vulnerability(ref="finding:z", advisory={**ADVISORY, "cvss_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
                                     severity="high", title="t", affects=[], state="in_triage")
    assert v30["ratings"][0]["method"] == "CVSSv3"


def test_a_document_with_both_kinds_of_vulnerability_validates():
    package = "pkg:npm/sw-fixture-left@1.2.0"
    components = [cdx.component(ref=package, type="library", name="sw-fixture-left", version="1.2.0", purl=package),
                  cdx.component(ref="document:.mcp.json", type="file", name=".mcp.json")]
    vulnerabilities = [
        cdx.advisory_vulnerability(ref="finding:a", advisory=ADVISORY, severity="high", title="t", affects=[package], state="in_triage",
                                   fix="Update it.", properties=[cdx.prop("rule_id", "SW-DEP-001")]),
        cdx.vulnerability(ref="finding:b", title="Remote MCP server over plain HTTP", severity="high", affects=["document:.mcp.json"],
                          state="in_triage", rule_id="SW-CFG-001", url="https://spellwarden.ai/docs/rules/sw-cfg-001"),
    ]
    document = cdx.document(subject=cdx.component(ref=None, type="application", name="repo"), tool_version="1.31.0",
                            tool_url="https://spellwarden.ai/", timestamp="2026-12-03T00:00:00Z", components=components,
                            services=[], vulnerabilities=vulnerabilities,
                            dependencies=[cdx.dependency("document:.mcp.json", [package])], properties=[])
    assert cyclonedx_problems(document) == []
