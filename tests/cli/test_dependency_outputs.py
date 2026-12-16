"""Engine 1.31.0 (spec 8.4; claims A20, A21): every output shows a SW-DEP finding's record (linked to osv.dev when its id is an OSV
id), its package and version and the fixed version, and the dependency line says what was looked up and where; "no known
vulnerabilities" appears only after a complete lookup that found nothing. A record's summary holding HTML, Markdown link syntax
and bidirectional characters is inert in each output. The CycloneDX document carries the package as a component with its purl
and the finding as a vulnerability that affects it, and validates."""
from __future__ import annotations

import json

import pytest
from conftest import cyclonedx_problems
from html_checks import inert_problems

from spellwarden_scan import RuleSet
from spellwarden_scan.model import Advisory, Finding, Location

from spellwarden_cli.discover import Item
from spellwarden_cli.output import cyclonedx, html, markdown, sarif, text
from spellwarden_cli.output.dependencies import lookup_line
from spellwarden_cli.report import LockState, Report, ReportFinding

HOSTILE = "<script>alert(1)</script> [click](https://evil.example.com) ‮evil"
ADVISORY = Advisory(id="GHSA-sw00-test-0001", aliases=("CVE-2099-0001",), url="https://osv.dev/vulnerability/GHSA-sw00-test-0001",
                    summary=HOSTILE, ecosystem="npm", package="sw-fixture-left", version="1.2.0", fixed="1.2.1",
                    severity_source="cvss_v3", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", modified=None,
                    lookup="offline")
BLOCK = {"lookup": "offline", "database": {"npm": "2026-12-01T10:00:00Z", "PyPI": "2026-12-02T08:00:00Z"}, "files": 2,
         "packages": 3, "checked": 3, "not_checked": 0, "complete": True}


def report(findings=(), block=BLOCK) -> Report:
    return Report(scanner_version="1.31.0", rules_version="2026.12.5", as_of="2026-12-03", fail_on="high",
                  items=(Item("mcp-server", ".mcp.json#s", "s"),), findings=tuple(findings), probes=(), lock=LockState(),
                  notices=(), errors=(), repo_prefix="", rules=RuleSet.baseline(), root_name="repo", dependencies=block).sorted()


def dep_finding(item: str = "skills/deploy", **advisory) -> ReportFinding:
    chosen = Advisory(**{**ADVISORY.to_dict(), "aliases": ADVISORY.aliases, **advisory})
    finding = Finding("SW-DEP-001", "high", "Dependency with a known vulnerability", Location("skills/deploy/package-lock.json", 7),
                      "sw-fixture-left 1.2.0 (npm): GHSA-sw00-test-0001", "a" * 64, advisory=chosen)
    return ReportFinding(finding, item)


def test_the_dependency_line_says_where_and_says_no_known_vulnerabilities_only_when_complete_and_clean():
    assert lookup_line(report(block=None)) is None
    assert lookup_line(report()) == ("Known vulnerabilities: 3 of 3 packages in 2 files looked up in the offline OSV database (PyPI "
                                     "downloaded 2026-12-02, npm downloaded 2026-12-01); no known vulnerabilities.")
    assert lookup_line(report([dep_finding()])).endswith("npm downloaded 2026-12-01).")
    hosted = {**BLOCK, "lookup": "spellwarden"}  # 1.36.0: never "at OSV.dev", where no name was sent
    assert lookup_line(report(block=hosted)) == ("Known vulnerabilities: 3 of 3 packages in 2 files looked up in Spellwarden's copy of "
                                                 "the OSV database (PyPI as of 2026-12-02, npm as of 2026-12-01); no known "
                                                 "vulnerabilities.")
    short = {"lookup": "osv.dev", "files": 1, "packages": 3, "checked": 1, "not_checked": 2, "complete": False}
    line = lookup_line(report(block=short))
    assert line == ("Known vulnerabilities: 1 of 3 packages in 1 file looked up at OSV.dev; 2 not looked up, see the notices; the "
                    "lookup is incomplete, so packages not looked up may have known vulnerabilities.")
    assert "no known vulnerabilities" not in line


def test_text_and_markdown_show_the_record_the_package_and_the_fixed_version_inertly():
    shown = text.render(report([dep_finding()]))
    assert "GHSA-sw00-test-0001 sw-fixture-left 1.2.0: fixed in 1.2.1 (https://osv.dev/vulnerability/GHSA-sw00-test-0001)" in shown
    assert "Known vulnerabilities: 3 of 3 packages" in shown and "‮" not in shown
    written = markdown.render(report([dep_finding(fixed=None)]))
    assert "[GHSA-sw00-test-0001](https://osv.dev/vulnerability/GHSA-sw00-test-0001), sw-fixture-left 1.2.0: no fixed version is known" in written
    assert "Known vulnerabilities: 3 of 3 packages in 2 files" in written
    long = {**BLOCK, "files": 12, "packages": 840, "checked": 838, "not_checked": 2, "complete": False}
    assert ("; 2 not looked up, see the notices; the lookup is incomplete, so packages not looked up may have known "
            "vulnerabilities.") in markdown.render(report(block=long))  # 267 characters, written whole: no table cell's cut


def test_html_escapes_the_summary_and_links_only_an_osv_id():
    page = html.render(report([dep_finding()]))
    assert '<a href="https://osv.dev/vulnerability/GHSA-sw00-test-0001">GHSA-sw00-test-0001</a>' in page
    assert "<script>" not in page and "&lt;script&gt;" in page and "‮" not in page
    assert '<p class="dependencies">Known vulnerabilities: 3 of 3 packages' in page
    assert inert_problems(page) == []  # the only links it gains: the SW-DEP rule page and the osv.dev record of an OSV id
    odd = html.render(report([dep_finding(id="bad id")]))
    assert 'href="https://osv.dev/vulnerability/bad' not in odd and "Advisory bad id: sw-fixture-left 1.2.0" in odd
    assert inert_problems(odd) == []


def test_sarif_names_the_record_and_the_fixed_version():
    document = json.loads(sarif.render(report([dep_finding()])))
    (result,) = document["runs"][0]["results"]
    assert result["message"]["text"] == ("Dependency with a known vulnerability: GHSA-sw00-test-0001 (sw-fixture-left 1.2.0, fixed in "
                                         "1.2.1)")
    assert result["properties"]["advisory_id"] == "GHSA-sw00-test-0001" and result["properties"]["fixed"] == "1.2.1"
    rules = {rule["id"] for rule in document["runs"][0]["tool"]["driver"]["rules"]}
    assert {"SW-DEP-001", "SW-DEP-002"} <= rules


def test_cyclonedx_writes_the_package_component_and_its_vulnerability():
    document = json.loads(cyclonedx.render(report([dep_finding(item=".mcp.json#s"), dep_finding(item=".mcp.json#s")])))
    assert cyclonedx_problems(document) == []
    (component,) = [c for c in document["components"] if c.get("purl")]
    assert component == {"bom-ref": "pkg:npm/sw-fixture-left@1.2.0", "type": "library", "name": "sw-fixture-left",
                         "version": "1.2.0", "purl": "pkg:npm/sw-fixture-left@1.2.0"}
    vulnerability = document["vulnerabilities"][0]
    assert vulnerability["id"] == "GHSA-sw00-test-0001" and vulnerability["affects"] == [{"ref": "pkg:npm/sw-fixture-left@1.2.0"}]
    assert vulnerability["references"][0]["id"] == "CVE-2099-0001" and vulnerability["ratings"][0]["method"] == "CVSSv31"
    assert vulnerability["recommendation"] == "Update sw-fixture-left to 1.2.1."
    assert {"name": "spellwarden:rule_id", "value": "SW-DEP-001"} in vulnerability["properties"]
    assert {"ref": "mcp-server:.mcp.json#s", "dependsOn": ["pkg:npm/sw-fixture-left@1.2.0"]} in document["dependencies"]
    unversioned = json.loads(cyclonedx.render(report([dep_finding(version=None)])))
    assert [c["bom-ref"] for c in unversioned["components"] if c.get("purl")] == ["pkg:npm/sw-fixture-left@*"]
    assert cyclonedx_problems(unversioned) == []


@pytest.mark.parametrize("render", [text.render, markdown.render, html.render, sarif.render, cyclonedx.render])
def test_a_report_without_a_lookup_writes_no_dependency_words(render):
    assert "Known vulnerabilities" not in render(report(block=None))
