"""Engine 1.31.0 (spec 5.8, 5.9; claims A2, A5, A6 at the engine): the two SW-DEP rules and `evaluate_dependencies`, offline
and with OSV.dev's confirmed answers, on records written by `tests/osv_records.py` (fictitious ids and names)."""
from __future__ import annotations

import json

from osv_records import EVIL, LEFT, record, semver

from spellwarden_scan import osv
from spellwarden_scan.evidence import fingerprint
from spellwarden_scan.model import Dependency
from spellwarden_scan.rules import RuleSet
from spellwarden_scan.scan import evaluate_dependencies

RULES = RuleSet.baseline()


def dep(name: str, version: str | None, *, path: str = "package-lock.json", line: int = 7, origin: str = "lockfile") -> Dependency:
    return Dependency("npm", name, version, path, line, origin)


def offline(dependencies, *contents: bytes, **more):
    records: dict[tuple[str, str], list[osv.OsvRecord]] = {}
    for content in contents:
        parsed = osv.parse_record(content)
        for entry in parsed.affected:
            records.setdefault((entry.ecosystem, osv.normalise(entry.ecosystem, entry.name)), []).append(parsed)
    return evaluate_dependencies(dependencies, records, RULES, lookup=more.pop("lookup", "offline"), **more)


def test_the_two_rules_are_registered_with_their_tags():
    first, second = RULES.get("SW-DEP-001"), RULES.get("SW-DEP-002")
    assert (first.area, first.severity_default, first.malicious_indicator) == ("dependency", "high", False)
    assert (second.area, second.severity_default, second.malicious_indicator) == ("dependency", "critical", True)
    assert first.owasp_agentic + first.owasp_mcp == ("ASI04", "MCP04") and first.nist == ("SR-3",)
    assert first.atlas == ("AML.T0010.001",) and first.owasp_ast == ("AST02",)
    assert second.nist == ("SI-3", "SR-3") and second.atlas == ("AML.T0010.001", "AML.T0011.001")
    assert second.owasp_ast == ("AST01", "AST02") and [r.id for r in RULES.ordered_for_scan("dependency")] == [
        "SW-DEP-002", "SW-DEP-001", "SW-DEP-004", "SW-DEP-003"]


def test_a_vulnerable_pin_gives_sw_dep_001_with_its_advisory_and_the_fixed_version_gives_none():
    result = offline([dep("sw-fixture-left", "1.2.0")], LEFT)
    (finding,) = result.findings
    assert (finding.rule_id, finding.severity, finding.location.path, finding.location.line) == ("SW-DEP-001", "high",
                                                                                                "package-lock.json", 7)
    advisory = finding.advisory
    assert (advisory.id, advisory.aliases, advisory.fixed, advisory.severity_source, advisory.lookup) == (
        "GHSA-sw00-test-0001", ("CVE-2099-0001",), "1.2.1", "database", "offline")
    assert advisory.url == "https://osv.dev/vulnerability/GHSA-sw00-test-0001" and advisory.version == "1.2.0"
    assert finding.evidence == ("sw-fixture-left 1.2.0 (npm): GHSA-sw00-test-0001 Fictitious flaw in sw-fixture-left; "
                                "fixed in 1.2.1")
    matched = json.dumps(["npm", "sw-fixture-left", "1.2.0", "GHSA-sw00-test-0001"])
    assert finding.fingerprint == fingerprint("SW-DEP-001", "package-lock.json", matched) and not finding.malicious_indicator
    assert offline([dep("sw-fixture-left", "1.2.1")], LEFT).findings == ()
    assert result.truncated == 0 and result.rules_version and result.scanner_version


def test_a_malicious_record_matches_every_version_and_an_unpinned_launch():
    for version in ("1.0.0", "99.99.99", None):
        (finding,) = offline([dep("sw-fixture-evil", version)], EVIL).findings
        assert (finding.rule_id, finding.severity, finding.malicious_indicator) == ("SW-DEP-002", "critical", True)
        assert finding.evidence.endswith("MAL-2099-0001 marks this package malicious")
        assert finding.advisory.version == version
    listed = record("MAL-2099-0003", "sw-fixture-evil", versions=["1.0.0"])
    assert offline([dep("sw-fixture-evil", "1.0.1")], listed).findings == ()
    assert offline([dep("sw-fixture-evil", None)], listed).findings == ()
    assert len(offline([dep("sw-fixture-evil", "1.0.0")], listed).findings) == 1


def test_aliases_group_records_and_the_representative_follows_the_prefix_order():
    ghsa = record("GHSA-sw00-test-0030", "sw-fixture-evil", ranges=[semver(("introduced", "0"))], aliases=["MAL-2099-0001"],
                  database_severity="LOW")
    (finding,) = offline([dep("sw-fixture-evil", "1.0.0")], EVIL, ghsa).findings
    assert finding.rule_id == "SW-DEP-002" and finding.advisory.id == "MAL-2099-0001"
    assert finding.advisory.aliases == ("GHSA-sw00-test-0030",)
    first = record("GHSA-sw00-test-0031", "sw-fixture-left", ranges=[semver(("introduced", "1.0.0"))], aliases=["CVE-2099-0031"])
    second = record("PYSEC-2099-31", "sw-fixture-left", ranges=[semver(("introduced", "1.0.0"))], aliases=["CVE-2099-0032"])
    found = offline([dep("sw-fixture-left", "1.2.0")], first, second).findings
    assert sorted(f.advisory.id for f in found) == ["GHSA-sw00-test-0031", "PYSEC-2099-31"]
    joined = record("CVE-2099-0040", "sw-fixture-left", ranges=[semver(("introduced", "1.0.0"))], aliases=["OSV-2099-40", "PYSEC-2099-40"])
    (only,) = offline([dep("sw-fixture-left", "1.2.0")], joined).findings
    assert only.advisory.id == "PYSEC-2099-40" and only.advisory.aliases == ("CVE-2099-0040", "OSV-2099-40")


def test_a_group_takes_its_worst_rating_and_unrated_records_are_medium():
    low = record("GHSA-sw00-test-0050", "sw-fixture-left", ranges=[semver(("introduced", "1.0.0"))], database_severity="LOW",
                 aliases=["CVE-2099-0050"])
    critical = record("CVE-2099-0050", "sw-fixture-left", ranges=[semver(("introduced", "1.0.0"))],
                      severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}])
    (finding,) = offline([dep("sw-fixture-left", "1.2.0")], low, critical).findings
    assert (finding.severity, finding.advisory.severity_source) == ("critical", "cvss_v3")
    bare = record("GHSA-sw00-test-0051", "sw-fixture-left", ranges=[semver(("introduced", "1.0.0"))])
    (unrated,) = offline([dep("sw-fixture-left", "1.2.0")], bare).findings
    assert (unrated.severity, unrated.advisory.severity_source) == ("medium", "unrated")
    assert unrated.evidence.endswith("no fixed version is known; severity not rated by the source")


def test_online_answers_decide_the_match_and_an_unread_record_is_medium():
    confirmed = {("npm", "sw-fixture-left", "1.2.0", "GHSA-sw00-test-0001"), ("npm", "sw-fixture-left", "1.2.0", "GHSA-sw00-test-0099")}
    found = offline([dep("sw-fixture-left", "1.2.0")], LEFT, confirmed=confirmed, lookup="osv.dev").findings
    by_id = {f.advisory.id: f for f in found}
    assert by_id["GHSA-sw00-test-0001"].advisory.fixed == "1.2.1" and by_id["GHSA-sw00-test-0001"].severity == "high"
    unread = by_id["GHSA-sw00-test-0099"]
    assert (unread.severity, unread.advisory.severity_source, unread.advisory.lookup) == ("medium", "unread", "osv.dev")
    assert unread.evidence.endswith("the record could not be read")
    assert offline([dep("sw-fixture-left", "1.2.1")], LEFT, confirmed=set(), lookup="osv.dev").findings == ()


def test_one_finding_per_file_and_the_cap_keeps_the_worst():
    findings = offline([dep("sw-fixture-left", "1.2.0", line=3), dep("sw-fixture-left", "1.2.0", line=9),
                        dep("sw-fixture-left", "1.2.0", path="b/package-lock.json")], LEFT).findings
    assert [(f.location.path, f.location.line) for f in findings] == [("b/package-lock.json", 7), ("package-lock.json", 3)]
    many = [dep("sw-fixture-left", "1.2.0", path=f"p{i}/package-lock.json") for i in range(5)]
    result = offline([*many, dep("sw-fixture-evil", "1.0.0")], LEFT, EVIL, max_findings=3)
    assert result.truncated == 3 and result.findings[0].rule_id == "SW-DEP-002" and len(result.findings) == 3


def test_a_withdrawn_record_never_gives_a_finding():
    withdrawn = record("MAL-2099-0009", "sw-fixture-evil", ranges=[semver(("introduced", "0"))], withdrawn=True)
    assert offline([dep("sw-fixture-evil", "1.0.0")], withdrawn).findings == ()
    confirmed = {("npm", "sw-fixture-evil", "1.0.0", "MAL-2099-0009")}
    assert offline([dep("sw-fixture-evil", "1.0.0")], withdrawn, confirmed=confirmed, lookup="osv.dev").findings == ()


def test_each_rule_has_its_preset_row_and_no_preset_moves_a_dependency_finding():
    """Claim A25: `PRESET_PREFIXES` leaves the family out, so a medium advisory stays medium under `strict` and `low-noise`."""
    from spellwarden_cli import presets
    from spellwarden_cli.report import LockState, Report, ReportFinding

    rows = {row.rule_id: (row.strict, row.low_noise) for row in presets.ROWS if row.rule_id.startswith("SW-DEP-")}
    assert rows == {"SW-DEP-001": ("high", "high"), "SW-DEP-002": ("critical", "critical"), "SW-DEP-003": ("low", "low"),
                    "SW-DEP-004": ("high", "high")}
    bare = record("GHSA-sw00-test-0060", "sw-fixture-left", ranges=[semver(("introduced", "1.0.0"))])
    (finding,) = offline([dep("sw-fixture-left", "1.2.0")], bare).findings
    report = Report(scanner_version="1.31.0", rules_version="2026.12.5", as_of="2026-12-03", fail_on="high", items=(),
                    findings=(ReportFinding(finding, "package-lock.json"),), probes=(), lock=LockState(), notices=(), errors=(),
                    repo_prefix=None, rules=RULES)
    for name in ("strict", "low-noise"):
        (row,) = presets.apply(report, name).findings
        assert (row.finding.severity, row.preset_from) == ("medium", None)
