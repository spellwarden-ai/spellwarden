"""The two hand-kept sets of malicious-indicator rules (the CLI's baseline-expiry cap and the curation quarantine) follow
the registry: a rule added with `malicious=True` must join them."""
from __future__ import annotations

from spellwarden_cli.baseline import MALICIOUS_RULES as CLI_MALICIOUS_RULES
from spellwarden_scan import RuleSet
from spellwarden_scan.curation import MALICIOUS_RULES as CURATION_MALICIOUS_RULES

BASELINE = RuleSet.baseline()


def test_the_cli_set_is_the_baseline_ids_flagged_malicious():
    assert CLI_MALICIOUS_RULES == {rule.id for rule in BASELINE if rule.malicious_indicator}


def test_the_curation_set_is_the_malicious_skill_rules_and_the_malicious_package_rule():
    # 1.34.0 (spec 12.2 E4): SW-DEP-002 joins the skill rules; no other dependency rule is a malicious indicator
    assert CURATION_MALICIOUS_RULES == {rule.id for rule in BASELINE.by_area("skill") if rule.malicious_indicator} | {"SW-DEP-002"}
    assert {rule.id for rule in BASELINE.by_area("dependency") if rule.malicious_indicator} == {"SW-DEP-002"}


def test_c_h4_a_sw_dep_002_finding_makes_curation_malicious():
    from spellwarden_scan.curation import is_quarantined
    from test_curation import finding

    assert is_quarantined([finding("SW-DEP-002", "critical")])
    assert not is_quarantined([finding("SW-DEP-001", "critical")])


def test_the_password_protected_download_lure_is_malicious_in_both_sets():
    assert "SW-SKL-032" in CLI_MALICIOUS_RULES and "SW-SKL-032" in CURATION_MALICIOUS_RULES
