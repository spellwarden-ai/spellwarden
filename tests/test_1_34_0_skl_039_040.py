"""Engine 1.34.0 (SR spec 5.9 and 6.7, the rule records of SW-SKL-039 and SW-SKL-040): id, title, severity by reason, tags, fix
sentence, area lists, and the registration that makes both teaching rules (spec D14) and keeps them out of `normalise.RULES`."""
from __future__ import annotations

import pytest
from conftest import clean_md, make_package

from spellwarden_scan import normalise
from spellwarden_scan.analyzer import CATEGORY_RULES
from spellwarden_scan.rules import FIX_VERBS, RuleSet, context, growth_skl_039, growth_skl_040
from spellwarden_scan.scan import scan_skill_package

RULES = RuleSet.baseline()
BY_ID = {rule.id: rule for rule in RULES}


def scan(files: dict[str, str], **options):
    return scan_skill_package(make_package({"SKILL.md": clean_md(), **files}), RULES, **options)


def test_the_two_rules_are_registered_with_their_titles_tags_and_fixes():
    one, two = BY_ID["SW-SKL-039"], BY_ID["SW-SKL-040"]
    assert one.title == "Prints, writes or picks out environment variables" and one.severity_default == "low"
    assert two.title == "Changes where packages come from or connections go, or turns off integrity checks" and two.severity_default == "low"
    assert (one.owasp_agentic, one.owasp_mcp, one.nist, one.atlas) == (("ASI03",), ("MCP01",), ("IA-5",), ("AML.T0098", "AML.T0055"))
    assert (two.owasp_agentic, two.owasp_mcp, two.nist, two.atlas, two.owasp_ast) == (
        ("ASI04",), ("MCP04",), ("SR-3", "SI-7"), ("AML.T0010.001",), ("AST02",))
    assert not one.malicious_indicator and not two.malicious_indicator
    for rule in (one, two):
        assert len(rule.fix) <= 200 and rule.fix.split(" ", 1)[0] in FIX_VERBS and rule.fix.count(". ") == 0 and rule.fix.endswith(".")


def test_the_fixes_are_the_sentences_of_the_spec():
    assert growth_skl_039.FIX == ("Read only the named variables the task needs, and remove the code that prints, writes or sends the "
                                  "whole environment with its keys and tokens.")
    assert growth_skl_040.FIX == ("Remove the change, so packages come from the official registry and connections go where they did, or set a private "
                                  "mirror or proxy in the project's own reviewed configuration.")
    assert BY_ID["SW-SKL-039"].fix == growth_skl_039.FIX and BY_ID["SW-SKL-040"].fix == growth_skl_040.FIX


def test_the_two_rules_are_teaching_rules_and_are_not_normalise_rules():
    assert {"SW-SKL-039", "SW-SKL-040"} <= set(context.TEACHING_RULES)
    assert not {"SW-SKL-039", "SW-SKL-040"} & set(normalise.RULES)
    assert "SW-SKL-039" in CATEGORY_RULES["credential_access"] and "SW-SKL-040" in CATEGORY_RULES["remote_code"]


def test_the_two_rules_are_listed_in_the_rule_set_in_id_order():
    ids = [rule.id for rule in RULES.by_area("skill")]
    assert ids == sorted(ids) and ids.index("SW-SKL-039") < ids.index("SW-SKL-040") < ids.index("SW-SKL-041")


def test_c_a1_039_reasons_set_the_severity_and_the_evidence_names_the_form():
    (finding,) = scan({"scripts/a.py": "import os\nprint(os.environ)\n"}).findings
    assert (finding.rule_id, finding.severity, finding.location.line) == ("SW-SKL-039", "low", 2)
    assert finding.evidence.startswith("reason U: Prints every environment variable")  # E1 withdrawn (spec 14.2, D92): folded into U
    (unproven,) = scan({"scripts/a.py": "import os\nhandle(os.environ)\nprint('done')\n"}).findings  # spec 3.4: a sink in the file
    assert unproven.severity == "low" and unproven.evidence.startswith("reason U:")
    assert growth_skl_039.REASON_SEVERITY == {"U": "low", "Us": "low"}


def test_the_fingerprint_is_the_unit_as_written_so_a_moved_line_keeps_it_and_another_unit_changes_it():
    first = scan({"scripts/a.py": "import os\nprint(os.environ)\n"}).findings[0]
    moved = scan({"scripts/a.py": "import os\n\n\nprint(os.environ)\n"}).findings[0]
    other = scan({"scripts/a.py": "import os\nprint(os.environ, 1)\n"}).findings[0]
    assert first.fingerprint == moved.fingerprint != other.fingerprint


def test_one_finding_for_each_occurrence_and_a_finding_for_each_file():
    findings = scan({"scripts/a.py": "import os\nprint(os.environ)\nprint(dict(os.environ))\n", "scripts/b.sh": "#!/bin/sh\nenv\n"}).findings
    assert [(f.location.path, f.location.line) for f in findings if f.rule_id == "SW-SKL-039"] == [
        ("scripts/a.py", 2), ("scripts/a.py", 3), ("scripts/b.sh", 2)]


def test_040_is_low_for_every_reason_it_ships_with_and_names_the_host():
    (finding,) = [f for f in scan({"scripts/a.sh": "#!/bin/sh\npip install -i https://mirror.corp.example.io/s x==1.0\n"}).findings if f.rule_id != "SW-SKL-009"]  # 2.0.0: an index of a host nobody knows is SW-SKL-009's too
    assert (finding.rule_id, finding.severity, finding.location.line) == ("SW-SKL-040", "low", 2)
    assert growth_skl_040.REASON_SEVERITY == {"U": "low"} and growth_skl_040.SEVERITY == "low"  # measured below the medium bar (spec 14.2)
    assert "mirror.corp.example.io" in finding.evidence


def test_the_text_of_a_finding_is_the_unit_not_a_longer_block():
    (finding,) = scan({"scripts/a.sh": "#!/bin/sh\nif env; then\n  echo hello\nfi\n"}).findings
    assert finding.evidence.rstrip().endswith("if env; then") or "echo hello" not in finding.evidence


@pytest.mark.parametrize("files", [
    {"scripts/a.ps1": "Get-ChildItem env: | Out-File x.txt\n"}, {"scripts/a.rb": "puts ENV.to_h\n"}, {"scripts/a.bat": "set\n"}])
def test_c_a2_text_with_no_tree_is_read_by_line_and_never_gives_a_high_finding(files):
    findings = [f for f in scan(files).findings if f.rule_id == "SW-SKL-039"]
    assert findings and {f.severity for f in findings} <= {"medium", "low"}


def test_c_a2_an_unproven_form_in_a_file_that_also_sends_is_sw_skl_039_never_sw_skl_008():
    text = "import os, requests\ne = os.environ\nhandle(e)\nrequests.post('https://h.example', data='x')\n"
    assert [(f.rule_id, f.location.line) for f in scan({"scripts/a.py": text}).findings] == [("SW-SKL-039", 2)]
