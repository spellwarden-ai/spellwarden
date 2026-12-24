"""Phase C spec 5.1 and claim E10, O3 spec 5.2 and claim E2, O4 spec 5.4 and claim E1, engine 1.31.0 spec 4.4: `spellwarden rules`
lists the detection rules in area order: the skill, MCP and configuration rules, the three registry gate rules, the twenty-three A2A
rules (four of them, SW-A2A-020 to 023, judge against a delegation policy, 1.47.0) and, last, the two dependency rules of 1.31.0. The
enforcement rules of the packs (SW-HK, SW-GW, SW-EG, SW-RG, SW-OB) are not detection rules and organisation rules are never
loaded by the CLI."""
from __future__ import annotations

import json
import re

A2A_IDS = [f"SW-A2A-{number:03d}" for number in range(1, 24)]
LAST_IDS = ["SW-DEP-001", "SW-DEP-002", "SW-ADV-001"]


def test_rules_lists_the_detection_rules_the_registry_rules_and_the_twenty_three_a2a_rules_and_nothing_else(run_cli):
    code, out, err = run_cli(["rules", "--format", "json"])
    assert (code, err) == (0, "")
    ids = [rule["id"] for rule in json.loads(out)]
    assert len(ids) == 79 and len(set(ids)) == 79
    assert all(re.fullmatch(r"SW-(SKL|MCP|CFG|REG|A2A|DEP|ADV)-[0-9]{3}", rule_id) for rule_id in ids), ids
    assert ids[-3:] == LAST_IDS and ids[-26:-3] == A2A_IDS and not any(i.startswith("SW-A2A") for i in ids[:-26])
    assert ids[50:53] == ["SW-REG-001", "SW-REG-002", "SW-REG-003"] and not any(i.startswith("SW-REG") for i in ids[:50])


def test_the_text_listing_gains_twenty_three_lines_and_no_heading(run_cli):
    code, out, err = run_cli(["rules"])
    lines = out.splitlines()
    assert (code, err, len(lines)) == (0, "", 79)
    assert [line.split()[0] for line in lines[-26:-3]] == A2A_IDS and [line.split()[0] for line in lines[-3:]] == LAST_IDS
    assert [line.split()[0] for line in lines[50:53]] == ["SW-REG-001", "SW-REG-002", "SW-REG-003"]  # 1.34.0: two skill rules more
    assert all(line.startswith("SW-") for line in lines)
