"""Phase C spec 5.1 and claim E10, O3 spec 5.2 and claim E2, O4 spec 5.4 and claim E1, engine 1.31.0 spec 4.4: `spellwarden rules`
lists the detection rules in area order: the skill, MCP and configuration rules, the registry gate rules, the A2A
rules (SW-A2A-020 to 023 judge against a delegation policy, 1.47.0) and, last, the dependency rules. The
enforcement rules of the packs (SW-HK, SW-GW, SW-EG, SW-RG, SW-OB) are not detection rules and organisation rules are never
loaded by the CLI."""
from __future__ import annotations

import json
import re
from rule_facts import RULE_COUNT

A2A_IDS = [f"SW-A2A-{number:03d}" for number in range(1, 25)]
REGISTRY_IDS = ["SW-REG-001", "SW-REG-002", "SW-REG-003", "SW-REG-004"]
LAST_IDS = ["SW-DEP-001", "SW-DEP-002", "SW-DEP-003", "SW-DEP-004", "SW-ADV-001"]  # 2.0.0: SW-DEP-003 and SW-DEP-004
END, GATE = len(LAST_IDS), len(LAST_IDS) + len(A2A_IDS)


def test_rules_lists_the_detection_rules_the_registry_rules_and_the_a2a_rules_and_nothing_else(run_cli):
    code, out, err = run_cli(["rules", "--format", "json"])
    assert (code, err) == (0, "")
    ids = [rule["id"] for rule in json.loads(out)]
    assert len(ids) == RULE_COUNT and len(set(ids)) == RULE_COUNT
    assert all(re.fullmatch(r"SW-(SKL|MCP|CFG|REG|A2A|DEP|ADV)-[0-9]{3}", rule_id) for rule_id in ids), ids
    assert ids[-END:] == LAST_IDS and ids[-GATE:-END] == A2A_IDS and not any(i.startswith("SW-A2A") for i in ids[:-GATE])
    assert ids[-GATE - 4:-GATE] == REGISTRY_IDS and not any(i.startswith("SW-REG") for i in ids[:-GATE - 4])


def test_the_text_listing_has_one_line_per_rule_and_no_heading(run_cli):
    code, out, err = run_cli(["rules"])
    lines = out.splitlines()
    assert (code, err, len(lines)) == (0, "", RULE_COUNT)
    assert [line.split()[0] for line in lines[-GATE - 4:]] == REGISTRY_IDS + A2A_IDS + LAST_IDS
    assert all(line.startswith("SW-") for line in lines)
