"""How many rules there are and which came with 2.0.0, for the tests that say so (2.0.0). One list holds it:
`tests/data/released_rule_ids.json`, which `tests/test_compatibility_pledge.py` holds against the rule set, so a new rule is one entry
there and not an edit of thirty tests."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_RELEASED = json.loads((ROOT / "tests" / "data" / "released_rule_ids.json").read_text(encoding="utf-8"))
_IN_USE = {rule_id: row for rule_id, row in _RELEASED["rules"].items() if rule_id not in {gone["id"] for gone in _RELEASED["retired"]}}
RULE_COUNT = len(_IN_USE)
ADDED_IN_2_0_0 = tuple(sorted(rule_id for rule_id, row in _IN_USE.items() if row["first_released"] == "2.0.0"))
ADDED_IN_2_4_0 = tuple(sorted(rule_id for rule_id, row in _IN_USE.items() if row["first_released"] == "2.4.0"))
ADDED_SINCE_2_0_0 = (*ADDED_IN_2_0_0, *ADDED_IN_2_4_0)
# The fixture folders of those rules, as the recorded reports of older releases name a fixture
FIXTURES_ADDED_SINCE_2_0_0 = tuple(sorted(path.relative_to(ROOT).as_posix() for rule_id in ADDED_SINCE_2_0_0
                                          for path in (ROOT / "fixtures").glob(f"*/{rule_id}/*") if path.is_dir()))


def count(prefix: str) -> int:
    """The rules whose id starts with `prefix`, such as `SW-SKL-`."""
    return sum(rule_id.startswith(prefix) for rule_id in _IN_USE)
