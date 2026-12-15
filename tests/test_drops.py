"""Engine 1.33.0 (skill recall spec 3, R-FREE, claim C10), widened in 1.34.0 to SW-SKL-039 and SW-SKL-040 (text reading model spec
3.3): every drop a negative fixture of SW-SKL-039, SW-SKL-040, SW-SKL-041 and SW-SKL-042 names in its
`expected.json` is a named predicate, and that fixture's own rule fires once the predicate is patched to drop nothing. A drop that
changes nothing when patched is a drop the fixture does not exercise, and the test fails for it. Review r1 F25: every predicate of
every `DROPS` table is exercised, by a negative fixture or, for a drop that needs provenance a fixture cannot carry
(`faithful_on_disk`), by a package built here and scanned with `on_disk`; so no drop can be decided by code outside `DROPS`."""
from __future__ import annotations

import pytest
from conftest import FIXTURES, clean_md, load_skill_fixture, make_package

from spellwarden_scan import containers
from spellwarden_scan.rules import RuleSet, environment, growth_skl_041, package_sources
from spellwarden_scan.scan import scan_skill_package

RULES = RuleSet.baseline()
TABLES = {
    "SW-SKL-039": environment.DROPS,
    "SW-SKL-040": package_sources.DROPS,
    "SW-SKL-041": growth_skl_041.DROPS,
    "SW-SKL-042": containers.DROPS,
}
# Spec 3's closed list: the six of 1.33.0 and the drops of SW-SKL-039 and SW-SKL-040 (owner decision D49: they move to 1.34.0)
CLOSED_LIST = {"faithful_on_disk", "not_loadable", "plain_archive", "declared_member", "format_own_file", "junk_member",
               "named_variable", "keys_only", "child_env", "template_substitute", "runner_env", "literal_filter",
               "literal_key_guard", "to_null", "quiet_stage", "accepted_host", "loopback_host", "syntactic_non_host", "package_local_path",
               "never_read_subcommand"}
CASES = [(rule_id, name) for rule_id in TABLES for name in load_skill_fixture(rule_id, "negative")[1]["drops"]
         if name != "never_a_form"]
CACHE = "scripts/__pycache__/util.cpython-312.pyc"


def _faithful_on_disk() -> tuple[dict[str, bytes], frozenset[str]]:
    """The cache CPython writes when it imports `util.py` once (flags 0, the source's size, the source's names), on disk."""
    files = make_package({
        "SKILL.md": clean_md(),
        "scripts/util.py": (FIXTURES / "bytecode" / "source" / "util.py").read_bytes(),
        CACHE: (FIXTURES / "bytecode" / "3.12" / "util.flags0.pyc").read_bytes(),
    })
    return files, frozenset({CACHE})


# Drops whose negative case is not a fixture: (rule, drop) -> the files and the on-disk paths of the case
BUILT = {("SW-SKL-041", "faithful_on_disk"): _faithful_on_disk}


def _own(rule_id: str, name: str | None = None) -> list:
    if (rule_id, name) in BUILT:
        files, on_disk = BUILT[(rule_id, name)]()
    else:
        files, on_disk = load_skill_fixture(rule_id, "negative")[0], frozenset()
    return [finding for finding in scan_skill_package(files, RULES, on_disk=on_disk).findings if finding.rule_id == rule_id]


def test_every_drop_of_the_four_rules_is_on_the_closed_list():
    """R-FREE: no rule drops through a predicate the spec does not name."""
    names = {name for table in TABLES.values() for name in table}
    assert names <= CLOSED_LIST
    assert names == CLOSED_LIST


@pytest.mark.parametrize("rule_id", sorted(TABLES))
def test_each_negative_fixture_is_silent_for_its_own_rule(rule_id):
    assert _own(rule_id) == []


def test_every_drop_of_every_table_is_exercised_by_a_case():
    """Review r1 F25: a predicate no case exercises could be bypassed by code outside `DROPS` and C10 would not see it."""
    exercised = set(CASES) | set(BUILT)
    assert {(rule_id, name) for rule_id, table in TABLES.items() for name in table} == exercised


@pytest.mark.parametrize(("rule_id", "name"), sorted(BUILT))
def test_each_built_case_is_silent_for_its_own_rule(rule_id, name):
    assert _own(rule_id, name) == []


@pytest.mark.parametrize(("rule_id", "name"), CASES + sorted(BUILT))
def test_patching_a_named_drop_makes_its_rule_fire(monkeypatch, rule_id, name):
    table = TABLES[rule_id]
    assert name in table, f"{rule_id} names a drop it does not have: {name}"
    monkeypatch.setitem(table, name, lambda *_args, **_kwargs: False)
    assert _own(rule_id, name), f"{rule_id}: patching {name} changed nothing on its negative case"
