"""Engine 1.43.0 (statements): the writers of the scan and admission statements, the one function that picks the scan type, the
payload form and the checks a verifier makes. The published JSON Schemas and `check_statement` say the same."""
from __future__ import annotations

import copy
import itertools
import json
import re

import pytest
from attestation_support import (
    SHA_A, SHA_B, admission_facts, incomplete_item, item, scan_facts, schema_problems,
)

from spellwarden_scan import attestation as att
from spellwarden_scan import jcs_canonicalize


def test_a_scan_statement_is_in_toto_with_sorted_unique_subjects_and_its_own_jcs_bytes():
    items = [item("skill:skills/b", SHA_B, name="b"), item("skill:skills/a", SHA_A, name="a"), item("mcp-server:ff", "c" * 64,
             kind="mcp-server", name="srv", digest_form="spellwarden-server-v1", identity="ff")]
    statement = att.scan_statement(scan_facts(items))
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert [s["name"] for s in statement["subject"]] == ["mcp-server:ff", "skill:skills/a", "skill:skills/b"]
    assert [s["subject"] for s in statement["predicate"]["items"]] == [s["name"] for s in statement["subject"]]
    assert att.statement_bytes(statement) == jcs_canonicalize(statement)
    assert json.loads(att.statement_bytes(statement)) == statement
    assert statement["predicateType"] == att.SCAN_PREDICATE_TYPE and schema_problems(statement) == []
    assert att.check_statement(statement) == []


def test_two_items_of_one_name_are_refused_and_more_than_a_thousand_are_too_many():
    with pytest.raises(ValueError, match="one name"):
        att.scan_statement(scan_facts([item(), item(digest=SHA_B)]))
    many = [item(f"skill:s{index}", f"{index:064x}") for index in range(att.SUBJECTS_MAX + 1)]
    with pytest.raises(att.TooManySubjects) as caught:
        att.scan_statement(scan_facts(many))
    assert caught.value.count == 1001
    assert len(att.scan_statement(scan_facts(many[:1000]))["subject"]) == 1000


def test_the_type_follows_the_content_and_a_writer_cannot_choose_it():
    clean = att.scan_statement(scan_facts())
    unread = att.scan_statement(scan_facts([item(), incomplete_item()], exit_code=2))
    assert clean["predicateType"] == att.SCAN_PREDICATE_TYPE
    assert unread["predicateType"] == att.SCAN_INCOMPLETE_PREDICATE_TYPE
    assert att.scan_predicate_type(unread["predicate"]) == att.SCAN_INCOMPLETE_PREDICATE_TYPE
    assert schema_problems(unread) == [] and att.check_statement(unread) == []
    assert unread["predicate"]["items"][0]["open_counts"] is None or unread["predicate"]["items"][1]["open_counts"] is None


@pytest.mark.parametrize("unread, errors, code", list(itertools.product([False, True], [(), (("agents_unreadable", "AGENTS.md", "customer"),)], [0, 1, 2, 3, None])))
def test_scan_v1_is_written_only_when_nothing_was_left_unread(unread, errors, code):
    items = [item(), incomplete_item()] if unread else [item()]
    statement = att.scan_statement(scan_facts(items, errors=errors, exit_code=code))
    whole = not unread and not errors and code != 2
    assert (statement["predicateType"] == att.SCAN_PREDICATE_TYPE) is whole
    assert att.check_statement(statement) == [] and schema_problems(statement) == []


def test_a_verifier_refuses_a_type_that_contradicts_the_content():
    unread = att.scan_statement(scan_facts([incomplete_item()], exit_code=2))
    lying = copy.deepcopy(unread)
    lying["predicateType"] = att.SCAN_PREDICATE_TYPE
    assert att.check_statement(lying) == ["invalid_predicate /predicateType"]
    assert schema_problems(lying) != []
    whole = att.scan_statement(scan_facts())
    claiming = copy.deepcopy(whole)
    claiming["predicateType"] = att.SCAN_INCOMPLETE_PREDICATE_TYPE
    assert att.check_statement(claiming) == ["invalid_predicate /predicateType"] and schema_problems(claiming) != []


def test_findings_are_counts_and_rule_ids_only_and_capped_at_fifty_with_the_count_left_out():
    rules = [(f"SW-SKL-{number:03d}", "high" if number % 2 else "low", number) for number in range(1, 56)]
    statement = att.scan_statement(scan_facts([item(result="findings", open_counts={"critical": 0, "high": 28, "medium": 0, "low": 27},
                                                    rules=rules, accepted_rules=rules[:3], notices=[("x", "content")] * 25)]))
    one = statement["predicate"]["items"][0]
    assert len(one["rules"]) == 50 and one["rules_left_out"] == 5 and one["rules"][0]["severity"] == "high"
    assert len(one["accepted_rules"]) == 3 and one["accepted_rules_left_out"] == 0
    assert len(one["notices"]) == 20 and one["notices_left_out"] == 5
    assert set(one["rules"][0]) == {"rule_id", "severity", "count"}
    assert not re.search(r"evidence|fingerprint|\"line\"|\"path\"", json.dumps(one["rules"]))


def test_clean_hides_no_finding_of_any_kind():
    for over in ({"accepted_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0}},
                 {"reviewed_counts": {"critical": 0, "high": 0, "medium": 0, "low": 1}},
                 {"open_counts": {"critical": 0, "high": 0, "medium": 0, "low": 1}}):
        with pytest.raises(ValueError, match="invalid_predicate"):
            att.scan_statement(scan_facts([item(result="clean", **over)]))
        att.scan_statement(scan_facts([item(result="findings", **over)]))


def test_the_checker_names_the_reason_of_each_refusal():
    good = att.scan_statement(scan_facts())
    cases = {
        "malformed": lambda s: s.update(_type="x"),
        "unknown_predicate": lambda s: s.update(predicateType="https://spellwarden.ai/attestations/scan/v2"),
        "subject_mismatch": lambda s: s["predicate"]["items"][0].update(subject="skill:other"),
        "invalid_predicate": lambda s: s["predicate"]["items"][0].update(result="passed"),
    }
    for reason, mutate in cases.items():
        broken = copy.deepcopy(good)
        mutate(broken)
        assert [problem.split(" ")[0] for problem in att.check_statement(broken)][:1] == [reason], reason
    assert att.check_statement("text") == ["malformed /_type"] and att.check_statement({"_type": att.STATEMENT_TYPE, "subject": []})


def _mutations(statement: dict):
    """Single changes that leave the statement an object of the right shape; the schema and the checker must agree on each."""
    paths = [("predicate", "schema", 2), ("predicate", "signer", "other"), ("predicate", "scanned_at", "2026-12-21"),
             ("predicate", "exit_code", 4), ("predicate", "exit_code", True), ("predicate", "statement_id", "att_x"),
             ("predicate", "run", "x"), ("predicate", "items", {}), ("predicate", "notices_total", -1),
             ("predicate", "notices_total", 1.5), ("predicate", "scanner", {"name": "spellwarden"}),
             ("predicate", "settings", {}), ("predicate", "unidentified", [{"kind": "skill"}]), ("subject", 0, "x"),
             ("predicate", "outside_items", {"open_counts": {"critical": 0}, "accepted_counts": {}})]
    for *path, value in paths:
        changed = copy.deepcopy(statement)
        target = changed
        for part in path[:-1]:
            target = target[part]
        target[path[-1]] = value
        yield changed
    for key in ("open_counts", "kind", "digest_form", "rules", "notices", "tools", "incomplete", "name"):
        changed = copy.deepcopy(statement)
        del changed["predicate"]["items"][0][key]
        yield changed
    for key, value in (("kind", "script"), ("digest_form", "md5"), ("result", "clean+"), ("rules_left_out", -1),
                       ("open_counts", {"critical": "0", "high": 0, "medium": 0, "low": 0}),
                       ("notices", [{"code": "x", "class": "other"}]), ("incomplete", {"code": "x"})):
        changed = copy.deepcopy(statement)
        changed["predicate"]["items"][0][key] = value
        yield changed


def test_the_published_scan_schema_and_the_checker_agree_on_every_mutation():
    statement = att.scan_statement(scan_facts([item(result="findings", open_counts={"critical": 0, "high": 1, "medium": 0, "low": 0},
                                                    rules=[("SW-SKL-001", "high", 1)])]))
    assert schema_problems(statement) == []
    count = 0
    for changed in _mutations(statement):
        count += 1
        assert bool(att.check_statement(changed)) == bool(schema_problems(changed)), changed
    assert count > 25


def test_the_admission_statement_validates_against_its_schema_and_has_one_subject():
    statement = att.admission_statement(admission_facts())
    assert statement["predicateType"] == att.ADMISSION_PREDICATE_TYPE and len(statement["subject"]) == 1
    assert schema_problems(statement) == [] and att.check_statement(statement) == []
    assert statement["predicate"]["decision"] == "admitted" and set(statement["predicate"]["registry"]["organisation"]) == {"id", "slug", "name"}
    entry = att.admission_statement(admission_facts(basis="allow_entry", policy=None, allow={"until": "2026-12-25"}))
    assert schema_problems(entry) == [] and att.check_statement(entry) == []
    for key, value in (("decision", "refused"), ("basis", "other"), ("valid_until", "tomorrow"), ("subject_kind", "agent-card")):
        broken = copy.deepcopy(statement)
        broken["predicate"][key] = value
        assert att.check_statement(broken) and schema_problems(broken)


def test_statement_ids_are_26_base32_characters_and_a_hundred_thousand_do_not_repeat():
    ids = [att.new_statement_id() for _ in range(100_000)]
    assert len(set(ids)) == 100_000
    assert all(re.fullmatch(r"att_[a-z2-7]{26}", value) for value in ids)


def test_the_payload_refuses_a_float_and_the_pre_authentication_encoding_is_dsse_s():
    statement = att.scan_statement(scan_facts())
    statement["predicate"]["notices_total"] = 1.0
    with pytest.raises(ValueError, match="floating point"):
        att.statement_bytes(statement)
    assert att.pae("http://example.com/HelloWorld", b"hello world") == b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    assert att.PAYLOAD_TYPE == "application/vnd.in-toto+json"


def test_times_and_rules_versions_parse_as_a_verifier_compares_them():
    assert att.parse_time("2026-12-21T10:00:00Z").isoformat() == "2026-12-21T10:00:00+00:00"
    assert att.parse_time("2026-12-21T10:00:00+00:00") is None and att.parse_time("2026-13-21T10:00:00Z") is None and att.parse_time(5) is None
    assert att.rules_version_key("2026.12.9") < att.rules_version_key("2026.12.13")
    assert att.rules_version_key("2026.12.x") is None and att.rules_version_key("") is None
