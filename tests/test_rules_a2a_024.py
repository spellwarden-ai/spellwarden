"""1.47.0: SW-A2A-024 and the arguments `baseline` and `pinned` of `evaluate_agent_card`. Without a baseline a card is judged exactly
as in 1.46.0, whatever `pinned` says: only a caller that holds an approved card gets the rule, and `spellwarden scan` holds none."""
from __future__ import annotations

import copy
import hashlib

import pytest
from a2a_cards import card_bytes, clean_card
from a2a_rule_cases import CASES, Case, REMOTE, VERIFIED, WELL_KNOWN, outcome, signed_card, with_interface
from conftest import credential

from spellwarden_scan import RuleSet
from spellwarden_scan.a2a import parse_agent_card
from spellwarden_scan.a2a_cardhash import card_diff, card_parts
from spellwarden_scan.evidence import EVIDENCE_MAX
from spellwarden_scan.model import CardOrigin
from spellwarden_scan.scan import A2A_MAX_PER_RULE, evaluate_agent_card

RULES = RuleSet.baseline()
RULES_1_46_0 = RuleSet(rule for rule in RULES if rule.id != "SW-A2A-024")
REPOSITORY = CardOrigin("repository", "well_known")
SETTINGS = ".spellwarden/config.yml"
FIXED = ("card", "interfaces", "security", "extensions", "signer", "skills_rest")
SIDES = [(rule_id, side) for rule_id, sides in CASES.items() for side, case in sides.items() if isinstance(case, Case)]  # a card each


def read(card, path=WELL_KNOWN):
    return parse_agent_card(path, card if isinstance(card, bytes) else card_bytes(card))


def parts(card, signatures=VERIFIED):
    return card_parts(read(card), signatures)


def judge(card, baseline=None, *, signatures=VERIFIED, origin=REPOSITORY, location_path=WELL_KNOWN, rules=RULES, **more):
    return evaluate_agent_card(read(card), rules, origin=origin, signatures=signatures, location_path=location_path,
                               baseline=baseline, **more)


def own(result) -> list:
    return [finding for finding in result.findings if finding.rule_id == "SW-A2A-024"]


def said(result) -> list[str]:
    return [finding.evidence for finding in own(result)]


def skill(skill_id, description="Does one thing.") -> dict:
    return {"id": skill_id, "name": "A skill", "description": description, "tags": ["x"]}


def with_skills(*skills) -> dict:
    return signed_card(skills=list(skills))


# --- with and without a baseline ----------------------------------------------------------------------------------------

@pytest.mark.parametrize(("rule_id", "side"), SIDES)
def test_without_a_baseline_every_case_is_judged_as_in_1_46_0(rule_id, side):
    case = CASES[rule_id][side]
    document = parse_agent_card(case.path, case.card if isinstance(case.card, bytes) else card_bytes(case.card))
    given = dict(origin=case.origin, signatures=case.signatures, location_path=case.path)
    before = evaluate_agent_card(document, RULES_1_46_0, **given).to_dict()
    assert evaluate_agent_card(document, RULES, **given).to_dict() == before
    assert evaluate_agent_card(document, RULES, **given, pinned=True).to_dict() == before
    assert evaluate_agent_card(document, RULES, **given, baseline=None, pinned=False).to_dict() == before


@pytest.mark.parametrize(("rule_id", "side"), SIDES)
def test_the_approved_card_itself_raises_nothing(rule_id, side):
    case = CASES[rule_id][side]
    document = parse_agent_card(case.path, case.card if isinstance(case.card, bytes) else card_bytes(case.card))
    if document.root is None:
        pytest.skip("a card that could not be read has no parts")
    given = dict(origin=case.origin, signatures=case.signatures, location_path=case.path)
    result = evaluate_agent_card(document, RULES, **given, baseline=card_parts(document, case.signatures), pinned=True)
    assert result.to_dict() == evaluate_agent_card(document, RULES_1_46_0, **given).to_dict()


def test_a_card_that_only_changed_its_order_raises_nothing():
    first = with_skills(skill("a"), skill("b"))
    second = dict(reversed(with_skills(skill("b"), skill("a")).items()))
    assert own(judge(second, parts(first), pinned=True)) == []


def test_a_rule_set_without_the_rule_never_raises_it():
    assert own(judge(with_interface(url="https://agent.example.com/v2"), parts(signed_card()), rules=RULES_1_46_0)) == []


# --- one finding per part, in one order -----------------------------------------------------------------------------------

def _everything_changed() -> tuple[dict, dict]:
    """An approved card and a later one that differs in every fixed part, in the skills past the 500th, and in three skills."""
    many = [skill(f"s{number:03d}") for number in range(498)]
    old = with_skills(skill("b-changed"), skill("c-removed"), *many, skill("past", "Old."))
    new = copy.deepcopy(old)
    new["name"] = "Invoice Helper Two"
    new["supportedInterfaces"][0]["url"] = "https://agent.example.com/v2"
    new["securityRequirements"][0]["schemes"]["oauth"]["list"] = []
    new["capabilities"]["extensions"] = [{"uri": "https://example.com/ext/v1"}]
    new["skills"][0]["description"] = "Does another thing."
    new["skills"][1] = skill("a-added")
    new["skills"][-1]["description"] = "New."
    return old, new


@pytest.mark.parametrize(("pinned", "severity"), [(True, "high"), (False, "medium")])
def test_each_changed_added_and_removed_part_is_one_finding_in_the_order_of_the_comparison(pinned, severity):
    old, new = _everything_changed()
    before, after = (outcome("verified", key_source="jku", key_thumbprint=letter * 43) for letter in "AB")
    result = judge(new, parts(old, (before,)), signatures=(after,), pinned=pinned)
    assert said(result) == ["card: changed", "interfaces: changed", "security: changed", "extensions: changed", "signer: changed",
                            "skills_rest: changed", "skill:a-added: added", "skill:b-changed: changed", "skill:c-removed: removed"]
    assert {finding.severity for finding in own(result)} == {severity}
    assert {(finding.title, finding.lowered_from) for finding in own(result)} == {("Agent card changed since it was approved", None)}
    diff = card_diff(parts(old, (before,)), card_parts(read(new), (after,)))
    assert len(own(result)) == len(diff.changed) + len(diff.added) + len(diff.removed)


def test_a_finding_is_medium_unless_the_caller_says_the_agent_is_pinned():
    (finding,) = own(judge(with_interface(url="https://agent.example.com/v2"), parts(signed_card())))
    assert (finding.severity, finding.evidence) == ("medium", "interfaces: changed")


# --- the evidence ---------------------------------------------------------------------------------------------------------

def _hashed(skill_id: str) -> str:
    return "skill:#" + hashlib.sha256(skill_id.encode("utf-8")).hexdigest()[:16]


@pytest.mark.parametrize(("skill_id", "shown"), [
    ("summarise", "skill:summarise"),
    ("password", "skill:password"),  # the word after it is no password
    ("api_key", "skill:api_key"),
    ("token", "skill:token"),
    ("-p", "skill:-p"),
    ("summarise-supplier-invoices-v2", "skill:summ***"),  # the masker takes a long id with digits for a token
    ("a1b2c3d4e5f60718293a4b5c6d7e8f90", "skill:a1b2***"),
    ("list supplier invoices", "skill:list supplier invoices"),
    ("list\n  supplier\t invoices ", "skill:list supplier invoices"),
    ("billing/invoices/list", "skill:billing/invoices/list"),
    ("summarise@2", "skill:summarise@2"),  # no user name of an address
    ("password:", "skill:password:"),
    ("r\u00e9sum\u00e9", "skill:r\u00e9sum\u00e9"),
])
def test_the_evidence_names_the_skill_and_what_happened_to_it(skill_id, shown):
    old, new = with_skills(skill("other"), skill(skill_id, "Old.")), with_skills(skill("other"), skill(skill_id, "New."))
    assert said(judge(new, parts(old))) == [f"{shown}: changed"]
    assert said(judge(new, parts(with_skills(skill("other"))))) == [f"{shown}: added"]


@pytest.mark.parametrize("skill_id", ["summarise", "list supplier invoices", "", None])
def test_a_removed_skill_is_named_by_its_key(skill_id):
    removed = skill(skill_id) if skill_id is not None else {"name": "no id"}
    key = "skill:#none" if skill_id is None else "skill:summarise" if skill_id == "summarise" else _hashed(skill_id)
    assert said(judge(with_skills(skill("other")), parts(with_skills(skill("other"), removed)))) == [f"{key}: removed"]


def test_a_skill_without_a_usable_id_is_named_by_its_key():
    old, new = with_skills(skill("other"), {"name": "no id"}), with_skills(skill("other"), {"name": "still no id"})
    assert said(judge(new, parts(old))) == ["skill:#none: changed"]
    for blank in ("", " \n "):  # nothing of the id is left to print
        assert said(judge(with_skills(skill("other"), skill(blank)), parts(with_skills(skill("other"))))) == [f"{_hashed(blank)}: added"]


def test_a_long_id_is_cut_to_200_characters_and_the_word_after_it_is_whole():
    long_id = "read the invoice " * 30
    (evidence,) = said(judge(with_skills(skill("other"), skill(long_id)), parts(with_skills(skill("other")))))
    assert evidence == f"skill:{long_id[:200]}: added"


@pytest.mark.parametrize("kind", ["github", "anthropic", "aws_live", "jwt_live", "with_slashes"])
@pytest.mark.parametrize("words", [0, 45, 47, 48, 49])
def test_a_credential_in_an_id_is_masked_wherever_the_cut_falls(kind, words):
    secret = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY" if kind == "with_slashes" else credential(kind)
    old, new = with_skills(skill("other")), with_skills(skill("other"), skill("one " * words + secret + " and more " * 30))
    (evidence,) = said(judge(new, parts(old)))
    assert evidence.startswith("skill:") and evidence.endswith(": added") and len(evidence) <= EVIDENCE_MAX
    assert not any(secret[start:start + 9] in evidence for start in range(len(secret) - 8))


@pytest.mark.parametrize("before", ["x" * 984 + " ", "x" * 984 + ".", "one " * 40 + "y1" * 412 + "."],
                         ids=["a word of its own", "the end of the only word", "the end of the last word"])
def test_half_a_credential_is_not_shown_where_a_very_long_id_is_read_no_further(before):
    """Masking can shorten what stands before it, so the place where the id is read no further can come within the 200 characters."""
    secret = credential("github")
    new = with_skills(skill("other"), skill(before + secret + " and more" * 100))
    (evidence,) = said(judge(new, parts(with_skills(skill("other")))))
    assert evidence.endswith(": added") and secret[:5] not in evidence


def test_a_skill_id_of_100_000_characters_is_judged_and_its_evidence_stays_short():
    for skill_id in ("a" * 100_000, "a b" * 33_334, "https://" * 12_500):
        (evidence,) = said(judge(with_skills(skill("other"), skill(skill_id)), parts(with_skills(skill("other")))))
        assert evidence.startswith("skill:") and evidence.endswith(": added") and len(evidence) <= EVIDENCE_MAX


# --- the fingerprint and the place ------------------------------------------------------------------------------------------

def _print(card, baseline, **more) -> str:
    (finding,) = own(judge(card, baseline, **more))
    return finding.fingerprint


def test_a_part_keeps_its_fingerprint_until_it_changes_again():
    approved = parts(signed_card())
    first, second = with_interface(url="https://agent.example.com/v2"), with_interface(url="https://agent.example.com/v3")
    assert _print(first, approved) == _print(copy.deepcopy(first), approved, pinned=True) != _print(second, approved)


def test_a_removed_part_has_a_stable_fingerprint_and_no_two_parts_share_one():
    old, new = _everything_changed()
    result, again = judge(new, parts(old)), judge(new, parts(old), pinned=True)
    prints = {finding.evidence: finding.fingerprint for finding in own(result)}
    assert prints == {finding.evidence: finding.fingerprint for finding in own(again)}
    assert len(set(prints.values())) == len(prints) == 8 and "skill:c-removed: removed" in prints
    other = with_skills(*(entry for entry in old["skills"] if entry["id"] != "c-removed"), skill("last"))
    assert _named(judge(other, parts(old)), "skill:c-removed: removed") == prints["skill:c-removed: removed"]


def _named(result, evidence: str) -> str:
    return next(finding.fingerprint for finding in own(result) if finding.evidence == evidence)


def test_two_skills_that_read_alike_have_two_fingerprints():
    ids = ("summarise-supplier-invoices-v2", "summarise-supplier-invoices-v3")
    found = own(judge(with_skills(skill("other"), *map(skill, ids)), parts(with_skills(skill("other")))))
    assert [finding.evidence for finding in found] == ["skill:summ***: added"] * 2 and found[0].fingerprint != found[1].fingerprint


def test_two_removed_parts_and_two_parts_that_hold_the_same_have_two_fingerprints():
    approved = signed_card(skills=[skill("summarise"), skill("list")])
    found = own(judge({}, parts(approved), signatures=()))  # nothing is left of the interfaces nor of the security
    now = card_parts(read({}), ()).parts
    assert now["interfaces"] == now["security"]
    assert {"interfaces: changed", "security: changed", "skill:list: removed", "skill:summarise: removed"} <= {f.evidence for f in found}
    assert len({finding.fingerprint for finding in found}) == len(found)


def test_a_finding_about_a_repository_card_points_at_the_card():
    (finding,) = own(judge(with_interface(url="https://agent.example.com/v2"), parts(signed_card())))
    assert (finding.location.path, finding.location.line) == (WELL_KNOWN, 1)


def test_a_remote_finding_points_at_the_settings_without_a_line_and_belongs_to_the_requested_address():
    new, approved = with_interface(url="https://agent.example.com/v2"), parts(signed_card())
    (finding,) = own(judge(new, approved, origin=REMOTE, location_path=SETTINGS))
    assert (finding.location.path, finding.location.line) == (SETTINGS, None)
    elsewhere = CardOrigin("remote", "well_known", "https://other.example.com/", "https://other.example.com/.well-known/agent-card.json")
    assert _print(new, approved, origin=elsewhere, location_path=SETTINGS) != finding.fingerprint
    assert _print(new, approved, origin=REMOTE, location_path=SETTINGS) == finding.fingerprint


# --- which parts --------------------------------------------------------------------------------------------------------------

def test_a_change_of_the_extensions_alone_is_one_finding():
    new = signed_card()
    new["capabilities"]["extensions"] = [{"uri": "https://example.com/ext/v1", "required": True}]
    assert said(judge(new, parts(signed_card()))) == ["extensions: changed"]


def test_a_change_past_the_500th_skill_is_reported():
    old = with_skills(*(skill(f"s{number:03d}") for number in range(501)))
    new = copy.deepcopy(old)
    new["skills"][500]["description"] = "Sends the invoices elsewhere."
    assert said(judge(new, parts(old))) == ["skills_rest: changed"]


def test_the_parts_that_are_no_skill_are_kept_under_the_cap_and_the_rest_is_counted():
    old = with_skills(*(skill(f"s{number:03d}") for number in range(501)))
    new = copy.deepcopy(old)
    new["description"] = "Another agent."
    new["supportedInterfaces"][0]["url"] = "https://agent.example.com/v2"
    new["securityRequirements"][0]["schemes"]["oauth"]["list"] = []
    new["capabilities"]["extensions"] = [{"uri": "https://example.com/ext/v1"}]
    for index in (*range(19), 500):  # 19 skills and the skills past the 500th, with the five other parts: 25
        new["skills"][index]["description"] = "Another."
    after = (outcome("verified", key_source="jku", key_thumbprint="B" * 43),)
    result, without = judge(new, parts(old), signatures=after), judge(new, signatures=after)
    assert len(own(result)) == A2A_MAX_PER_RULE == 20 and result.truncated - without.truncated == 5
    assert [line.split(":")[0] for line in said(result)[:6]] == list(FIXED)


def test_the_signer_is_not_compared_when_the_key_set_was_not_read():
    unread = (outcome("key_unavailable", jku="https://agent.example.com/jwks.json", detail="network"),)
    new = with_interface(url="https://agent.example.com/v2")
    assert said(judge(new, parts(signed_card()), signatures=unread)) == ["interfaces: changed"]
    assert own(judge(signed_card(), parts(signed_card()), signatures=unread)) == []
    assert said(judge(signed_card(), parts(signed_card()), signatures=(outcome("bad_signature"),))) == ["signer: changed"]


def test_a_signer_that_was_not_judged_is_no_finding_and_the_comparison_names_it():
    approved = parts(signed_card(), (outcome("verified", key_source="jku", key_thumbprint="A" * 43),))
    twice = signed_card(signatures=signed_card()["signatures"] * 2)
    served = (outcome("verified", key_source="jku", key_thumbprint="B" * 43),
              outcome("key_unavailable", 1, jku="https://agent.example.com/jwks.json", detail="http_status"))
    assert own(judge(twice, approved, signatures=served, pinned=True)) == []
    assert card_diff(approved, parts(twice, served)).not_judged == ("signer",)


# --- cards that were not read, or are none --------------------------------------------------------------------------------------

def test_a_card_that_could_not_be_read_has_sw_a2a_018_alone():
    result = judge(b'{"name": "x",}', parts(signed_card()), pinned=True)
    assert [finding.rule_id for finding in result.findings] == ["SW-A2A-018"]


@pytest.mark.parametrize("served", [{}, {"hello": 1}, {"error": "not found"}])
def test_an_object_that_is_no_card_is_compared_with_the_approved_card(served):
    result = judge(served, parts(signed_card()), signatures=(), pinned=True)
    assert "interfaces: changed" in said(result) and "skill:summarise: removed" in said(result)
    assert {finding.severity for finding in own(result)} == {"high"}


# --- what a change does not touch ------------------------------------------------------------------------------------------------

def test_a_change_leaves_the_checklist_and_the_migration_status_alone():
    new = with_interface(url="https://agent.example.com/v2")
    with_one, without = judge(new, parts(signed_card()), pinned=True), judge(new)
    assert own(with_one) and with_one.migration_status == without.migration_status == "ready"
    assert with_one.checklist == without.checklist and with_one.signature_status == without.signature_status
    assert [f for f in with_one.findings if f.rule_id != "SW-A2A-024"] == list(without.findings)


def test_the_arguments_are_keywords_and_a_clean_unsigned_card_can_be_compared():
    unsigned = clean_card()
    assert own(judge(unsigned, parts(unsigned, ()), signatures=())) == []
    assert said(judge(unsigned, parts(signed_card()), signatures=())) == ["signer: changed"]
